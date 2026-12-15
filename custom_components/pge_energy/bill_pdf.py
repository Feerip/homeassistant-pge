"""REST download and filesystem helpers for PGE bill PDFs.

Statements are stored under ``<config>/pge_energy/<account_key>/bills/`` and
served only through :class:`BillPdfView`, which requires an authenticated
admin user. They are never written under ``www/`` (``/local/``), which Home
Assistant serves without authentication.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import shutil
import tempfile
from datetime import UTC, date, datetime
from pathlib import Path

import aiohttp
from aiohttp import web
from homeassistant.components.http import KEY_HASS_USER, HomeAssistantView
from homeassistant.core import HomeAssistant
from homeassistant.helpers import aiohttp_client

from .api_host import MAX_AUTH_ATTEMPTS, bill_pdf_url, host_detail, resolver_from_client
from .auth import PGEAuthManager
from .bill_pdf_models import BillPdfFileRecord, BillPdfForm
from .bill_pdf_parser import sha256_pdf, validate_pdf_bytes
from .const import BILL_PDF_MAX_BYTES, PGE_PORTAL_ORIGIN, PGE_PORTAL_REFERER
from .exceptions import PGEAuthenticationError, PGEAuthorizationError, PGEConnectionError

_LOGGER = logging.getLogger(__name__)

DEFAULT_TIMEOUT = aiohttp.ClientTimeout(total=30, connect=5, sock_connect=5)

# Portal-style origin (bill PDF calls originate from the main portal SPA).
_ORIGIN = PGE_PORTAL_ORIGIN
_REFERER = PGE_PORTAL_REFERER

_BILL_PDF_ROOT = "pge_energy"
# Pre-fork location: ``www/pge_energy/...`` was reachable at ``/local/...`` without login.
_LEGACY_WWW_DIR = "www"
BILL_PDF_VIEW_URL = "/api/pge_energy/bill_pdf/{account_key}/{filename}"
_ACCOUNT_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_BILLS_SUBDIR = "bills"
_FILENAME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}_(?:detailed|simplified)\.pdf$")


def bill_pdf_form_flags(form: BillPdfForm) -> tuple[bool, bool]:
    """Return REST body flags ``(isSummary, isNonDetailed)`` for ``form``."""
    return False, form == BillPdfForm.SIMPLIFIED


def bill_pdf_relpath(bill_date: str | date, form: BillPdfForm | str) -> str:
    """Return the integration filename ``YYYY-MM-DD_<form>.pdf``."""
    date_str = bill_date.isoformat() if isinstance(bill_date, date) else str(bill_date)
    form_value = form.value if isinstance(form, BillPdfForm) else str(form)
    _validate_bill_date(date_str)
    _validate_form_value(form_value)
    return f"{date_str}_{form_value}.pdf"


def bill_pdf_full_relpath(account_key: str, bill_date: str | date, form: BillPdfForm | str) -> str:
    """Return the config-dir-relative path stored on ``BillPdfFileRecord.relpath``."""
    _validate_account_key(account_key)
    filename = bill_pdf_relpath(bill_date, form)
    return f"{_BILL_PDF_ROOT}/{account_key}/{_BILLS_SUBDIR}/{filename}"


def bill_pdf_view_url(relpath: str) -> str:
    """Map a stored relpath to the authenticated ``/api/pge_energy/bill_pdf`` URL."""
    parts = relpath.replace("\\", "/").strip("/").split("/")
    if len(parts) != 4 or parts[0] != _BILL_PDF_ROOT or parts[2] != _BILLS_SUBDIR:
        raise ValueError("invalid bill PDF relpath")
    account_key, filename = parts[1], parts[3]
    _validate_account_key(account_key)
    if not _FILENAME_RE.fullmatch(filename):
        raise ValueError("invalid bill PDF relpath")
    return BILL_PDF_VIEW_URL.format(account_key=account_key, filename=filename)


def validate_bill_pdf_response(data: bytes) -> None:
    """Reject invalid or oversized PDF payloads before write/parse."""
    validate_pdf_bytes(data)


async def async_download_bill_pdf(
    hass: HomeAssistant,
    auth: PGEAuthManager,
    encrypted_bill_id: str,
    form: BillPdfForm,
) -> bytes | None:
    """Download one bill PDF from the portal REST API.

    Returns ``None`` for portal 404/empty/not-found responses. Raises typed PGE
    errors after bounded retries for auth/network failures.
    """
    if not encrypted_bill_id:
        return None

    is_summary, is_non_detailed = bill_pdf_form_flags(form)
    payload = {
        "encryptedBillId": encrypted_bill_id,
        "isSummary": is_summary,
        "isNonDetailed": is_non_detailed,
    }
    session = aiohttp_client.async_get_clientsession(hass)

    hosts = resolver_from_client(auth)
    renewed = False
    exclude: set[str] = set()
    last_error: PGEConnectionError | None = None
    for _attempt in range(MAX_AUTH_ATTEMPTS):
        try:
            origin = await hosts.acquire(session, exclude=exclude)
        except PGEConnectionError as exc:
            last_error = exc
            if _attempt + 1 >= MAX_AUTH_ATTEMPTS:
                break
            await asyncio.sleep(min(2**_attempt, 8))
            continue
        url = bill_pdf_url(origin)
        token = await auth.ensure_valid_token()
        headers = {
            "accept": "application/pdf,*/*",
            "authorization": f"Bearer {token}",
            "content-type": "application/json",
            "origin": _ORIGIN,
            "referer": _REFERER,
        }
        try:
            async with session.post(
                url,
                json=payload,
                headers=headers,
                timeout=DEFAULT_TIMEOUT,
            ) as resp:
                if resp.status == 404:
                    return None
                if resp.status == 401:
                    if not renewed:
                        renewed = True
                        await auth.force_renew()
                        continue
                    raise PGEAuthenticationError("Token expired or invalid")
                if resp.status == 403:
                    raise PGEAuthorizationError("Access forbidden")
                if resp.status in (502, 503, 504):
                    exclude.add(origin)
                    hosts.mark_failure(origin, status=resp.status)
                    last_error = PGEConnectionError(host_detail(f"HTTP {resp.status}", url))
                    continue
                if resp.status != 200:
                    body = await resp.text()
                    _LOGGER.debug(
                        "Bill PDF download failed with HTTP %s (body length %s)",
                        resp.status,
                        len(body),
                    )
                    raise PGEConnectionError(host_detail(f"HTTP {resp.status}", url))

                data = await resp.read()
                if not data:
                    return None
                if len(data) > BILL_PDF_MAX_BYTES:
                    raise PGEConnectionError(f"PDF exceeds {BILL_PDF_MAX_BYTES} byte safety limit")
                if not data.startswith(b"%PDF-"):
                    text = data.decode("utf-8", errors="ignore").strip().lower()
                    if not text or "not found" in text:
                        return None
                    raise PGEConnectionError("Response is not a PDF")
                hosts.mark_success(origin, reason="bill PDF download succeeded")
                return data
        except (TimeoutError, aiohttp.ClientError) as exc:
            exclude.add(origin)
            hosts.mark_failure(origin, status=None)
            last_error = PGEConnectionError(host_detail(f"Connection failed ({type(exc).__name__})", url))
            continue

    raise last_error or PGEConnectionError(
        host_detail("PGE API host unavailable", url or bill_pdf_url(hosts.endpoint_origin()))
    )


async def async_write_bill_pdf(
    hass: HomeAssistant,
    account_key: str,
    bill_date: str | date,
    form: BillPdfForm,
    data: bytes,
) -> BillPdfFileRecord:
    """Atomically write validated PDF bytes under ``<config>/pge_energy/.../bills/``."""
    validate_bill_pdf_response(data)
    filename = bill_pdf_relpath(bill_date, form)
    bills_dir = _bills_dir(hass, account_key)
    await hass.async_add_executor_job(_write_bill_pdf_sync, bills_dir, filename, data)
    return BillPdfFileRecord(
        form=form.value,
        relpath=bill_pdf_full_relpath(account_key, bill_date, form),
        source_sha256=sha256_pdf(data),
        byte_size=len(data),
        page_count=None,
        fetched_at=datetime.now(UTC).isoformat(),
    )


async def async_read_bill_pdf(
    hass: HomeAssistant,
    account_key: str,
    relpath: str,
) -> bytes:
    """Read a retained bill PDF after path traversal checks."""
    path = _resolve_bill_pdf_path(hass, account_key, relpath)
    return await hass.async_add_executor_job(path.read_bytes)


async def async_gc_bill_pdf_files(
    hass: HomeAssistant,
    account_key: str,
    keep_relpaths: set[str],
) -> None:
    """Delete retained PDFs outside ``keep_relpaths`` matching the integration pattern."""
    bills_dir = _bills_dir(hass, account_key)
    await hass.async_add_executor_job(_gc_bill_pdf_files_sync, bills_dir, account_key, keep_relpaths)


def _validate_account_key(account_key: str) -> None:
    if not isinstance(account_key, str) or not _ACCOUNT_KEY_RE.fullmatch(account_key):
        raise ValueError("invalid account_key")


def _validate_bill_date(bill_date: str) -> None:
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", bill_date):
        raise ValueError("invalid bill_date")
    date.fromisoformat(bill_date)


def _validate_form_value(form: str) -> None:
    if form not in {BillPdfForm.DETAILED.value, BillPdfForm.SIMPLIFIED.value}:
        raise ValueError("invalid bill_pdf form")


def _storage_root(hass: HomeAssistant) -> Path:
    """Private (never web-served) root: ``<config>/pge_energy``."""
    return Path(hass.config.path(_BILL_PDF_ROOT)).resolve()


def _legacy_bills_dir(hass: HomeAssistant, account_key: str) -> Path:
    _validate_account_key(account_key)
    return Path(hass.config.path(_LEGACY_WWW_DIR)) / _BILL_PDF_ROOT / account_key / _BILLS_SUBDIR


def _bills_dir(hass: HomeAssistant, account_key: str) -> Path:
    _validate_account_key(account_key)
    root = _storage_root(hass)
    bills_dir = (root / account_key / _BILLS_SUBDIR).resolve()
    if not bills_dir.is_relative_to(root):
        raise ValueError("bill PDF path escapes storage root")
    return bills_dir


async def async_migrate_legacy_bill_pdfs(hass: HomeAssistant, account_key: str) -> int:
    """Move PDFs out of the unauthenticated ``www/`` tree. Returns files moved."""
    legacy_dir = _legacy_bills_dir(hass, account_key)
    bills_dir = _bills_dir(hass, account_key)
    return await hass.async_add_executor_job(_migrate_legacy_bill_pdfs_sync, legacy_dir, bills_dir)


def _migrate_legacy_bill_pdfs_sync(legacy_dir: Path, bills_dir: Path) -> int:
    if not legacy_dir.is_dir() or legacy_dir.is_symlink():
        return 0
    moved = 0
    for entry in sorted(legacy_dir.iterdir()):
        if entry.is_symlink() or not entry.is_file() or not _FILENAME_RE.fullmatch(entry.name):
            continue
        bills_dir.mkdir(parents=True, exist_ok=True)
        with contextlib.suppress(OSError):
            os.chmod(bills_dir, 0o700)
        dest = bills_dir / entry.name
        try:
            if dest.exists():
                entry.unlink()
            else:
                shutil.move(str(entry), str(dest))
                with contextlib.suppress(OSError):
                    os.chmod(dest, 0o600)
            moved += 1
        except OSError:
            _LOGGER.warning("Could not move a legacy bill PDF out of www/; delete it manually")
    # Drop now-empty legacy directories (bills/, <account_key>/, pge_energy/).
    for directory in (legacy_dir, legacy_dir.parent, legacy_dir.parent.parent):
        with contextlib.suppress(OSError):
            directory.rmdir()
    if moved:
        _LOGGER.warning(
            "Moved %s bill PDF(s) out of www/ (unauthenticated /local/) into private storage",
            moved,
        )
    return moved


def _resolve_bill_pdf_path(hass: HomeAssistant, account_key: str, relpath: str) -> Path:
    _validate_account_key(account_key)
    filename = Path(relpath).name
    if not _FILENAME_RE.fullmatch(filename):
        raise ValueError("invalid bill PDF relpath")
    expected_relpath = bill_pdf_full_relpath(
        account_key,
        _bill_date_from_filename(filename),
        _form_from_filename(filename),
    )
    if relpath.replace("\\", "/") != expected_relpath:
        raise ValueError("relpath does not match account_key")
    bills_dir = _bills_dir(hass, account_key)
    target = (bills_dir / filename).resolve()
    if not target.is_relative_to(bills_dir):
        raise ValueError("bill PDF path escapes bills directory")
    if (bills_dir / filename).is_symlink():
        raise ValueError("bill PDF symlinks are not allowed")
    if not target.is_file():
        raise FileNotFoundError(filename)
    return target


def _bill_date_from_filename(filename: str) -> str:
    return filename.split("_", 1)[0]


def _form_from_filename(filename: str) -> str:
    stem = filename.removesuffix(".pdf")
    return stem.rsplit("_", 1)[1]


def _write_bill_pdf_sync(bills_dir: Path, filename: str, data: bytes) -> None:
    if not _FILENAME_RE.fullmatch(filename):
        raise ValueError("invalid bill PDF filename")
    bills_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(bills_dir, 0o700)
    dest = bills_dir / filename
    fd, tmp_name = tempfile.mkstemp(prefix=f".{filename}.", dir=str(bills_dir))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, dest)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name)
        raise


def _gc_bill_pdf_files_sync(
    bills_dir: Path,
    account_key: str,
    keep_relpaths: set[str],
) -> None:
    if not bills_dir.is_dir():
        return
    for entry in bills_dir.iterdir():
        if not entry.is_file() or entry.is_symlink():
            continue
        filename = entry.name
        if not _FILENAME_RE.fullmatch(filename):
            continue
        relpath = bill_pdf_full_relpath(
            account_key,
            _bill_date_from_filename(filename),
            _form_from_filename(filename),
        )
        if relpath in keep_relpaths:
            continue
        with contextlib.suppress(OSError):
            entry.unlink()


class BillPdfView(HomeAssistantView):
    """Serve retained bill PDFs to authenticated admin users only."""

    url = BILL_PDF_VIEW_URL
    name = "api:pge_energy:bill_pdf"
    requires_auth = True

    async def get(self, request: web.Request, account_key: str, filename: str) -> web.Response:
        user = request.get(KEY_HASS_USER)
        if user is None or not user.is_admin:
            raise web.HTTPUnauthorized
        hass: HomeAssistant = request.app["hass"]
        try:
            relpath = bill_pdf_full_relpath(
                account_key,
                _bill_date_from_filename(filename),
                _form_from_filename(filename),
            )
            data = await async_read_bill_pdf(hass, account_key, relpath)
        except (ValueError, IndexError, FileNotFoundError, OSError) as exc:
            raise web.HTTPNotFound from exc
        return web.Response(
            body=data,
            content_type="application/pdf",
            headers={
                "Content-Disposition": f'inline; filename="{filename}"',
                "Cache-Control": "no-store, private",
                "X-Content-Type-Options": "nosniff",
            },
        )
