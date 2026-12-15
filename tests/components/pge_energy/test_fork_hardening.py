"""Regression tests for the security/robustness fixes made in this fork."""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import voluptuous as vol
from aiohttp import web

import custom_components.pge_energy as integration
from custom_components.pge_energy import bill_pdf, portal_auth
from custom_components.pge_energy.api_host import ApiHostResolver
from custom_components.pge_energy.auth import PGEAuthManager, mask_email
from custom_components.pge_energy.bill_pdf_models import BillPdfForm
from custom_components.pge_energy.config_flow import PGEOptionsFlow
from custom_components.pge_energy.const import (
    CONF_ACCOUNT_ID,
    CONF_ACCOUNT_KEY,
    CONF_EMAIL,
    CONF_PASSWORD,
    DOMAIN,
    PGE_API_HOSTS,
)
from custom_components.pge_energy.coordinator import PGECoordinator
from custom_components.pge_energy.exceptions import (
    PGEAuthenticationError,
    PGEConnectionError,
    PGERateLimitError,
)
from custom_components.pge_energy.portal_auth import PortalAuthResult, async_login_or_refresh

ACCOUNT_KEY = "abcd1234abcd1234"
PDF = b"%PDF-1.4\n%fake\n"


def _hass(tmp_path: Path) -> MagicMock:
    hass = MagicMock()
    hass.config.path = lambda *parts: str(tmp_path.joinpath(*parts))

    async def _executor(func, *args):
        return func(*args)

    hass.async_add_executor_job = _executor
    return hass


# ---------------------------------------------------------------- bill PDFs


@pytest.mark.asyncio
async def test_bill_pdf_is_written_outside_www(tmp_path: Path) -> None:
    hass = _hass(tmp_path)
    with patch.object(bill_pdf, "validate_bill_pdf_response"):
        record = await bill_pdf.async_write_bill_pdf(hass, ACCOUNT_KEY, "2026-11-05", BillPdfForm.DETAILED, PDF)

    stored = tmp_path / "pge_energy" / ACCOUNT_KEY / "bills" / "2026-11-05_detailed.pdf"
    assert stored.read_bytes() == PDF
    assert not (tmp_path / "www").exists()
    assert record.relpath == f"pge_energy/{ACCOUNT_KEY}/bills/2026-11-05_detailed.pdf"
    assert await bill_pdf.async_read_bill_pdf(hass, ACCOUNT_KEY, record.relpath) == PDF


def test_bill_pdf_url_is_authenticated_api_path_not_local() -> None:
    url = bill_pdf.bill_pdf_view_url(f"pge_energy/{ACCOUNT_KEY}/bills/2026-11-05_detailed.pdf")
    assert url == f"/api/pge_energy/bill_pdf/{ACCOUNT_KEY}/2026-11-05_detailed.pdf"
    assert not url.startswith("/local/")
    for bad in (
        "pge_energy/../bills/2026-11-05_detailed.pdf",
        f"pge_energy/{ACCOUNT_KEY}/bills/../../secrets.yaml",
        f"other/{ACCOUNT_KEY}/bills/2026-11-05_detailed.pdf",
        "2026-11-05_detailed.pdf",
    ):
        with pytest.raises(ValueError):
            bill_pdf.bill_pdf_view_url(bad)


@pytest.mark.parametrize("key", ["", "..", "a/b", "a\\b", "a b", "x" * 65, "a.b"])
def test_account_key_is_strictly_validated(key: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        bill_pdf._bills_dir(_hass(tmp_path), key)


@pytest.mark.asyncio
async def test_legacy_www_pdfs_are_moved_to_private_storage(tmp_path: Path) -> None:
    hass = _hass(tmp_path)
    legacy = tmp_path / "www" / "pge_energy" / ACCOUNT_KEY / "bills"
    legacy.mkdir(parents=True)
    (legacy / "2026-10-05_detailed.pdf").write_bytes(PDF)
    (legacy / "2026-11-05_simplified.pdf").write_bytes(PDF)

    moved = await bill_pdf.async_migrate_legacy_bill_pdfs(hass, ACCOUNT_KEY)

    assert moved == 2
    private = tmp_path / "pge_energy" / ACCOUNT_KEY / "bills"
    assert sorted(p.name for p in private.iterdir()) == ["2026-10-05_detailed.pdf", "2026-11-05_simplified.pdf"]
    # Nothing is left under the unauthenticated /local/ tree.
    assert not (tmp_path / "www" / "pge_energy").exists()
    assert await bill_pdf.async_migrate_legacy_bill_pdfs(hass, ACCOUNT_KEY) == 0


@pytest.mark.asyncio
async def test_legacy_migration_leaves_unrelated_files_alone(tmp_path: Path) -> None:
    hass = _hass(tmp_path)
    legacy = tmp_path / "www" / "pge_energy" / ACCOUNT_KEY / "bills"
    legacy.mkdir(parents=True)
    (legacy / "notes.txt").write_text("mine")
    assert await bill_pdf.async_migrate_legacy_bill_pdfs(hass, ACCOUNT_KEY) == 0
    assert (legacy / "notes.txt").read_text() == "mine"


def _request(hass: MagicMock, user: object | None) -> MagicMock:
    request = MagicMock()
    request.app = {"hass": hass}
    request.get = lambda key, default=None: user if key == bill_pdf.KEY_HASS_USER else default
    return request


@pytest.mark.asyncio
async def test_bill_pdf_view_requires_admin_and_serves_only_known_files(tmp_path: Path) -> None:
    hass = _hass(tmp_path)
    with patch.object(bill_pdf, "validate_bill_pdf_response"):
        await bill_pdf.async_write_bill_pdf(hass, ACCOUNT_KEY, "2026-11-05", BillPdfForm.DETAILED, PDF)
    view = bill_pdf.BillPdfView()
    assert view.requires_auth is True
    name = "2026-11-05_detailed.pdf"

    for user in (None, SimpleNamespace(is_admin=False)):
        with pytest.raises(web.HTTPUnauthorized):
            await view.get(_request(hass, user), ACCOUNT_KEY, name)

    admin = SimpleNamespace(is_admin=True)
    response = await view.get(_request(hass, admin), ACCOUNT_KEY, name)
    assert response.body == PDF
    assert response.content_type == "application/pdf"
    assert response.headers["Cache-Control"] == "no-store, private"

    for key, filename in (
        (ACCOUNT_KEY, "2026-12-05_detailed.pdf"),
        (ACCOUNT_KEY, "..%2f..%2fsecrets.yaml"),
        (ACCOUNT_KEY, "secrets.yaml"),
        ("..", name),
        ("ffffffffffffffff", name),
    ):
        with pytest.raises(web.HTTPNotFound):
            await view.get(_request(hass, admin), key, filename)


# ---------------------------------------------------------------- credentials


def _result(refresh: str | None = "r2") -> PortalAuthResult:
    return PortalAuthResult(
        access_token="bearer",
        encrypted_person_id="enc",
        account_ids=["1"],
        expires_at=None,
        refresh_credential=refresh,
    )


@pytest.mark.asyncio
async def test_renewal_prefers_refresh_token_and_does_not_send_password() -> None:
    with (
        patch.object(portal_auth, "_refresh_with_cognito_token", AsyncMock(return_value=_result())) as refresh,
        patch.object(portal_auth, "_login_with_password", AsyncMock()) as login,
    ):
        await async_login_or_refresh(email="u@example.com", password="pw", refresh_credential="r1")
    refresh.assert_awaited_once()
    login.assert_not_called()


@pytest.mark.asyncio
async def test_rejected_refresh_token_falls_back_to_password() -> None:
    with (
        patch.object(portal_auth, "_refresh_with_cognito_token", AsyncMock(side_effect=PGEAuthenticationError("x"))),
        patch.object(portal_auth, "_login_with_password", AsyncMock(return_value=_result())) as login,
    ):
        result = await async_login_or_refresh(email="u@example.com", password="pw", refresh_credential="r1")
    login.assert_awaited_once()
    assert result.access_token == "bearer"


@pytest.mark.asyncio
@pytest.mark.parametrize("error", [PGERateLimitError("slow", retry_after=60.0), PGEConnectionError("down")])
async def test_throttle_or_outage_on_refresh_never_sends_password(error: Exception) -> None:
    with (
        patch.object(portal_auth, "_refresh_with_cognito_token", AsyncMock(side_effect=error)),
        patch.object(portal_auth, "_login_with_password", AsyncMock()) as login,
        pytest.raises(type(error)),
    ):
        await async_login_or_refresh(email="u@example.com", password="pw", refresh_credential="r1")
    login.assert_not_called()


@pytest.mark.asyncio
async def test_first_login_without_refresh_token_uses_password() -> None:
    with (
        patch.object(portal_auth, "_refresh_with_cognito_token", AsyncMock()) as refresh,
        patch.object(portal_auth, "_login_with_password", AsyncMock(return_value=_result())) as login,
    ):
        await async_login_or_refresh(email="u@example.com", password="pw", refresh_credential=None)
    refresh.assert_not_called()
    login.assert_awaited_once()


def test_rate_limit_log_masks_email(caplog: pytest.LogCaptureFixture) -> None:
    assert mask_email("Jane.Doe@Example.com") == "j***@example.com"
    assert mask_email(None) == "unknown"
    manager = PGEAuthManager("t", "enc", "123", email="jane.doe@example.com", password="pw")
    with caplog.at_level(logging.WARNING):
        manager.mark_cognito_rate_limited(60)
    assert "jane.doe" not in caplog.text
    assert "j***@example.com" in caplog.text


def _options_flow(entry_data: dict) -> tuple[PGEOptionsFlow, MagicMock]:
    flow = PGEOptionsFlow()
    entry = MagicMock()
    entry.entry_id = "entry1"
    entry.options = {}
    entry.data = entry_data
    flow.hass = MagicMock()
    flow.handler = "entry1"
    flow.hass.config_entries.async_get_known_entry = MagicMock(return_value=entry)
    flow.hass.config_entries.async_update_entry = MagicMock()
    flow.hass.config_entries.async_reload = AsyncMock()
    return flow, entry


@pytest.mark.asyncio
async def test_blank_password_in_credentials_form_keeps_stored_password() -> None:
    flow, _entry = _options_flow(
        {
            CONF_ACCOUNT_ID: "1071234567",
            CONF_EMAIL: "user@example.com",
            CONF_PASSWORD: "saved-secret",
            CONF_ACCOUNT_KEY: ACCOUNT_KEY,
        }
    )
    with (
        patch.object(portal_auth, "async_login_or_refresh", AsyncMock(return_value=_result())) as login,
        patch("custom_components.pge_energy.config_flow._async_discover_billing_ids", AsyncMock(return_value={})),
    ):
        result = await flow.async_step_credentials({CONF_ACCOUNT_ID: "1071234567", CONF_EMAIL: "user@example.com"})
    assert result["type"] == "abort"
    assert login.await_args.kwargs["password"] == "saved-secret"
    saved = flow.hass.config_entries.async_update_entry.call_args.kwargs["data"]
    assert saved[CONF_PASSWORD] == "saved-secret"


@pytest.mark.asyncio
async def test_password_required_when_none_is_stored() -> None:
    flow, _entry = _options_flow({CONF_ACCOUNT_ID: "1071234567", CONF_EMAIL: "user@example.com"})
    result = await flow.async_step_credentials()
    marker = next(f for f in result["data_schema"].schema if getattr(f, "schema", f) == CONF_PASSWORD)
    assert isinstance(marker, vol.Required)


# ---------------------------------------------------------------- API hosts


def test_guessed_hosts_are_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PGE_API_HOST_ALLOW_GUESSED", raising=False)
    resolver = ApiHostResolver()
    assert resolver.candidates() == list(PGE_API_HOSTS)
    monkeypatch.setenv("PGE_API_HOST_ALLOW_GUESSED", "1")
    assert "https://api-gw.portlandgeneral.com" in ApiHostResolver().candidates()


@pytest.mark.parametrize(
    "stored",
    ["https://evil.example", "https://gw.portlandgeneral.com", "http://api.portlandgeneral.com", 7, None],
)
def test_restore_never_adds_an_untrusted_host_as_candidate(monkeypatch: pytest.MonkeyPatch, stored: object) -> None:
    monkeypatch.delenv("PGE_API_HOST_ALLOW_GUESSED", raising=False)
    resolver = ApiHostResolver()
    resolver.restore({"sticky": stored, "last_known_good": stored})
    assert resolver.sticky is None
    assert resolver.candidates() == list(PGE_API_HOSTS)


def test_restore_rejects_foreign_host_even_with_guessing_enabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PGE_API_HOST_ALLOW_GUESSED", "1")
    resolver = ApiHostResolver()
    resolver.restore({"last_known_good": "https://evil.example"})
    assert all(origin.endswith(".portlandgeneral.com") for origin in resolver.candidates())


# ---------------------------------------------------------------- services


def _capture_services() -> tuple[MagicMock, dict]:
    hass = MagicMock()
    registered: dict = {}

    def _register(_hass, domain, name, func, schema=None):
        assert domain == DOMAIN
        registered[name] = (func, schema)

    with patch.object(integration, "async_register_admin_service", side_effect=_register):
        integration._async_setup_services(hass)
    return hass, registered


def test_all_services_are_admin_only() -> None:
    hass, registered = _capture_services()
    assert set(registered) == {
        "refresh",
        "backfill",
        "retry_failed_ranges",
        "reset_import_checkpoint",
        "download_bill_pdf",
        "reparse_bill_pdfs",
        "set_ptr_event",
        "clear_ptr_event",
        "acknowledge_ptr_event",
    }
    hass.services.async_register.assert_not_called()


@pytest.mark.asyncio
async def test_refresh_all_skips_non_entry_domain_data() -> None:
    hass, registered = _capture_services()
    first = MagicMock(spec=PGECoordinator)
    first.sync_job_in_progress = False
    second = MagicMock(spec=PGECoordinator)
    second.sync_job_in_progress = False
    hass.data = {
        DOMAIN: {
            "entry1": first,
            f"{DOMAIN}_tariff_updater": object(),  # no sync_job_in_progress attribute
            "cognito_rate_limit_until": {},
            "entry2": second,
        }
    }
    refresh, _schema = registered["refresh"]
    with patch.object(integration, "async_start_manual_refresh", AsyncMock(return_value=None)) as start:
        await refresh(SimpleNamespace(data={}))
    assert [call.args[1] for call in start.await_args_list] == ["entry1", "entry2"]
