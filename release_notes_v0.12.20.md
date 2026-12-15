# v0.12.20 — Security hardening (fork)

**Release type:** PATCH

## Why this update

A code review of v0.12.19 found several places where account data or credentials were more exposed than they needed to be.

## Changes

- **Bill PDFs are private.** Statements are stored under `<config>/pge_energy/<account_key>/bills/` instead of `www/`, so they are no longer reachable at `/local/…` without login. They are served only to authenticated admins through `/api/pge_energy/bill_pdf/…`; the panel opens them with a 60-second signed URL. PDFs left under `www/pge_energy/` by earlier versions are moved at startup.
- **Password is sent less often.** Token renewal uses the Cognito refresh token first and falls back to email/password only when that token is rejected. Throttle and connection errors never trigger the fallback.
- **Saved password is never sent to the browser.** Configure → Update credentials no longer pre-fills it; leave the field blank to keep the saved password.
- **Services are admin-only.**
- **`pge_energy.refresh` without `entry_id`** no longer fails on non-entry domain data and refreshes every account.
- **Persisted API host state is validated** before a restored host can receive credentials. Host guessing itself is unchanged.
- **Tariff PDFs are parsed off the event loop.**
- **Login email is masked in logs.**

## Unchanged

Removing the integration still purges its external statistics, and the PGE password is still stored in the Home Assistant config entry.
