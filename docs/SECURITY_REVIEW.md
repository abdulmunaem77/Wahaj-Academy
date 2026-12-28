# Code & security review — WAHJ Academy

Method: static analysis (bandit, pyflakes, pip-audit), manual line-by-line review of auth / payments / admin / mail / config / backup code,
adversarial probes (`tests/test_probe_edge.py`), regression tests for every defect (`tests/test_review_fixes.py`), and the whole
suite on **SQLite and PostgreSQL 16** (PostgreSQL exposed three defects SQLite hid). Each fix below has a test that failed before the fix.

## Defects found and fixed
| # | Severity | Problem | Fix |
|---|---|---|---|
| 1 | **High** | Other sessions stayed valid after a password change / reset (a stolen session survived) | Sessions are bound to a keyed fingerprint of the password hash; changing or resetting the password invalidates every other session (the device that changed it stays signed in) |
| 2 | **High** | SMTP used `smtplib`'s default TLS context, which **does not verify certificates** (credentials and reset links open to MITM) | `ssl.create_default_context()` for STARTTLS and SMTPS |
| 3 | **High** | The last workshop seats could be sold twice under concurrent requests | Row lock (`SELECT … FOR UPDATE`) + recount inside the transaction. Proven: without the lock the concurrency test fails 5/5, with it passes 5/5 |
| 4 | Medium | Password-reset/verification tokens embedded the last 10 characters of the password hash (readable in the e-mailed link) | Token carries only a keyed HMAC fingerprint; comparison is constant-time |
| 5 | Medium | Reset/verification e-mails could be built from a forged `Host` header (link poisoning) | Production + e-mail now refuses to start without `PUBLIC_BASE_URL`; `TRUSTED_HOSTS` supported |
| 6 | Medium | Mailbox flooding: `/forgot-password` and `/register` were limited per IP only | Additional per-target-e-mail limit (3/hour) |
| 7 | Medium | NUL byte (`\\x00`) in any field/query caused HTTP 500 on PostgreSQL | Requests containing NUL are rejected with 400 |
| 8 | Medium | Huge `?page=` or huge numeric IDs caused HTTP 500 (SQL integer overflow) — public and admin routes | Clamped `page_arg()`; global `SafeInt` URL converter → 404 |
| 9 | Medium | Absurd dates (year 0001 / 9999) crashed booking (student-triggerable) and admin workshop forms | Year range validation (2000–2100) |
| 10 | Medium | Cancel → re-enrol of an **already paid** course/workshop left the student stuck in "pending" with a confirmed payment | Re-activates immediately; no second payment |
| 11 | Low | Backup files/dir briefly created with default umask before `chmod` | Created under `umask 077`; directory 0700 |
| 12 | Low | Certificate codes still used the old brand prefix and only 40 bits of entropy | `WJ-` + 64 bits; duplicate-issue race handled |
| 13 | Low | On Vercel a missing `SECRET_KEY` silently fell back to a per-instance random key; proxy count defaulted to 0 (all users shared one rate-limit IP) | `SECRET_KEY` mandatory on Vercel; `TRUSTED_PROXY_COUNT` defaults to 1 there |
| 14 | Low | SQLite ignored foreign keys, masking integrity bugs in development | `PRAGMA foreign_keys=ON` for SQLite connections |
| 15 | Low | `site_text()` issued one query per call (≈6 per page); unused imports | Per-request cache; pyflakes clean |

## Checked and found sound (guarded by tests)
CSRF on every state change · open-redirect filter · SQL injection (parameterised, LIKE-escaped) · XSS (autoescape; the only `|safe` is the
server-generated QR SVG; no inline script/style under CSP) · IDOR on payments/bookings/notifications/reviews · mass assignment on
`/account` and `/register` · RBAC on every admin route and mutation · owner immutability · deactivated users cut off immediately ·
static path traversal · HTTP verb tampering · tampered / legacy session cookies · no secrets or database files in Git history ·
`pip-audit`: no known vulnerabilities · bandit's 3 notices are false positives (escaped `Markup`, inspector-supplied table names, Vercel `/tmp` fallback).

## Residual risks (design trade-offs, not fixed)
* **Account lock-out is per account**: someone who knows the owner's e-mail can keep it locked (5 bad tries → 15 min). Mitigate with an IP allow-list or WAF on `/admin`, or add CAPTCHA.
* `/forgot-password` timing can reveal whether an account exists *when SMTP is enabled* (mail is sent synchronously). Move mail to a background queue to remove it.
* TOTP secrets are stored unencrypted in the database (protect DB access and backups).
* "E-mail already registered" is disclosed at sign-up (usability over enumeration resistance).
* Rate-limit counters in `memory://` are per process — use Redis in production (tested).
* Course cards run one small query each for their rating (N+1, fine at this scale).
