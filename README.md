# ShiftOTP Backend (Django)

ShiftOTP-BE is the core API service powering the [ShiftOTP](https://github.com/kenchou2006/ShiftOTP-FE) platform. Built with **Django** and **Django REST Framework**, it provides a secure, group-shared vault for managing One-Time Passwords (TOTP).

### ✨ Key Features
* **Group-Shared Vaults**: Add OTP entries and securely share access with team members or family via group-based permissions.
* **Encrypted at Rest**: OTP secrets are encrypted using Fernet (`cryptography`) with a dedicated key setup, ensuring maximum security even in the event of a database dump.
* **Passkey Authentication**: Native WebAuthn integration (`pywebauthn`) for secure, passwordless authentication and direct JWT issuance.
* **Clock-Aligned Caching**: Built-in Redis caching perfectly synchronized with 30-second TOTP code rotations.
* **Google Authenticator Export**: Securely export your entries into a `otpauth-migration://` QR code format native to Google Authenticator.

Pairs with the [ShiftOTP-FE](https://github.com/kenchou2006/ShiftOTP-FE) (Angular).

## Roles & permissions

| Role | Manage OTP entries | Manage groups | Manage members | View codes |
|---|---|---|---|---|
| Superuser (`is_superuser`) | ✅ | ✅ | ✅ | All |
| Admin (`is_staff`) | ❌ | View | ✅ (add / remove) | Own groups |
| Group admin (membership role = admin) | ❌ | View own groups | ✅ (own groups) | Own groups |
| Regular user | ❌ | View own groups | ❌ | Own groups |

OTP secrets are write-only — no API ever returns them, with one deliberate
exception: bulk **export** (superuser-only, see below), which exists
specifically to let secrets leave the vault on purpose. They're also
encrypted at rest (see below), so a database dump alone isn't enough to
regenerate anyone's codes.

## Core design

- **Encrypted secrets at rest**: `OtpEntry.secret` uses a custom
  `EncryptedTextField` (`otp/fields.py`, Fernet via `cryptography`) instead
  of storing the base32 TOTP seed as plaintext. The encryption key(s) come
  from `FIELD_ENCRYPTION_KEYS` — a separate secret from `SECRET_KEY`, so a
  Django-level key leak doesn't also unlock every stored OTP secret.
  Comma-separate multiple keys to rotate: the first encrypts new values, all
  are tried when decrypting.
- **Google Authenticator-compatible export**: `POST /api/otp/entries/export/`
  (superuser-only, still bounded by the same group-visibility rules as
  everyone else) encodes the requested entries into a
  `otpauth-migration://offline?data=...` link — the same format GA's own
  "Export accounts" feature produces — so a real Google Authenticator app
  can scan the resulting QR to import them. `otp/auth_migration.py`
  hand-rolls the small protobuf subset that message needs (mirrored on the
  frontend for import); entries whose digit count GA's format can't
  represent (only 6 or 8) are skipped rather than exported wrong.
- **Clock-aligned Redis caching**: codes are cached as
  `otp:code:{entry_id}:{time_step}` with a TTL equal to the seconds remaining
  until the next period boundary (a 30-second period expires exactly at :00 /
  :30 on the system clock), so the cache rolls over in perfect sync with code
  rotation.
- **Expired JWT cleanup**: built on `djangorestframework-simplejwt` with the
  token blacklist app. Every time a client obtains or refreshes a token pair,
  expired `OutstandingToken` rows are purged automatically
  (`BlacklistedToken` rows cascade), so stale keys never accumulate in the
  database.
- **Passkeys**: WebAuthn registration and login implemented with
  `pywebauthn`. Challenges are stored in Redis (5-minute TTL) and a
  successful passkey login issues a JWT pair directly.

## Local development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python manage.py migrate
python manage.py createsuperuser
python manage.py runserver
```

Without `DATABASE_URL` / `REDIS_URL` set, the app falls back to SQLite and
an in-memory cache.

Run tests with `python manage.py test`.

## API overview

```
POST   /api/auth/token/                    Sign in (username/password) → access/refresh
POST   /api/auth/token/refresh/            Refresh (purges expired tokens)
GET    /api/auth/me/                       Current user
PATCH  /api/auth/me/                       Update own profile (name, email)
POST   /api/auth/me/password/              Change own password (requires current password)
GET    /api/auth/users/                    List users (admin+)
POST   /api/auth/users/                    Create user (superuser)
PATCH  /api/auth/users/{id}/               Update user / reset password (superuser)
DELETE /api/auth/users/{id}/               Delete user (superuser)

GET    /api/auth/passkey/credentials/      My passkeys
DELETE /api/auth/passkey/credentials/{id}/ Delete a passkey
POST   /api/auth/passkey/register/options/ Passkey registration: get options
POST   /api/auth/passkey/register/verify/  Passkey registration: verify
POST   /api/auth/passkey/login/options/    Passkey login: get options
POST   /api/auth/passkey/login/verify/     Passkey login: verify → JWT pair

GET    /api/otp/codes/                     All visible codes (with expiry), in the user's custom order
PUT    /api/otp/codes/order/               Save the user's display order (list of entry ids)
GET    /api/otp/entries/                   Visible OTP entries
POST   /api/otp/entries/                   Create entry (superuser)
GET    /api/otp/entries/{id}/code/         Code for one entry
POST   /api/otp/entries/export/            Bulk export as an otpauth-migration:// link (superuser)
GET    /api/otp/groups/                    Groups
POST   /api/otp/groups/                    Create group (superuser)
GET    /api/otp/groups/{id}/members/       List members
POST   /api/otp/groups/{id}/members/       Add member (admin / group admin)
DELETE /api/otp/groups/{id}/members/{mid}/ Remove member
```

## Deploying to Vercel

1. Import this repo — Vercel builds `api/index.py` with `@vercel/python`
   per `vercel.json`.
2. Set the environment variables (see `.env.example`):
   - `DATABASE_URL` — Postgres via psycopg2-binary (Neon / Supabase /
     Vercel Postgres)
   - `REDIS_URL` — e.g. Upstash (`rediss://` for TLS)
   - `DJANGO_SECRET_KEY`, `DJANGO_DEBUG=false`, `DJANGO_ALLOWED_HOSTS`
   - `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGINS` — the frontend domain (passkeys
     are bound to it)
   - `CORS_ALLOWED_ORIGINS` — the frontend URL
3. Migrations don't run automatically in a serverless environment — run them
   locally against the production database:
   `DATABASE_URL=... python manage.py migrate`
4. The Django admin's static files require `python manage.py collectstatic`
   (affects the admin UI only, not the API).
