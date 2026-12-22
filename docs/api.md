# API Reference

Base URL: `http://localhost:8080` (development) · `https://<your-domain>` (production)

All `/api/v1` endpoints require a valid CSRF token on state-mutating requests (see [CSRF](#csrf)). Responses are JSON unless noted otherwise.

## Authentication

Access tokens are issued as `httpOnly` cookies named `access_token`. They are not accessible from JavaScript and are sent automatically by the browser with each request to the same origin.

The `refresh_token` cookie is rotated on each successful `POST /api/v1/auth/refresh` call. Present the `X-CSRF-Token` header (obtained from the `csrf_token` cookie) on all state-mutating requests.

**Service accounts** send their `client_id` and `client_secret` as JSON to [`POST /api/v1/auth/token`](#post-apiv1authtoken) and use the returned token in the `Authorization` header.

---

## CSRF

On login, the server sets a `csrf_token` cookie that is readable by JavaScript (not `httpOnly`). All `POST`, `PATCH`, `PUT`, and `DELETE` requests to `/api/v1` must include:

```
X-CSRF-Token: <value of csrf_token cookie>
```

Requests without session cookies, such as API clients that send `Authorization: Bearer`, do not need it.

Failures are logged as `auth.csrf.failure` in the audit log.

---

## Rate Limits

| Limit group | Routes | Limit | Window |
|---|---|---|---|
| `login` | `/api/v1/auth/login`, `/auth/mfa/enroll`, `/auth/mfa/challenge`, WebAuthn login, `/auth/register`, `/auth/reset-password` | 10 req | 1 min per IP |
| `token` | `/oauth2/token`, `/oauth2/authorize`, `/oauth2/revoke`, `/oauth2/introspect`, `/oauth2/end_session`, `/api/v1/auth/token`, `/api/v1/auth/refresh` | 30 req | 1 min per IP |
| `global` | All routes (except `/health`, `/metrics`) | 300 req | 1 min per IP |
| `protected` | All authenticated `/api/v1` routes | 300 req | 1 min per IP |

When a limit is hit the server returns `429 Too Many Requests` with `Retry-After` and `X-RateLimit-Limit` / `X-RateLimit-Remaining` headers.

Rate limiting fails open when Redis is unavailable — requests are allowed without enforcement so a Redis outage does not take down login; each occurrence is logged and counted in the `zerotrust_ratelimit_fail_opens_total` metric.

---

## Error Format

All error responses follow this shape:

```json
{ "error": "<error_code>" }
```

Common error codes are documented per endpoint. The `500` case always returns `{"error":"internal_error"}`.

---

## Public Endpoints

These endpoints do not require authentication.

### `GET /health`

Dependency health check. Used by Docker Compose and load balancers.

**Response `200 OK`** (all checks pass):
```json
{
  "status": "ok",
  "service": "zerotrust",
  "checks": { "database": "ok", "redis": "ok" }
}
```

**Response `503 Service Unavailable`** (any check fails):
```json
{
  "status": "degraded",
  "service": "zerotrust",
  "checks": { "database": "ok", "redis": "error" }
}
```

### `GET /metrics`

Prometheus-format plain text metrics. Needs `Authorization: Bearer <METRICS_TOKEN>`, otherwise `401 unauthorized`. Without a configured `METRICS_TOKEN` the endpoint answers `404`, except with `DEV_MODE=true`, where it is open.

```
# HELP zerotrust_audit_write_failures_total Total audit log write failures.
# TYPE zerotrust_audit_write_failures_total counter
zerotrust_audit_write_failures_total 0
# HELP zerotrust_ratelimit_fail_opens_total Total requests allowed through without rate-limit enforcement because Redis was unavailable.
# TYPE zerotrust_ratelimit_fail_opens_total counter
zerotrust_ratelimit_fail_opens_total 0
```

### `GET /.well-known/jwks.json`

JWKS document for verifying access tokens. `Cache-Control: public, max-age=3600`. Key type (`kty`) and `alg` reflect the configured signing algorithm (`JWT_SIGNING_ALG`): `OKP`/Ed25519 for EdDSA, `EC`/P-256 for ES256, `RSA` for RS256.

### `GET /.well-known/openid-configuration`

OIDC discovery document. `Content-Type: application/json`.

### `GET /oauth2/clients/{client_id}`

Returns non-sensitive public metadata for a registered OIDC client (name, allowed scopes). Used by the consent UI.

---

## Authentication Endpoints (`/api/v1/auth`)

### `POST /api/v1/auth/login`

Rate limited: 10/min per IP.

**Request:**
```json
{
  "email": "user@example.com",
  "password": "…"
}
```

**Response `200 OK`** — standard login (no MFA):
```json
{
  "user_id": "uuid",
  "email": "user@example.com",
  "first_name": "…",
  "last_name": "…",
  "has_avatar": false,
  "locale": "en",
  "notify_security_emails": true,
  "roles": ["user"],
  "permissions": ["users:read"]
}
```
Sets `access_token`, `refresh_token`, and `csrf_token` cookies.

**Response `202 Accepted`** — MFA required:
```json
{ "mfa_required": true, "mfa_token": "<short-lived Redis-backed token>", "totp_enabled": true, "webauthn_enabled": false }
```
With `"mfa_enrollment_required": true` the account has no second factor yet: a 6-digit code was emailed and `POST /api/v1/auth/mfa/enroll` comes before the challenge.

**Error codes:**

| Code | HTTP | Meaning |
|---|---|---|
| `invalid_credentials` | 401 | Wrong email or password |
| `user_inactive` | 401 | Account is disabled |
| `account_locked` | 429 | Progressive lockout active; `Retry-After` header set |
| `mfa_enrollment_unavailable` | 503 | MFA must be set up, but the code could not be emailed or TOTP is switched off (`MFA_ENABLED=false`) |
| `high_risk_blocked` | 403 | Risk score exceeded block threshold and risk-based auth is enabled |
| `ip_not_allowed` | 403 | Source IP is not on the IP allowlist |
| `country_not_allowed` | 403 | Source country is not on the country allowlist |
| `device_not_allowed` | 403 | Device/browser fails device trust policy |

### `POST /api/v1/auth/mfa/enroll`

First-time TOTP setup for a login that returned `mfa_enrollment_required: true`. Rate limited: 10/min per IP. The emailed code is valid for 10 minutes and one attempt; after a wrong one the user has to sign in again.

**Request:**
```json
{ "mfa_token": "<token from login response>", "email_code": "123456" }
```

**Response `200 OK`:**
```json
{ "mfa_setup_secret": "…", "mfa_setup_url": "otpauth://totp/…", "mfa_recovery_codes": ["…"] }
```
Finish with `POST /api/v1/auth/mfa/challenge`, the same `mfa_token` and a code from the new app.

**Error codes:** `invalid_credentials` (401), `account_locked` (429).

### `POST /api/v1/auth/mfa/challenge`

Complete a login that returned `mfa_required: true`.

**Request:**
```json
{
  "mfa_token": "<token from login response>",
  "totp_code": "123456"
}
```

**Response `200 OK`**: `{ "ok": true }`. Sets cookies.

**Error codes:** `invalid_credentials` (401), `account_locked` (429, with `retry_after`).

### `POST /api/v1/auth/webauthn/login/begin`

Start a WebAuthn second-factor assertion for a user who completed password auth. Returns a `PublicKeyCredentialRequestOptions` JSON blob for the browser's `navigator.credentials.get()` call.

**Request:**
```json
{ "mfa_token": "<token from login response>" }
```

### `POST /api/v1/auth/webauthn/login/finish`

**Request:**
```json
{
  "mfa_token": "<token>",
  "ceremony_id": "<id from begin response>",
  "credential": { /* AuthenticatorAssertionResponse */ }
}
```

**Response `200 OK`**: same shape as successful login.

### `POST /api/v1/auth/webauthn/passwordless/begin`

Start a usernameless (discoverable credential) WebAuthn login. No request body required.

### `POST /api/v1/auth/webauthn/passwordless/finish`

**Request:**
```json
{
  "ceremony_id": "<id from begin>",
  "credential": { /* AuthenticatorAssertionResponse */ }
}
```

**Response `200 OK`**: same shape as successful login.

### `POST /api/v1/auth/token`

Issues an access token to a service account.

**Header:** `DPoP: <proof JWT>` binds the token to the client's key. It is optional, except for accounts with `dpop_required`.

**Request:**
```json
{ "grant_type": "client_credentials", "client_id": "svc_…", "client_secret": "…" }
```

**Response `200 OK`:** (`token_type` is `bearer` without a proof)
```json
{ "access_token": "…", "token_type": "DPoP", "expires_in": 300 }
```

A bound token is sent as `Authorization: DPoP <token>` (`Bearer` works too) together with a new proof for every request. That proof needs the `ath` claim: the base64url SHA-256 hash of the access token.

**Error codes:** `invalid_client` (401), `ip_not_allowed`, `country_not_allowed` (403), `dpop_proof_required` (400, the account only gets bound tokens), `invalid_dpop_proof` (400 here, 401 on other endpoints), `dpop_unavailable` (503, Redis is down, so a replayed proof could not be recognised).

### `POST /api/v1/auth/refresh`

Rotate the refresh token. The browser sends the `refresh_token` cookie automatically.

**Response `200 OK`**: sets new `access_token` and `refresh_token` cookies. No body.

**Error codes:** `no_refresh_token` (cookie absent), `invalid_refresh_token` (expired or revoked). Replaying a token revoked by rotation (`revoked_reason='rotation'`) is treated as theft and revokes all of the user's sessions; tokens revoked via logout, admin action, or cleanup simply fail.

### `POST /api/v1/auth/logout`

Revoke the current session, also when it is being refreshed at the same moment.

**Response `204 No Content`**: clears all auth cookies.

### `POST /api/v1/auth/register`

Create a new user account. Requires `REGISTRATION_ENABLED=true` (default: `false`).

**Request:**
```json
{ "email": "…", "password": "…", "first_name": "…", "last_name": "…" }
```

**Response `200 OK`**: same shape as successful login (auto-login after registration).

**Error codes:** `registration_disabled`, `email_taken`, `invalid_email`, `password_too_weak`.

### `POST /api/v1/auth/forgot-password`

Send a password reset email. Always returns `204` regardless of whether the email exists (prevents enumeration).

**Request:** `{ "email": "…" }`

### `POST /api/v1/auth/reset-password`

Consume a reset token and set a new password.

**Request:**
```json
{ "token": "<from email link>", "password": "…" }
```

**Response `200 OK`**: `{"ok": true}`. The token is consumed, all sessions and OIDC refresh tokens are revoked, and a security alert email is sent.

**Error codes** (400): `invalid_token` (unknown, used or expired), `password_reuse_forbidden`, `missing_fields`, and the password rule that was not met, such as `password_too_short`.

---

## OAuth2 / OIDC Endpoints

### `GET /oauth2/authorize`

Start the authorization code flow. Query parameters: `response_type=code`, `client_id`, `redirect_uri`, `scope`, `state`, `nonce`, `code_challenge`, `code_challenge_method`, `prompt`, `max_age`.

`max_age` counts from the time the user signed in, which the ID token carries as `auth_time`; refreshing the session does not change it. When `prompt=login` or `max_age` asks for a new sign-in, the login page returns to this endpoint with an added `reauth` parameter, so the user is asked once. The parameter names a record on the server; only another sign-in, made after the user was sent to the login page, satisfies it.

A client without a secret must send `code_challenge`; otherwise the user is sent back with `error=invalid_request`. A registered `redirect_uri` that breaks the [redirect URI rules](#admin--oidc-clients) answers `400 invalid_redirect_uri`.

Redirects to the frontend consent screen (`/oauth2/consent?request_id=…&client_id=…&scope=…`) if the user is authenticated, or to login first. The request itself stays on the server for 10 minutes. A signed-in user whose address or country is not allowed is sent back to `redirect_uri` with `error=access_denied`.

### `POST /oauth2/token`

Exchange an authorization code or a refresh token. Service accounts use [`POST /api/v1/auth/token`](#post-apiv1authtoken) instead.

**`authorization_code` grant:**
```
grant_type=authorization_code&code=…&redirect_uri=…&code_verifier=…
```
Basic Auth: `client_id:client_secret`

Confidential clients (every client created in the admin panel) must present their `client_secret`, also when they use PKCE. The client is authenticated before the code is consumed, so a failed attempt does not invalidate the code.

**`refresh_token` grant:**
```
grant_type=refresh_token&refresh_token=…
```
OIDC refresh tokens are single-use and rotated on every refresh within a grant family. Replaying an already-consumed token revokes the entire grant family and returns `invalid_grant` (RFC 6819 §5.2.2.3). Confidential clients must present their `client_secret` (Basic Auth or form parameter) on the refresh grant.

**Error contract:** OAuth2 protocol errors (invalid code, expired or reused token, …) return `400` with `invalid_grant` and an `error_description`. Internal failures return `500` with `server_error` and no `error_description`; details are logged server-side. The same split applies to the consent endpoint.

### `GET /oauth2/userinfo`

Returns claims for the authenticated user (requires a valid OIDC access token in the Authorization header). Internal RBAC `roles`/`groups` claims are first-party only and are never disclosed to external OIDC clients — neither in UserInfo nor in ID tokens. Returns `401 invalid_token` when the user was deactivated or signed out everywhere after the token was issued.

### `POST /oauth2/revoke`

Revoke an access or refresh token. A client can only revoke tokens issued to itself (audience-scoped per RFC 7009 §2.1); revocation of another client's token is silently ignored.

### `POST /oauth2/introspect`

Token introspection (RFC 7662). A client can only introspect tokens issued to itself; anything else returns `{"active": false}`, and so does a token of a deactivated user or of one who was signed out everywhere after it was issued.

### `GET|POST /oauth2/end_session`

RP-Initiated Logout. Invalidates the OIDC session and optionally redirects to `post_logout_redirect_uri`.

### `POST /api/v1/oauth2/consent`

Called by the frontend after the user approves or denies the authorization request. Issues the auth code on approval.

**Request:**
```json
{ "request_id": "<from the consent page address>", "client_id": "…", "scopes": ["openid"], "approved": true }
```
`client_id` and `scopes` repeat what the page showed and must match the stored request.

**Response `200 OK`:** `{ "redirect_url": "https://…" }`

**Error codes:** `invalid_authorization_request` (400, unknown, expired or already answered request, or it belongs to another user or an older sign-in), `mfa_unavailable` (503, the user's second factors could not be read), `unauthorized`, `invalid_token`, `user_inactive` (401), `ip_not_allowed`, `country_not_allowed`, `device_not_allowed` (403), `mfa_required` (403, the user has a second factor and no recent proof). A user with a second factor also needs the `refresh_token` cookie of an active session, otherwise the answer is `unauthorized` (401).

A request can be answered once. If the response is lost, start again at the client (see [security-model.md](security-model.md#oidc-authorization-requests)).

---

## User Profile Endpoints (authenticated)

These routes (together with `/sessions*`, `/mfa/*`, `/webauthn/*`, and `/users/{id}/avatar`) require a first-party user session token; service-account tokens are rejected with `403 forbidden`.

### `GET /api/v1/me`

Returns the current user's profile and permissions.

**Response:**
```json
{
  "user_id": "uuid",
  "email": "…",
  "first_name": "…",
  "last_name": "…",
  "has_avatar": false,
  "locale": "en",
  "notify_security_emails": true,
  "roles": ["user"],
  "permissions": ["users:read"]
}
```

### `PATCH /api/v1/me/profile`

Update display name.

**Request:** `{ "first_name": "…", "last_name": "…" }`

**Response**: same shape as `GET /me`.

**Error codes:** `invalid_profile` (names too long or contain invalid characters).

### `PATCH /api/v1/me/locale`

Change UI language. Triggers an audit event and a security alert email if the user's previous locale was different. Accepted values: `"en"`, `"tr"`.

**Request:** `{ "locale": "en" }`

**Response `204 No Content`**.

### `PATCH /api/v1/me/password`

Change the authenticated user's password. Revokes all sessions after success (including the current one — client must re-login).

**Request:**
```json
{ "current_password": "…", "new_password": "…" }
```

**Error codes:** `wrong_password`, `password_too_weak`.

### `PATCH /api/v1/me/notifications`

Opt in or out of security alert emails.

**Request:** `{ "notify_security_emails": true }`

**Response `204 No Content`**.

### `POST /api/v1/me/avatar`

Upload an avatar image. `multipart/form-data`, field name `avatar`. Max size: 2 MB. Accepted types: `image/jpeg`, `image/png` (detected by content sniffing, not extension).

**Response**: full user profile object.

### `GET /api/v1/me/avatar`

Returns the current user's avatar image. `404` if no avatar is set.

### `GET /api/v1/users/{id}/avatar`

Returns any user's avatar by user ID. Used by the admin panel to render user lists.

### `DELETE /api/v1/me/avatar`

Remove the avatar.

---

## Session Endpoints (authenticated)

### `GET /api/v1/sessions`

List the current user's active sessions. `is_current` marks the session of the login that the access token belongs to.

**Response:**
```json
[
  {
    "id": "uuid",
    "ip_address": "1.2.3.4",
    "user_agent": "Mozilla/5.0 …",
    "device_info": { "os": "macOS", "browser": "Chrome" },
    "created_at": "2026-01-01T00:00:00Z",
    "last_used_at": "2026-01-01T01:00:00Z",
    "is_current": true
  }
]
```

### `GET /api/v1/sessions/events`

Server-Sent Events stream. Emits `data: revoked` when the session of this stream is revoked, allowing the UI to force a re-login in real time, and `data: change` when another session of the user begins or ends. In addition, the stream emits a terminal `data: expired` when the authenticating access token expires and `data: revoked` when its JTI is blocklisted (e.g. after logout), then closes.

### `DELETE /api/v1/sessions`

Revoke all sessions except the current one, which is the session of the login that the access token belongs to.

**Response `204 No Content`**. `unauthorized` (401) when the current session has ended in the meantime, for example because another session signed it out at the same moment; nothing is revoked then. `invalid_request` (400) when a user token names no login. Service accounts are refused with 403, as on all session endpoints.

### `DELETE /api/v1/sessions/{id}`

Revoke a specific session by ID. A refresh gives a session a new ID; the old one keeps working until the hourly clean-up, and for at least 5 seconds.

---

## MFA Endpoints (authenticated)

### `GET /api/v1/mfa/status`

**Response:**
```json
{ "enabled": true, "supported": true }
```
If MFA is disabled server-side, `supported` is `false`.

### `POST /api/v1/mfa/setup`

Begin TOTP setup. Returns a `provisioning_uri` for the QR code and a `secret` for manual entry. Requires step-up MFA for users who already have MFA enabled.

**Response:**
```json
{ "secret": "…", "provisioning_uri": "otpauth://totp/…" }
```

**Error codes:** `too_many_attempts` (429, brute-force guard), `mfa_unavailable` (503, replay store unavailable — fails closed).

### `POST /api/v1/mfa/verify`

Confirm setup by providing the first TOTP code. Also returns single-use backup recovery codes. Requires step-up MFA for users who already have MFA enabled.

**Request:** `{ "code": "123456" }`

**Response:**
```json
{ "recovery_codes": ["aaaa-bbbb", "cccc-dddd", "…"] }
```

**Error codes:** `too_many_attempts` (429, brute-force guard), `mfa_unavailable` (503, replay store unavailable — fails closed).

### `POST /api/v1/mfa/disable`

Disable TOTP. Requires a valid current TOTP code and step-up MFA for users who already have MFA enabled.

**Request:** `{ "code": "123456" }`

**Error codes:** `too_many_attempts` (429, brute-force guard), `mfa_unavailable` (503, replay store unavailable — fails closed).

### `POST /api/v1/mfa/step-up`

Re-verify MFA to unlock step-up protected routes (admin mutations, OIDC client management, etc.). Valid for 10 minutes and only for the session that sent it, also after a token refresh. This endpoint, the passkey step-up and the protected routes need the `refresh_token` cookie of an active session; an access token alone is answered with `401 unauthorized`.

**Request:** `{ "code": "123456" }`

Users with a passkey can use `/api/v1/webauthn/step-up/*` instead.

---

## WebAuthn / Passkey Endpoints (authenticated)

### `POST /api/v1/webauthn/step-up/begin`

Start confirming the signed-in user with one of their passkeys. Returns `PublicKeyCredentialRequestOptions`.

**Error codes:** `no_passkey` (400).

### `POST /api/v1/webauthn/step-up/finish`

Verify the assertion and unlock step-up protected routes for 10 minutes, exactly like `POST /api/v1/mfa/step-up`. `reason` is optional and goes to the audit log.

**Request:**
```json
{ "credential": { /* AuthenticatorAssertionResponse */ }, "reason": "…" }
```

**Error codes:** `ceremony_expired`, `invalid_credential` (400).

### `POST /api/v1/webauthn/register/begin`

Begin passkey registration. Returns `PublicKeyCredentialCreationOptions`. Requires step-up MFA for users who already have MFA enabled.

### `POST /api/v1/webauthn/register/finish`

Complete registration. Requires step-up MFA for users who already have MFA enabled.

**Request:**
```json
{ "ceremony_id": "…", "credential": { /* AuthenticatorAttestationResponse */ } }
```

### `GET /api/v1/webauthn/credentials`

List registered passkeys.

**Response:**
```json
[{ "id": "uuid", "name": "Touch ID", "aaguid": "…", "created_at": "…", "last_used_at": "…" }]
```

### `DELETE /api/v1/webauthn/credentials/{id}`

Remove a passkey. Requires step-up MFA for users who already have MFA enabled.

**Clone detection:** the authenticator signature counter (signCount) is tracked per credential; a regression on login indicates a possibly cloned authenticator and the assertion is rejected.

---

## Session Policy

### `GET /api/v1/session/policy`

Returns the configured idle timeout for the current user's role. Used by the frontend to implement auto-logout.

**Response:**
```json
{ "idle_timeout_seconds": 300 }
```

---

## Admin — User Management

All routes require the `users:read` or `users:update` permission as noted. Mutation endpoints additionally require step-up MFA verification.

### `GET /api/v1/admin/users`

**Permission:** `users:read`

Query params: `limit`, `offset`, `search`, `sort_by`, `sort_dir`.

### `POST /api/v1/admin/users`

**Permission:** `users:create` + step-up MFA

**Request:** `{ "email": "…", "password": "…", "first_name": "…", "last_name": "…", "roles": ["user"] }`

Granting the `admin` role requires the caller to hold `admin` themselves; otherwise the request fails with `403 role_escalation_forbidden`.

### `PATCH /api/v1/admin/users/{id}/roles`

**Permission:** `users:update` + step-up MFA

**Request:** `{ "roles": ["user", "admin"] }`

Granting the `admin` role requires the caller to hold `admin` themselves; otherwise the request fails with `403 role_escalation_forbidden`.

### `PATCH /api/v1/admin/users/{id}/status`

**Permission:** `users:update` + step-up MFA

**Request:** `{ "is_active": false }`

### `POST /api/v1/admin/users/bulk-status`

**Permission:** `users:update` + step-up MFA

**Request:** `{ "user_ids": ["uuid", "…"], "is_active": false }`

The audit entry lists the previous status of every changed user.

### `GET /api/v1/admin/users/{id}/sessions`

**Permission:** `users:read`

### `GET /api/v1/admin/users/{id}/mfa`

**Permission:** `users:read`

### `DELETE /api/v1/admin/users/{id}/sessions`

**Permission:** `users:update` + step-up MFA. Revoke all sessions for a user.

### `DELETE /api/v1/admin/users/{id}/sessions/{sessionId}`

**Permission:** `users:update` + step-up MFA.

---

## Admin — Security

### `GET /api/v1/admin/security-posture`

**Role:** `admin`

Returns aggregate security posture metrics: users without MFA, users without passkeys, active lockouts, recent anomaly detections.

### `GET /api/v1/admin/health`

**Role:** `admin`

Detailed health including connection pool stats.

### `GET /api/v1/admin/security-dashboard`

**Permission:** `audit:read`

Aggregated trends for the security dashboard: login volume, failure rates, anomaly detections, top failed-login IPs, geographic distribution.

---

## Admin — Audit Log

### `GET /api/v1/admin/audit`

**Permission:** `audit:read`

Query params: `limit`, `offset`, `user_id`, `action`, `from`, `to`, `sort_by`, `sort_dir`.

Changes to a user's roles or status, to system settings and to service accounts carry `metadata.changes`, for example `{"roles": {"old": ["viewer"], "new": ["admin"]}}`.

### `GET /api/v1/admin/audit/export`

**Permission:** `audit:read`

Returns CSV. Same filters as list endpoint.

### `GET /api/v1/admin/audit/trends`

**Permission:** `audit:read`

Aggregated counts by action and time bucket for charting.

### `GET /api/v1/me/audit`

Authenticated users can view their own security-relevant audit entries (no admin permission required). Returns max 25 records per page.

---

## Admin — System Settings

### `GET /api/v1/admin/settings`

**Role:** `admin`

Returns all system settings key-value pairs. See [settings reference](settings.md).

### `PATCH /api/v1/admin/settings`

**Role:** `admin` + step-up MFA

**Request:** `{ "key": "max_sessions_per_user", "value": "3" }`

### `POST /api/v1/admin/settings/webhook/test`

**Role:** `admin`

Send a test payload to the configured (or provided) webhook URL.

**Request:** `{ "url": "https://…" }` (optional — uses the stored `webhook_url` if omitted)

---

## Admin — OIDC Clients

All OIDC client mutations require `admin` role + step-up MFA.

### `GET /api/v1/admin/oidc/clients`

### `POST /api/v1/admin/oidc/clients`

**Request:**
```json
{
  "name": "My App",
  "redirect_uris": ["https://myapp.com/callback"],
  "allowed_scopes": ["openid", "profile", "email"],
  "grant_types": ["authorization_code"],
  "response_types": ["code"]
}
```

Every redirect URI must be an `https` address, an `http` address on `localhost` or a loopback address, or an app scheme in reverse domain form (`com.example.app:/callback`), without a fragment. Anything else answers `400 invalid_redirect_uri`.

**Response** includes the plaintext `client_secret` (shown once).

### `PUT /api/v1/admin/oidc/clients/{id}`

Update client metadata (not the secret). The redirect URI rules apply to added addresses. An address registered before the rules existed can stay while other fields are edited, but no codes are sent to it until it is replaced.

### `DELETE /api/v1/admin/oidc/clients/{id}`

### `POST /api/v1/admin/oidc/clients/{id}/rotate`

Rotate the client secret. Returns the new plaintext secret.

---

## Admin — Service Accounts

Service accounts are M2M credentials that use the `client_credentials` OAuth2 grant.

### `GET /api/v1/admin/service-accounts`

**Permission:** `service_accounts:read`

### `POST /api/v1/admin/service-accounts`

**Permission:** `service_accounts:create` + step-up MFA

**Request:**
```json
{ "name": "…", "scopes": ["…"], "expires_at": "2027-01-01", "dpop_required": false }
```

**Response** includes the plaintext `client_secret` (shown once). With `dpop_required` the account only gets tokens that are bound to a client key.

### `PATCH /api/v1/admin/service-accounts/{id}`

**Permission:** `service_accounts:update` + step-up MFA

Same body as creating, plus `is_active`. Leaving out `dpop_required` keeps its value. Turning it on also ends unbound tokens already issued.

### `PATCH /api/v1/admin/service-accounts/{id}/status`

**Permission:** `service_accounts:update` + step-up MFA

### `POST /api/v1/admin/service-accounts/{id}/rotate`

**Permission:** `service_accounts:update` + step-up MFA, and every scope the account has at the moment of the rotation (`403 forbidden_scope` otherwise). Returns the new plaintext secret.

The body is optional: `{"revoke_old_secret": true}` stops the old secret at once. By default it keeps working for one hour. Access tokens already issued stay valid until they expire (5 minutes).

### `DELETE /api/v1/admin/service-accounts/{id}`

**Permission:** `service_accounts:delete` + step-up MFA

### `GET /api/v1/admin/service-accounts/events`

SSE stream. Emits real-time status change events for the service accounts list UI.

**Permission:** `service_accounts:read`
