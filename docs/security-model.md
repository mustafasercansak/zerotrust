# Security Model

This document describes the threat model ZeroTrust is designed against, the layered defenses in place, and the reasoning behind key security decisions.

---

## Threat Model

ZeroTrust is designed to protect against:

- **Credential theft**: stolen passwords, session tokens, or refresh tokens.
- **Brute-force and credential stuffing**: automated login attempts.
- **Session hijacking**: an attacker replaying a captured token.
- **Phishing**: fake login pages harvesting credentials and/or session cookies.
- **CSRF**: cross-site requests that piggyback on an authenticated session.
- **Account enumeration**: probing whether a given email exists.
- **Privilege escalation**: a regular user accessing admin functionality.
- **Insider threats**: privileged actions without a verifiable audit trail.
- **Insider MITM / token reuse**: detecting when a refresh token has been used more than once (indicating theft).
- **Geographic impossibility**: a user logging in from two distant locations near-simultaneously.

It is **not** designed to protect against:
- Compromise of the host machine or database credentials.
- Side-channel attacks against the cryptographic primitives themselves.
- A fully compromised browser or endpoint device.

---

## Defense Layers

### 1. Token Architecture

**Access tokens** are Ed25519-signed JWTs with a 1-minute TTL. The short expiry limits the window for a captured token. Tokens include a `jti` (JWT ID) that is checked against a Redis blocklist on every request, enabling instant revocation regardless of the TTL.

**Refresh tokens** are 256-bit random opaques. Only their SHA-256 hash is stored in PostgreSQL. The server never holds the plaintext token after issuing it. On each use, the token is rotated atomically (`SELECT … FOR UPDATE`): the old hash is retained as a revoked row (`revoked_reason='rotation'`) and a new one issued. If a rotation-revoked hash is presented again, every session for that user is immediately revoked — this surfaces token theft. Tokens revoked for other reasons (logout, admin action, cleanup) simply fail on replay.

**DPoP (RFC 9449)** binds a service-account token to a client-held asymmetric key. Clients prove possession of the private key on each request. A stolen DPoP-bound token is unusable without the corresponding key. Each proof names the access token it belongs to (`ath`) and works once; when Redis is down, repeats cannot be recognised and proofs are refused. An account with `dpop_required` gets no unbound tokens, and unbound ones issued before the flag was set stop working at once. Outside `DEV_MODE` a proof must name this server's public origin ([`DPOP_EXPECTED_ORIGIN`](configuration.md#dpop-rfc-9449)), so one made for another server is refused. Tokens of OIDC clients are plain bearer tokens; DPoP is not supported there.

### 2. Cookie Security

| Cookie | Flags | Notes |
|---|---|---|
| `access_token` | `httpOnly`, `SameSite=Strict`, `Secure` (prod) | Not readable by JS; protects against XSS-based token theft |
| `refresh_token` | `httpOnly`, `SameSite=Strict`, `Secure` (prod), `Path=/` | Also read by step-up MFA and the CSRF check. The current session itself is recognised by the login ID in the access token, which a refresh does not change. Lives as long as the session (`session_absolute_timeout_seconds`) |
| `csrf_token` | `SameSite=Strict`, `Secure` (prod) | Readable by JS; paired with `X-CSRF-Token` header for CSRF defense |

The `Secure` flag is controlled by `COOKIES_SECURE` and must be `true` in any HTTPS deployment.

### 3. CSRF Protection

ZeroTrust uses the **double-submit cookie** pattern: the browser reads the `csrf_token` cookie value and sends it back as `X-CSRF-Token` on every state-mutating request. The server compares the two. Because cookies are same-origin, a cross-site attacker cannot read the cookie value and therefore cannot forge the header.

Only requests without session cookies skip the check: sign-in itself and API clients that authenticate with `Authorization: Bearer`. A Bearer header next to a session cookie does not, because the cookie decides who the caller is.

CSRF failures are logged to the audit log as `auth.csrf.failure`.

### 4. Account Enumeration Prevention

Login, forgot-password, and registration endpoints are designed not to reveal whether an email address is registered:

- **Login**: a `dummyPasswordHash` (a real bcrypt hash of a fixed string) is used when the user is not found. `bcrypt.CompareHashAndPassword` still runs a full comparison — the computational cost is identical whether the account exists or not. This closes the timing side-channel.
- **Forgot password**: always returns `204 No Content` regardless of whether the email is registered.
- **Registration**: returns `email_taken` only after the password is hashed (bcrypt is slow by design), so the response time does not distinguish between an existing account and a new one.

### 5. Progressive Lockout

Failed login attempts are counted in Redis twice, ignoring letter case and surrounding spaces in the email address like the account lookup does:

- **per account and client address** (IPv6 by /64). Reaching `max_login_attempts` (default 5) locks the account for that address only, so somebody who keeps guessing does not lock the owner out elsewhere.
- **per account over all addresses**. Reaching ten times `max_login_attempts` locks the account for every address from which nobody completed a login to it in the last 30 days. This stops guessing that is spread over many addresses without locking the owner out where they usually sign in; there only the per-address counter applies. An owner at a new address has to wait, sign in with a passkey instead of the password, or be unlocked by an administrator.

The lockout schedule, counted from the threshold (attempt numbers for the per-address counter with the default of 5):

| Failed attempts | Lockout duration |
|---|---|
| 1–4 | None |
| 5–7 | 1 minute |
| 8–10 | 5 minutes |
| 11+ | 30 minutes |

The per-address counter is forgotten one hour after its last failure, the account counter one hour after its first. A complete login clears the failures of its own address and leaves those of other addresses. An administrator's unlock clears all of them. Wrong second-factor codes (`/auth/mfa/challenge`, `/auth/mfa/enroll`) count like wrong passwords and answer `429 account_locked` once the threshold is reached. Counters are cleared only when the whole login succeeds: a correct password alone does not reset them while a second factor is pending.

### 6. Rate Limiting

Fixed-window rate limits per source IP, counted in Redis: the window starts with the first request and is not extended by later ones. See the [API reference](api.md#rate-limits) for per-endpoint limits. The `Retry-After` header tells clients when they can retry.

Rate limiting deliberately fails open when Redis is unavailable: availability is preferred over enforcement during an outage. Each occurrence is logged and counted in the `zerotrust_ratelimit_fail_opens_total` counter on [`/metrics`](api.md#get-metrics), so a silently disabled limiter cannot go unnoticed.

Trusted proxy IPs (configured via `TRUSTED_PROXIES`) are trusted for `X-Real-IP` extraction so that the real client IP — not the proxy IP — is used for rate limiting.

### 7. Risk-Based Adaptive Authentication

When enabled (`risk_based_auth_enabled = true` in [system settings](settings.md)), the login flow computes a risk score (0–100) from multiple signals. The values below are defaults and are runtime-configurable:

| Signal | Score contribution | Notes |
|---|---|---|
| Impossible travel | +80 | Velocity > 800 km/h between current and any active session IP, within 24 hours |
| New device | +30 | Device fingerprint (or fallback user-agent) not seen in any active session |
| Suspicious hour | +20 | Login between 23:00–05:00 server local time |
| Recent failed attempts | +15 per attempt, max +45 | Based on the lockout counter at the time of the successful login |

Scores are clamped to 100. The risk score is evaluated **after** the password is verified (never before, to avoid leaking information), and the failed-attempt counter is cleared after scoring, once every required factor has passed, so that the attempts still contribute to the score for this login without persisting into future logins.

**Thresholds** (configurable in system settings):

| Threshold | Default | Effect |
|---|---|---|
| `risk_threshold_mfa` | 40 | If score ≥ threshold, MFA is required even if not globally mandated; a user without a second factor has to [set one up](#first-time-mfa-setup-during-sign-in) |
| `risk_threshold_block` | 80 | If score ≥ threshold, the login is blocked with `high_risk_blocked` |

When `risk_based_auth_enabled = false`, scores are calculated and logged but no enforcement action is taken.

**Security alert emails** are sent for any risk score ≥ 30, regardless of whether enforcement is enabled, if the user has `notify_security_emails = true`.

#### First-time MFA setup during sign-in

When MFA is demanded (by `global_mfa_required` or by the risk score) from an account that has neither a TOTP app nor a passkey, the password alone does not reveal a TOTP secret: whoever stole the password could otherwise enroll their own app. The login answers `mfa_enrollment_required` and emails a 6-digit code to the account's address. `POST /api/v1/auth/mfa/enroll` exchanges that code for the secret and the recovery codes. The code expires after 10 minutes and is good for one attempt; a wrong one ends the pending login and counts towards the lockout. Only the secret shown for this login can complete it: when two setups run side by side, the one that was replaced is refused.

If no second factor can be set up because `MFA_ENABLED` is `false`, a login that needs one is refused with `503 mfa_enrollment_unavailable`. A login is also refused, with a server error, when the user's second factors cannot be read: the password alone must not be enough just because the database failed.

This needs working email delivery. With `DEV_MODE` and no `SMTP_HOST` the code is not delivered or logged, so set up MFA from the dashboard before turning `global_mfa_required` on. The same applies to accounts whose address cannot receive mail.

#### Impossible Travel Detection

The impossible travel check uses the **haversine formula** to compute great-circle distance between the current login IP's geolocation and each active session's IP geolocation. If any pair produces a velocity exceeding 800 km/h and the sessions were active within the last 24 hours, the anomaly is flagged.

This requires the GeoLite2 City database (`GEOIP_DB_PATH`). When the database is absent, this check is skipped.

### 8. Session Policy

Sessions have two independent timeouts enforced at the refresh endpoint:

- **Idle timeout**: if `last_used_at` is older than the idle threshold, the session is considered expired.
- **Absolute timeout**: if `expires_at` is in the past, the session is expired regardless of activity.

Two values identify a sign-in; neither depends on a clock:

- **Login ID** (`sessions.login_id`, token claim `sid`): random, made at the sign-in and kept by every refresh. It tells two sign-ins of the same user apart, for example for step-up proofs and for `prompt=login`.
- **Generation** (`users.auth_generation`, copied to `sessions.auth_generation` and the token claim `gen`): goes up whenever the user is signed out everywhere (password change or reset, admin revoke-all, refresh-token reuse). Whatever carries an older generation is refused: access tokens at the next request, refresh tokens, logins that wait for their second factor, and OIDC grants. Creating or refreshing a session, setting up TOTP and registering a passkey check the generation in the transaction that writes, with the user row locked, so a password reset that runs at the same moment always wins. A login ends the sessions it replaces (same device, session cap) in that same transaction, so a login that is refused ends none.

A refresh also keeps the time of the sign-in (`authenticated_at`). OIDC clients receive it as `auth_time`, and `max_age` is measured against it.

Admin users have a shorter idle timeout by default (`session_idle_timeout_seconds_admin`, default 3 min) than regular users (`session_idle_timeout_seconds`, default 5 min). Both are configurable in system settings.

The frontend polls `GET /api/v1/session/policy` to learn the idle timeout and implements a client-side countdown. When the user is inactive, the browser refreshes the token to reset the idle clock. When the idle threshold is reached on the client side, the session is revoked via logout.

### 9. Security Headers

Applied to all responses by `authmw.SecurityHeaders(tlsEnabled)`:

| Header | Value |
|---|---|
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `X-XSS-Protection` | `1; mode=block` |
| `Referrer-Policy` | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | `geolocation=(), microphone=(), camera=()` |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` (only when `TLS_ENABLED=true`) |

A Content-Security-Policy (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`) is delivered at the nginx layer in both dev-style and production deployments. `'unsafe-inline'` for `style-src` is required by MUI, which injects inline `<style>` tags.

### 10. Step-Up MFA

Sensitive admin operations (role changes, session revocation, OIDC client management, settings changes, service account mutations, user creation) require re-verification of MFA within the last 10 minutes. Self-service MFA management (`/mfa/setup`, `/mfa/verify`, `/mfa/disable`) and passkey registration/deletion require the same recent proof for users who already have a second factor. A TOTP app and a passkey count equally, here and for approving an OIDC consent. This limits the blast radius of a hijacked admin session: even with a valid access token, the attacker cannot perform high-impact actions without the second factor.

The proof only counts for a request from the browser session itself: the request must carry the refresh cookie of that login, and the session must still be active. An access token alone, or one whose session was revoked, is answered with `401 unauthorized` even while a proof exists. The endpoints that create a proof have the same condition.

Step-up state is stored in Redis with a 10-minute TTL, bound to the login ID of the session. A refresh neither loses nor extends the proof, and it does not count for another session of the same user. A passkey confirmation belongs to the session it was started in and cannot be exchanged with a passkey login of the same user. The frontend prompts for a TOTP code (`POST /api/v1/mfa/step-up`) or a passkey (`POST /api/v1/webauthn/step-up/begin` and `/finish`) before retrying the protected action.

Step-up validation fails closed when the Redis replay store is unavailable. When the user's second factors cannot be read, the request answers `503 mfa_unavailable` instead of treating the user as one without a second factor. Backup recovery codes are single-use and consumed atomically under a row lock (`SELECT … FOR UPDATE`), so two concurrent requests presenting the same code cannot both succeed.

### 11. RBAC and Permissions

The permission model is: **roles → role_permissions → permissions**. Permissions are expressed as `resource:action` pairs (e.g., `users:read`, `audit:read`). Route guards use `authmw.RequirePermission(resource, action)` or `authmw.RequireRole(role)`.

Admin users hold all permissions. Custom roles can be created with granular permission sets. Permissions are embedded in the JWT so they do not require a database round-trip on each request.

### 12. IP and Country Allowlisting

When `ip_allowlist` (CIDR list) or `country_allowlist` (two-letter country code list) are configured in system settings, logins from IPs or countries not on the list are rejected with `ip_not_allowed` or `country_not_allowed` before password verification. This does not prevent enumeration via timing because it fires before bcrypt, but the error code is intentionally distinct so admins can tune allowlists without confusion.

A client address that cannot be read is refused by both lists. Private addresses and the networks in `INTERNAL_NETWORKS` pass the country list. Any other address needs a known country: without a GeoIP database, or when the database has no country for the address, a non-empty country list refuses it. The server logs an error at startup when the list is set and there is no database. If the settings cannot be read, the last known lists stay in force, including a value that was just saved on this server; the server does not start without having read them once. When a trusted proxy sends an `X-Real-IP` that is not an IP address, the request is answered with `400 invalid_client_address`.

The same lists apply to authenticated requests, to service accounts asking for a token, and to the OIDC authorize and consent steps.

### 13. Device Trust

When `device_trust_enabled = true`, the server validates the client's reported OS, OS version, and browser against a configurable policy. Failures return `device_not_allowed`. See [settings reference](settings.md#device-trust) for all policy knobs.

`GET /oauth2/authorize` is a plain page navigation that carries no device details, so it checks the account, IP and country only. The consent call that follows, and which actually grants access, applies the device policy too.

#### OIDC Authorization Requests

The authorize endpoint checks a request once and keeps it in Redis for 10 minutes. The consent page only receives its ID, and the consent call can approve or deny exactly that request: the redirect address, scopes, PKCE challenge, nonce and state come from the stored request. It must come from the same user, signed in at least as recently as when the request was checked, and works once.

Known limit: when the browser loses the answer to an approval after the server stored the code, sending the approval again returns `invalid_authorization_request`. The user has to start again at the client and give the consent again; the unused code expires. The server does not keep the answer for a second try, because every stored answer is one more place from which a code could be taken.

When a client asks for a new sign-in (`prompt=login` or `max_age`), the server also remembers when it sent the user to the login page. Only a sign-in after that moment completes the request, once. Nothing in the address can replace it.

A client without a stored secret is public and must use PKCE, whatever secret it sends. Codes are only sent to registered addresses that follow the [redirect URI rules](api.md#admin--oidc-clients), also when the address was registered before the rules existed.

#### Ending Access for OIDC Clients

Access tokens issued to OIDC clients live one hour. `/oauth2/userinfo` and `/oauth2/introspect` therefore check the account on every call: tokens of a deleted or deactivated user are refused at once. Signing a user out everywhere (password change or reset, admin revoke-all, refresh-token reuse) also invalidates the access tokens, refresh tokens and pending authorization codes that go back to a sign-in or approval before it. They carry the generation of that sign-in, and the current one is stored with the user in PostgreSQL (`users.auth_generation`), in the same transaction as a password reset, so it holds even if Redis is down at that moment. A login or a refresh that was already under way with the old password is refused as well. A client that verifies tokens only locally, by signature, does not notice this until the token expires; it should call introspection when that matters.

### 14. Audit Log

Every security-relevant event is written to `audit_logs` with user ID, action, resource, IP address, user agent, and a metadata JSONB blob. Changes to roles, user status, settings and service accounts record the old and the new value; a bulk status change records the old status of every user and the new one. A change that could not be stored is recorded with its error status, not as a change. Webhook addresses are shortened to the host name because they often contain a token. The audit log is append-only from the application's perspective (no update or delete endpoints). Entries can be exported as CSV.

Webhook delivery allows real-time forwarding of audit events to a SIEM or alerting system.

---

## Cryptographic Primitives

| Primitive | Usage |
|---|---|
| Ed25519 (EdDSA) | JWT signing / verification |
| AES-256-GCM | TOTP secret encryption; column-level encryption via Vault/Bao |
| bcrypt (cost 12) | Password hashing |
| SHA-256 | Refresh token hashing; password reset token hashing |
| CSPRNG (crypto/rand) | Refresh tokens, CSRF tokens, OIDC codes, reset tokens |
| Haversine formula | Impossible travel distance calculation |

---

## Known Limitations

- **Suspicious hour** check uses server local time, not the user's local time. A user working night shifts will score false positives. This is intentional — the signal is cheap and contributes only 20 points, which alone is insufficient to trigger enforcement.
- **New device detection** uses the raw `User-Agent` string, which can be spoofed. It is a soft signal (+30 points), not a hard gate.
- **GeoIP accuracy** is at the city level at best. Residential ISPs often use anycast or shared exit IPs, which can produce false impossible-travel detections for VPN or mobile users. Tune `risk_threshold_block` upward or disable the feature if your user base heavily uses VPNs.
- The WebAuthn attestation verification step is optional (controlled by `require_hardware_attestation`). Without attestation, you cannot cryptographically verify that the passkey is backed by dedicated hardware. Even when enabled, enforcement is advisory: only certificate-chain-backed attestation (`basic_full`/`attca`) is accepted, but without an MDS/trust-anchor configuration the chain is not anchored to vendor root CAs.
