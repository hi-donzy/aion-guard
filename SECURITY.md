# Security Policy

## Threat Model

`aion-guard` assumes that wrapped agent subprocesses and data retrieved from remote repositories, issue trackers, or tool outputs are **untrusted** and may contain prompt injections attempting to:

- Exfiltrate host credentials from environment variables or local files.
- Reach unauthorized network hosts after reading untrusted content.
- Trigger irreversible external side effects (such as `git push` or outbound messages) without operator authorization.
- Abuse the local browser UI via DNS rebinding, cross-site requests, or XSS.

## Security Boundaries

### Exclusive-CA TLS 1.3 Pinning & Plaintext Rejection
- All `https://` connections to `boled` enforce TLS 1.3 minimum and trust **only** the PEM CA certificate supplied via `--ca-cert` / `BOLE_CA_CERT`. System root pools are not consulted as a fallback, and `InsecureSkipVerify` is never used.
- Plaintext `http://` URLs are rejected fail-closed for any non-loopback host.

### Zero-Key `wrap` Credential Scrubbing & Phantom Placeholders
- `aion-guard wrap` scrubs known provider/auth/SSH keys and secret suffixes via a case-insensitive denylist (with opt-in `--keep-env` exceptions), injects proxy/base-URL overrides and phantom placeholder values, and optionally injects a split read/propose `BOLE_TOKEN` when `--agent-token` or `--agent-token-file` is provided (never injecting admin tokens or real third-party secret values).
- Real credentials remain on the host / `boled` Gate side and are injected only when the request targets a host explicitly permitted by the secret rule's `allowedHosts`.
- `--dry-run` redacts `BOLE_TOKEN` and never prints real secret values.

### Monotonic Taint & Host-Vault Connectors
- Reading external content via `observe` tracks provenance and advances the session's taint watermark monotonically.
- Once tainted, egress to hosts not listed in `taintAllowedHosts` is blocked (`TAINT_BLOCK`).
- Policy files reference connector and secret credentials using `${ENV_VAR}` or `env:ENV_VAR`. Validation errors and CLI output never print raw secret values.

### Point-A `UNKNOWN` Fail-Closed Receipt Semantics
- Dispatched outbox actions whose remote completion cannot be confirmed enter the `unknown` state.
- `unknown` items are **fail-closed**: automatic retry is disabled in both operator workflow and the Edge Ring UI, requiring explicit manual audit before any follow-up action.

### Loopback-Only Edge Ring UI (`127.0.0.1:49991`)
- The local BFF accepts `localhost` and loopback IP addresses (`net.IP.IsLoopback()`, i.e., `127.0.0.0/8` and `::1`), rejecting all non-loopback and wildcard listen addresses.
- **Security Headers**: Every response sets a strict `Content-Security-Policy` (`default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`. `/api/*` responses additionally set `Cache-Control: no-store`.
- **DNS-Rebinding Protection**: Requests with a non-loopback `Host` header are rejected with HTTP `403`.
- **Same-Origin Enforcement**: Mutating `/api/*` requests require a matching loopback same-origin `Origin` header; missing or mismatched origins are rejected with HTTP `403`.
- **DOM Safety**: Dynamic candidate, outbox, approval, and event data are rendered strictly via `textContent` / DOM element builders (never `innerHTML`).
- **Key & Token Separation**: The Edge Ring Ed25519 signing key is generated with `extractable: false` in browser WebCrypto and stored in IndexedDB (optionally gated by WebAuthn user presence). Neither the local Go BFF nor remote `boled` ever receives or logs the Ring private key, and `boled` bearer tokens are never forwarded to browser responses.

## Out-of-Scope Assumptions

- The host operating system kernel, local operator account, and browser runtime running `aion-guard ring` are trusted.
- Security of `boled` itself (sandbox isolation, Gate proxy enforcement, audit log integrity, and cryptographic proof generation) is maintained in the daemon repository.
- Compromise of the physical workstation or root access on the operator host can inspect memory or files accessible to the operator user.

## Reporting a Vulnerability

Please report security issues privately using GitHub Security Advisories:

https://github.com/hi-donzy/aion-guard/security/advisories/new

Include reproduction steps, affected version, and any relevant redacted output. Do not include live tokens, private keys, or internal host addresses in public reports.
