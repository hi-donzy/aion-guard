# aion-guard

Zero-dependency Go CLI and loopback Edge Ring Guard Console for operating `boled` over its public HTTPS `/v2/*` and `/approvals` wire protocol.

## Overview & Architecture

`aion-guard` runs on the operator workstation or agent host without importing daemon internals or third-party Go packages. It provides the following boundaries between untrusted agent subprocesses and host credentials or irreversible side effects:

- **TLS 1.3 Wire Client**: Connects to `boled` with exclusive PEM CA certificate pinning (`BOLE_CA_CERT`). Non-loopback plaintext `http://` URLs are rejected fail-closed.
- **Preflight Diagnostics (`doctor`)**: Verifies pinned TLS 1.3 connectivity, distinguishes AdminToken vs. proposal-only AgentToken roles, inspects paired rings, probes the Gate proxy, summarizes connectors, and optionally validates policy environment references.
- **Zero-Key Process Wrapper (`wrap`)**: Scrubs host credentials from the child environment, injects phantom placeholder values, and routes outbound traffic through the `boled` Gate proxy. With `--session`, it mints an ephemeral per-subprocess Gate proxy session (`POST /v2/gate/sessions`) and revokes it (`DELETE /v2/gate/sessions`) on exit for isolated taint binding against `boled v0.1.5`.
- **Offline Policy Validator (`policy check`)**: Parses policy JSON strictly, validates `${ENV_VAR}` and `env:ENV_VAR` references without printing secret values, validates `git`, `ssh`, `email`, `github`, and `webhook` connector configuration, and simulates clean vs. tainted host decisions.
- **Edge Ring Guard Console (`ring`)**: Serves an embedded static UI on loopback (`127.0.0.1:49991`). The browser generates and stores a non-extractable Ed25519 signing key in WebCrypto/IndexedDB (optionally gated by WebAuthn) to sign Point-A Ring Seals. Operators can inspect digest-verified `/api/diff` unified hunks and discard candidate branches via `/api/discard` alongside Outbox drafts. Neither the local BFF nor `boled` ever holds the Ring private key, and bearer tokens are never sent to the browser.

## Requirements & Build

- Go version matching `go.mod` (`1.27`).
- Standard library only (`go.sum` must not exist).

```sh
make build          # builds bin/aion-guard (linux)
make build-windows  # builds bin/aion-guard.exe (windows/amd64)
make check          # runs go vet, go test -race, make build, make build-windows
make clean          # removes bin/
```

## Global Flags & Environment Variables

Global flags may be supplied before or after the subcommand:

| Flag | Environment Variable | Description |
| :--- | :--- | :--- |
| `--remote <url>` | `BOLE_REMOTE` | Base URL for `boled` (`https://...`, or loopback `http://...`) |
| `--ca-cert <path>` | `BOLE_CA_CERT` | Exclusive PEM CA certificate path for TLS 1.3 pinning |
| `--token <token>` | `BOLE_TOKEN` | Bearer token (`AdminToken` or `AgentToken`) |
| `--token-file <path>` | `BOLE_TOKEN_FILE` | Path to file containing bearer token |
| `--json` | — | Emit JSON output |

## CLI Subcommands

| Command | Flags / Arguments | Purpose |
| :--- | :--- | :--- |
| `version` | — | Print `aion-guard` version |
| `status` | — | Query `boled` health, architecture, rings, approvals, connectors, and recent gate events |
| `doctor` | `--repo`, `--policy`, `--gate-url` (`BOLE_GATE_URL`) | Run preflight diagnostics for TLS 1.3 pin, auth role, rings, Gate proxy reachability, connectors, and policy env references |
| `policy check <path>` | `-f`/`--file`, `--check-env`, `--test-host <host>`, `--tainted` | Validate a policy JSON file offline (including `github` and `webhook` connectors) and optionally simulate a host evaluation |
| `events` | `--limit`, `--since`, `--box`, `--follow`, `--interval` | Fetch or continuously stream Gate proxy audit events |
| `wrap [flags] -- <cmd>` | `--gate-url` (`BOLE_GATE_URL`), `--policy`, `--agent-token`, `--agent-token-file`, `--keep-env`, `--placeholder KEY=VALUE`, `--dry-run`, `--session`, `--session-id`, `--session-ttl`, `--repo` (`BOLE_REPO_DIR`) | Run a subprocess with host credentials scrubbed and phantom keys injected; `--session` binds an ephemeral Gate proxy session |
| `observe` | `--repo`, `--box`, `--connector`, `--target` | Perform a provenance-tracked connector read via `POST /v2/gate/observe` (`github` targets: `pr-diff:owner/repo#42`, `pr:owner/repo#42`, `issue:owner/repo#42`; `webhook`: `https://...`) |
| `stage` | `--repo`, `--box`, `--connector`, `--op`, `--target`, `--slot`, `--payload`, `--payload-file`, `--body`, `--content-type`, `--state`, `--context`, `--description`, `--target-url` | Stage an outbound connector action via `POST /v2/gate/stage` (`github` comment/status, `webhook` POST/PUT/PATCH/SEND, or raw JSON payload) |
| `outbox list` | `--repo`, `--box`, `--status` | List staged connector actions and `proxy_staged` items with status counts |
| `outbox cancel` | `--repo`, `--action` | Cancel a staged outbox action |
| `outbox retry` | `--repo`, `--tx`, `--action` | Retry dispatch for a pending transaction or action (at least one of `--tx` or `--action` is required) |
| `approvals list` | — | List live egress approval holds |
| `approvals approve <id>` | `<id>` | Approve a live egress approval hold |
| `approvals deny <id>` | `<id>` | Deny a live egress approval hold |
| `ring` | `--listen` (default `127.0.0.1:49991`), `--repo` | Start the local loopback Edge Ring Guard Console with digest-verified diff inspection and candidate discard |

## Preflight Diagnostics (`doctor`)

`aion-guard doctor` runs fast read-only checks and exits non-zero if any check fails. It reports TLS 1.3 pinning and `/health`, classifies the bearer token as `role=admin` or proposal-only `role=agent` via the connectors probe, lists paired rings, resolves and TCP-dials the Gate proxy, summarizes configured connectors, and with `--policy` verifies referenced `${ENV_VAR}` / `env:ENV_VAR` variables (including `github` and `webhook` connector credentials) without printing secret values. Use `--json` for machine-readable output.

```sh
aion-guard doctor --repo /srv/repo --policy policy.json --gate-url https://bole.example.internal:9443
```

## Policy JSON Example

Use `${ENV_VAR}` (or `env:ENV_VAR`) references so raw credentials are never stored in policy files or emitted in CLI output:

```json
{
  "allowHosts": [
    "api.github.com",
    "api.openai.com"
  ],
  "inferenceHosts": [
    "api.openai.com"
  ],
  "taintAllowedHosts": [
    "api.openai.com"
  ],
  "secrets": [
    {
      "header": "Authorization",
      "placeholder": "Bearer phantom-openai-key",
      "realValue": "${OPENAI_API_KEY}",
      "allowedHosts": ["api.openai.com"],
      "envVar": "OPENAI_API_KEY"
    }
  ],
  "connectors": {
    "git": {
      "allowed_remotes": ["github.com/example/repo"],
      "allowed_branches": ["main"],
      "token": "${GITHUB_TOKEN}",
      "author_name": "aion-bot",
      "author_email": "bot@example.com",
      "public_repo": false,
      "default_taint": 1
    },
    "github": {
      "api_base_url": "https://api.github.com",
      "allowed_repos": ["example/repo"],
      "token": "${GITHUB_TOKEN}",
      "default_taint": 1
    },
    "webhook": {
      "allowed_url_prefixes": ["https://hooks.example.com/"],
      "allowed_methods": ["POST"],
      "secret": "${WEBHOOK_SECRET}",
      "auth_header": "X-Webhook-Token",
      "auth_token": "${WEBHOOK_AUTH_TOKEN}",
      "default_taint": 1
    }
  }
}
```

`envVar` maps a policy secret placeholder to a custom sandbox environment variable in `wrap` (reserved names such as `BOLE_*`, proxy variables, and provider base URLs are rejected). Built-in provider presets cover Anthropic, OpenAI, DeepSeek, Gemini (`GEMINI_API_KEY`, `GOOGLE_API_KEY`, `GEMINI_BASE_URL`, `GOOGLE_GEMINI_BASE_URL`), and OpenRouter (`OPENROUTER_API_KEY`, `OPENROUTER_BASE_URL`).

Validate offline and simulate taint enforcement:

```sh
aion-guard policy check policy.json --check-env
aion-guard policy check policy.json --test-host api.github.com --tainted
```

## End-to-End Prompt-Injection Taint-Block & Zero-Key Staged `git push` Workflow

1. **Verify daemon connectivity and policy**:
   ```sh
   export BOLE_REMOTE="https://bole.example.internal:8443"
   export BOLE_CA_CERT="./bole-ca.pem"
   export BOLE_TOKEN_FILE="./admin.token"

   aion-guard status
   aion-guard doctor --repo /srv/repo --policy policy.json
   aion-guard policy check policy.json --check-env
   ```

2. **Observe untrusted remote data (raises monotonic taint watermark)**:
   ```sh
   aion-guard observe \
     --repo /srv/repo \
     --box box-01 \
     --connector git \
     --target github.com/example/repo
   ```
   Once a session reads tainted content, outbound requests to hosts outside `taintAllowedHosts` are blocked with `TAINT_BLOCK` in Gate audit events (`aion-guard events --box box-01 --follow`).

3. **Run an agent command with zero host credentials**:
   ```sh
   aion-guard wrap --policy policy.json --dry-run -- agent-cli
   aion-guard wrap --policy policy.json --agent-token-file ./agent.token -- agent-cli
   aion-guard wrap --policy policy.json --session --repo /srv/repo -- agent-cli
   ```
   `wrap` scrubs known provider, auth, and SSH keys and secret suffixes via a case-insensitive denylist (with opt-in `--keep-env` exceptions), injects proxy/base-URL overrides (including Gemini and OpenRouter presets) and phantom placeholders (honoring custom `policy.json` `envVar` mappings), and optionally injects a split read/propose `BOLE_TOKEN` when `--agent-token` or `--agent-token-file` is provided (never injecting admin tokens or real third-party secret values). With `--session` (or `--session-id`/`--session-ttl`), `wrap` mints an ephemeral Gate proxy session via `POST /v2/gate/sessions`, scopes proxy and base URLs to `/box/<token>` with an isolated taint watermark, and revokes the session via `DELETE /v2/gate/sessions` on exit, including non-zero child exits. `--dry-run --session` makes zero session API calls and redacts the preview token from all output. The Gate proxy injects real values solely for allowlisted hosts.

4. **Stage an outbound `git push` instead of giving the agent push keys**:
   ```sh
   aion-guard stage \
     --repo /srv/repo \
     --box box-01 \
     --connector git \
     --op push \
     --target github.com/example/repo \
     --payload '{"branch":"main","commit":"HEAD"}'

   aion-guard outbox list --repo /srv/repo --box box-01
   ```

5. **Review and sign across Point-A in the Edge Ring Guard Console**:
   ```sh
   aion-guard ring --repo /srv/repo
   ```
   Open `http://127.0.0.1:49991`, pair the browser Edge Ring (stores a non-extractable Ed25519 key in IndexedDB), inspect the candidate's `goal_id`, truncated `goal_digest` and `rule_suite_digest`, `display_digest`, and draft previews, expand **Inspect Diff** to review digest-verified unified hunks from `/api/diff` (the BFF recomputes and rejects any `diff_digest` mismatch or `branch_id` mismatch), discard a candidate via `/api/discard` if needed, then sign the Ring Seal to authorize Point-A collapse and dispatch.

## License

Licensed under the [Apache-2.0](LICENSE) License.
