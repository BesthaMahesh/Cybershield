# Security Policy & Remediation Disclosure

## Threat Model & Trust Boundaries
CyberShield separates three trust zones:
1. **Untrusted Inputs**: Telemetry events (`POST /api/v1/threats/ingest`), incident descriptions, RAG uploaded documents, chat messages, and external threat intelligence fields. All untrusted inputs pass through `SecurityGuardrail.inspect_untrusted_input()` and `SecurityGuardrail.mask_sensitive_pii()` before reaching database logs or LLM prompts, with decisions recorded in `guardrail_events`.
2. **Authenticated Control Plane (RBAC + Approval Gate)**: Every API endpoint except `POST /api/v1/auth/login` and `GET /health` requires an unexpired HS256 JWT (`iss=cybershield-soc`) for an active database user. Startup verification (`verify_rbac_route_coverage`) enforces default-deny `require_roles(...)` annotation across all routes. State transitions follow a server-enforced finite state machine, and containment requires affirmative gate approval from an authorized role (`docs/RBAC.md`).
3. **MCP Tool Execution Boundary**: High-impact containment tools (`isolate_endpoint`, `block_ip_address`, `revoke_user_session`) require a server-issued, single-use (`jti`), 5-minute HS256 approval token signed with `MCP_TOKEN_SECRET` (distinct from `JWT_SECRET`) and cryptographic parameter hash binding (`params_hash`). Protected core infrastructure targets (`127.0.0.1`, `localhost`, `::1`, `0.0.0.0`, `gw.core.corp.local`) are blocked server-side.

## Fixed Vulnerabilities (Security Remediation)
- **Public Admin Self-Registration (`CWE-269`)**: Locked `POST /api/v1/auth/register` behind `ciso_admin` RBAC with `extra="forbid"` (`UserCreate` excludes `role`, `is_active`, `is_superuser`). Privileged user creation is isolated to `POST /api/v1/admin/users`.
- **Privilege Escalation / Self-Promotion (`CWE-269`)**: Restricted `PATCH /api/v1/auth/users/{username}` and `GET /api/v1/auth/users` to `ciso_admin`, added last-active-admin protection (`409 Conflict`), structured `ROLE_CHANGED` auditing, and a separate safe self-profile route `PATCH /api/v1/auth/me`.
- **Missing Authentication / Synthetic Fallback User (`CWE-306`)**: Removed `get_current_user_optional` and all synthetic default operator fallbacks; enforced global JWT validation (`exp`, `iat`, `iss`, `HS256`-only), active-user checks on every request, mandatory `JWT_SECRET` (>= 32 chars, no default), disabled OpenAPI docs when `ENV=production`, replaced frontend `EventSource` with `fetch` + `Authorization: Bearer`, and redirected to `/login` on HTTP `401`.
- **Approval Gate & State Machine Bypass (`CWE-841`)**: Verified action existence, incident ownership, `Pending` action status, `Awaiting Approval` incident status, active `WAITING_APPROVAL` run, and blast-radius RBAC server-side (`403`/`404`/`409`). Request body parameter overrides are forbidden.
- **Mutating Dry-Run (`CWE-670`)**: `dry_run=true` calls `MCPServer.simulate()` only without changing incident/action state or triggering recovery, persisting `ACTION_DRY_RUN` + `ApprovalRecord(mode="dry_run")`.
- **Unverified MCP Approval Tokens (`CWE-287`)**: Replaced string presence check with HMAC/HS256 tokens signed with `MCP_TOKEN_SECRET`, 5-min expiry, SHA-256 `params_hash` binding, and DB-backed single-use `jti` consumption (`mcp_used_tokens`).
- **Unwired LLM Guardrails & Unprotected Targets (`CWE-74`)**: Wired prompt-injection inspection, secret/PII redaction, and protected target blocking across chat, threat ingestion, pipeline prompts, RAG chunks, and MCP execution, backed by `guardrail_events`.
- **HTTP Hardening (`CWE-400`, `CWE-307`, `CWE-521`)**: Added 1 MB request body limit (`413`), global authenticated write rate limiter (`429`), 12-character minimum password policy with `bcrypt` cost 12, and removed vulnerable `python-jose`/`ecdsa` & Vite dev-server CVEs.

## Compromised Secret Notice & Rotation
- **Historical Credential Notice**: A legacy demo password present in earlier git history (commit `92af259`) is compromised and must never be used in any environment.
- **Rotation Procedure**: Rotate `JWT_SECRET` (>= 32 random chars), `MCP_TOKEN_SECRET` (distinct >= 32 random chars), and all `SEED_*_PASSWORD` values; purge pre-fix user accounts and re-run `python scripts/reset_demo.py` to invalidate all prior sessions and rotate stored password hashes.

## Responsible Disclosure
To report a security issue, please open a private security advisory on GitHub or contact the repository maintainers directly before public disclosure.
