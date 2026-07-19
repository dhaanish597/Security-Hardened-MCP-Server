# Threat Model — Security-Hardened MCP Server

Each threat has exactly one row: **threat → control → test file**. A row is `CLOSED`
only when its adversarial test is green in CI; otherwise it is an `OPEN` finding
(CLAUDE.md §5). Never delete a row to make CI green.

Status legend: `OPEN` = control not yet proven by a passing test · `CLOSED` = green
adversarial test exists and fails if the control is removed.

| ID | Threat | Control | Test | Status |
|---|---|---|---|---|
| T01 | Unauthenticated tool call | bearer auth middleware, reject pre-transport | `T01_unauthenticated.test.ts` | OPEN |
| T02 | Forged / malformed / revoked token | hashed store, constant-time compare, revocation list | `T02_token_forgery.test.ts` | OPEN |
| T03 | Scope escalation (valid token, forbidden tool) | `requiredScope` check in `withGuards` | `T03_scope_escalation.test.ts` | OPEN |
| T04 | Oversized payload DoS | body limit + per-tool arg byte cap | `T04_oversized_input.test.ts` | OPEN |
| T05 | Malformed / extra / wrong-typed args | `.strict()` Zod on every input | `T05_schema_rejection.test.ts` | OPEN |
| T06 | SSRF via `url_metadata` | host allow-list, block IP literals + private/link-local ranges, `redirect: 'manual'` | `T06_ssrf.test.ts` | OPEN |
| T07 | DNS rebinding / TOCTOU on resolved IP | resolve → validate IP → connect to pinned IP with `Host` header | `T07_dns_rebinding.test.ts` | OPEN |
| T08 | ReDoS via `regex_test` | worker thread + hard timeout + pattern length cap | `T08_redos.test.ts` | OPEN |
| T09 | Code execution via `math_eval` | AST allow-list evaluator; no `eval`, no `Function`, no `vm` | `T09_sandbox_escape.test.ts` | OPEN |
| T10 | Cross-principal data leak in `kv_store` | key namespacing by principal id; enumerate-scoped | `T10_tenant_isolation.test.ts` | OPEN |
| T11 | Abuse / flooding | per-principal token bucket, 429 + `Retry-After` | `T11_rate_limit.test.ts` | OPEN |
| T12 | Secrets in logs | `redact.ts` + assertion over captured log stream | `T12_log_redaction.test.ts` | OPEN |
| T13 | Prompt injection *via tool output* into the calling agent | output sanitization + untrusted-content wrapping | `T13_output_injection.test.ts` | OPEN |
| T14 | Tool poisoning / description tampering | tool manifest hash pinned in a test; descriptions are static, never user-supplied | `T14_tool_poisoning.test.ts` | OPEN |
| T15 | Session hijack / rebinding on Streamable HTTP | CSPRNG session id, bound to principal, `Origin`/`Host` validation, localhost bind in dev | `T15_session_binding.test.ts` | OPEN |

_All rows OPEN as of M0. M0 ships no security controls; it establishes the
architecture (middleware chain, withGuards pipeline) those controls slot into._
