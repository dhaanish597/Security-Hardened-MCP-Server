# Security-Hardened MCP Server

A TypeScript Model Context Protocol server built to be defensible in an interview:
every security control is backed by an adversarial test or a committed artifact, or
it is listed as an open finding. Built on the official `@modelcontextprotocol/sdk`
(Streamable HTTP + stdio), Express 5, and Zod.

> Status: **M0 (bootstrap)** — repo skeleton, pinned SDK, Docker, and a single `echo`
> tool reachable over Streamable HTTP and stdio with a green smoke test. No security
> controls are implemented yet; all threat-model rows are OPEN.

## Architecture

```
requestId → originCheck → bodyLimit → auth → httpRateLimit → concurrencyCap
          → StreamableHTTPServerTransport → McpServer dispatch
              → withGuards: authz → rate limit → arg cap → timeout
                → output validate → sanitize → audit
```
(In M0 only `requestId` and body parsing are live; the rest are ordered stubs.)

## Tools (12 planned)

| Tool | Scope | Demonstrates | Status |
|---|---|---|---|
| `echo` | `echo:call` | connectivity / baseline | Implemented |
| `get_time` | `time:read` | — | Not yet implemented |
| `hash_text` | `hash:compute` | — | Not yet implemented |
| `uuid_generate` | `uuid:generate` | — | Not yet implemented |
| `json_validate` | `json:validate` | hostile-schema handling | Not yet implemented |
| `text_summarize_stats` | `text:analyze` | — | Not yet implemented |
| `unit_convert` | `unit:convert` | — | Not yet implemented |
| `url_metadata` | `url:read` | SSRF defense (T06/T07) | Not yet implemented |
| `math_eval` | `math:eval` | AST sandbox (T09) | Not yet implemented |
| `password_strength` | `password:analyze` | — | Not yet implemented |
| `regex_test` | `regex:test` | ReDoS defense (T08) | Not yet implemented |
| `kv_store` | `kv:read` / `kv:write` | per-principal isolation (T10) | Not yet implemented |

## Threat model
See [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md). All rows are OPEN in M0.

## How to run

Prerequisites: Node 22 (`nvm use`), Docker.

```bash
npm ci

# HTTP (Streamable HTTP on :3000)
MODE=http PORT=3000 npm run dev
curl -s localhost:3000/healthz            # -> {"status":"ok"}

# stdio (JSON-RPC over stdin/stdout; logs go to stderr)
npm run build
MODE=stdio node dist/index.js

# Docker
docker build -t security-hardened-mcp-server:latest .
docker run --rm -e MODE=http -p 3000:3000 security-hardened-mcp-server:latest
# or: docker compose up --build
```

Inspect with MCP Inspector:
```bash
# HTTP: run the server, then open the Inspector and connect Streamable HTTP to
#   http://localhost:3000/mcp
npx @modelcontextprotocol/inspector
# stdio: Inspector launches the server itself
MODE=stdio npx @modelcontextprotocol/inspector node dist/index.js
```

## Known limitations (M0)
- No authentication, no rate limiting, no scopes — every threat-model row is OPEN.
- Only `echo` is implemented. Input unknown-key rejection (strict `.strict()`) and
  output validation-on-error land in M1.
- Not deployed; single-host only.
