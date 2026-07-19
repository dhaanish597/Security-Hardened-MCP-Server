# ADR-0001: Language & runtime — TypeScript on Node 22 LTS

- Status: Accepted
- Date: 2026-07-18
- Milestone: M0

## Context
This repo must substantiate a resume claim about a hardened MCP server: 12
authenticated tools, schema validation, rate limiting, load-tested to 50+ concurrent
agent calls (CLAUDE.md §0). The choice of language is fixed in CLAUDE.md §1 and is
not relitigated; this ADR records the reasoning and tradeoffs.

## Decision
TypeScript (`strict: true`) on Node 22 LTS.

## Rationale
- The official MCP TypeScript SDK is the reference implementation and accepts Zod
  schemas natively for both `inputSchema` and `outputSchema`, which maps directly to
  the ToolDef contract (§3) and the schema-validation resume claim.
- Mounting Streamable HTTP on an Express route makes the trust boundary and the
  middleware chain (auth → rate limit → guards) explicit and testable in-process with
  supertest + a real SDK client. That explicitness is the portfolio artifact.
- Node's `worker_threads`, `AsyncLocalStorage`, and `AbortController` cover the
  concurrency/isolation/timeout primitives the later threat controls need
  (ReDoS worker, request context, per-tool timeout).

## Tradeoffs / risks
- `vm` is not a security boundary, so `math_eval` (M4) needs a hand-written AST
  allow-list evaluator rather than a language-provided sandbox (§6).
- Single-threaded event loop: CPU-bound tool work (regex, hashing) must be bounded
  and offloaded, or it becomes a DoS vector — hence the per-tool timeout and worker
  isolation controls.
- npm supply-chain surface is large; mitigated by pinned exact versions, a committed
  lockfile, and `npm audit`/gitleaks in CI as later milestones add that surface.

## Alternatives considered
- Python + FastMCP: strong ergonomics but relegated to a Stretch port (§10); the TS
  SDK is the reference and keeps the middleware boundary most explicit.
- Go: excellent concurrency story, but a less mature MCP SDK and more boilerplate for
  the Zod-equivalent schema-first validation the claim hinges on.
