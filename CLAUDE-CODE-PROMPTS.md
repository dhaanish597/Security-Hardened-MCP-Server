# Claude Code — kickoff prompt + build process

## How to use this

1. Create an empty repo folder, `cd` into it.
2. Drop `CLAUDE.md` at the root **first**. Claude Code reads it automatically.
3. Run `claude`, paste **Prompt 0** below.
4. After that, drive with the per-milestone prompts. `next` advances within a milestone.
5. One milestone per branch. Do not start M(n+1) until M(n) CI is green.

---

## Prompt 0 — bootstrap (paste once)

```
Read CLAUDE.md fully before doing anything. It is the constitution for this repo;
it overrides your defaults, including the stack decision and the "no control without
an adversarial test" rule.

Context: I am a CS undergrad building a security-hardened MCP server solo. This repo
must substantiate one resume claim honestly — 12 authenticated tools, schema
validation, rate limiting, load-tested to 50+ concurrent agent calls. Every claim
needs a passing adversarial test or a committed artifact behind it. If any target is
weak, tell me and strengthen the build. Do not inflate.

Before you write any SDK-touching code: the @modelcontextprotocol/sdk API has drifted
across versions (tool() vs registerTool(), transport constructors, output schema
support). Verify the current signatures against the official MCP docs or Context7,
then pin the exact version in package.json and record it in docs/ADR/0002-sdk-version.md.
Do not rely on your training data for these signatures.

Your first task is M0 only. Do not build tools 2-12 yet.

M0 deliverables:
1. Repo scaffold exactly matching the layout in CLAUDE.md §2 (empty dirs get .gitkeep).
2. package.json with pinned deps: @modelcontextprotocol/sdk, express, zod, pino,
   prom-client, vitest, supertest, tsx, typescript. Scripts: dev, build, start,
   test, test:adversarial, typecheck, lint.
3. tsconfig with strict: true, noUncheckedIndexedAccess, exactOptionalPropertyTypes.
4. src/types.ts — Principal, Scope, ToolContext, ToolDef<I,O> exactly as CLAUDE.md §3.
5. src/tools/registry.ts — register() + a withGuards() wrapper that is currently a
   pass-through with numbered TODO comments for each of the 9 steps in CLAUDE.md §3,
   so later milestones slot into a known shape.
6. src/tools/echo.ts — one tool, strict Zod input AND output schema.
7. src/server/createServer.ts, src/server/transports.ts, src/server/httpApp.ts,
   src/index.ts with MODE=stdio|http.
8. src/obs/logger.ts (pino, JSON, requestId field) and src/security/context.ts
   (AsyncLocalStorage carrying requestId + principal).
9. Multi-stage Dockerfile, non-root user, and docker-compose.yml with CPU/memory
   limits set (these limits get reported in the load test, so make them explicit).
10. tests/integration/smoke.test.ts — spins the HTTP app via supertest, connects a
    real MCP client from the SDK, lists tools, calls echo, asserts the structured
    output validates. Not a direct handler call.
11. docs/THREAT-MODEL.md with the full T01–T15 table from CLAUDE.md §5, every row
    marked OPEN, and docs/ADR/0001-language-choice.md recording the TypeScript
    decision and its tradeoffs.
12. .gitignore, .env.example (no real values), .nvmrc, README skeleton.

Constraints:
- No `any`.
- Auth, rate limiting, and the other 11 tools are explicitly out of scope for M0 —
  but leave the middleware chain in httpApp.ts stubbed in the CLAUDE.md §4 order with
  numbered TODOs so the ordering is fixed now and never argued about later.
- Every file you create, output in full.

Finish with:
(a) exact commands for me to run to verify M0 locally, including MCP Inspector;
(b) a Claim Audit table per CLAUDE.md §10;
(c) the single most likely thing to go wrong in M1 and how we avoid it.
```

---

## Milestone prompts

Paste at the start of each milestone, on a fresh branch.

### M1 — schema validation

```
M1. Branch m1/schema-validation.

Implement the real withGuards() dispatch (CLAUDE.md §3 steps 4, 6, 7, 9 only — authz
and rate limiting stay TODO until M2/M3). Add 4 tools with strict input AND output
schemas: get_time, hash_text, uuid_generate, json_validate.

Requirements:
- All input schemas .strict(): unknown keys are rejected, not stripped.
- Output validated against outputSchema before it leaves the server; a handler that
  returns a wrong shape must produce a server-side error, not a malformed response.
- Errors returned to the client are structured and internal-detail-free. Prove it:
  a test asserting no stack trace / file path appears in an error response.
- json_validate takes a user-supplied JSON Schema — treat that schema itself as
  hostile input. Cap schema size and nesting depth. Tell me what attack that prevents.

Tests: tests/adversarial/T05_schema_rejection.test.ts covering extra key, missing
required, wrong type, deeply nested payload, and a unicode/control-char string.

Then: flip T05 to CLOSED in docs/THREAT-MODEL.md, Claim Audit, and show me the exact
lines to delete to make T05 fail (I will verify the test is real).
```

### M2 — auth + scopes

```
M2. Branch m2/auth.

Implement src/security/auth.ts and src/security/scopes.ts.

- Bearer token in Authorization header. Tokens stored hashed (SHA-256 min, argon2id
  preferred) in config loaded from env; plaintext never in the repo.
- Constant-time comparison. Explain in a comment why string === is unacceptable here.
- Resolve token -> Principal { id, scopes[], rateLimitTier }. Populate
  AsyncLocalStorage. Absent principal at the tool layer throws, never defaults.
- Enable step 2 of withGuards: requiredScope check per tool.
- 401 vs 403 semantics correct, with WWW-Authenticate on 401.
- Reject before the MCP transport touches the body.
- redact.ts as a pino serializer: token material never reaches logs.

Tests: T01 unauthenticated, T02 forged/malformed/revoked/wrong-prefix token,
T03 scope escalation (valid token, tool it lacks scope for), T12 log redaction
asserting over a captured pino stream.

Also add src/security/origin.ts (Origin/Host validation) now and a note in the threat
model that T15 is partially addressed — full session binding lands in M4.
```

### M3 — rate limiting + guards

```
M3. Branch m3/rate-limiting.

Implement the two-layer limiter described in CLAUDE.md §4, plus guards.ts.

- Per-principal token bucket at HTTP layer (request volume).
- Per-principal-per-cost-class bucket at the tool layer (invocation volume).
- Explain, in the PR description you draft, why a single-layer limiter is bypassable
  by JSON-RPC batching. This is an interview answer; make it crisp.
- 429 with Retry-After and a structured MCP error at the tool layer.
- guards.ts: body size limit, per-tool timeout via AbortSignal that genuinely cancels
  the handler, global concurrency cap that sheds load rather than queueing unbounded.
- Limiter storage failure must fail closed.

Tests: T04 oversized payload (both HTTP body and per-tool arg cap), T11 rate limit —
including a batched-call test proving the tool-layer limiter catches what the HTTP
layer cannot, and a test that a timeout actually aborts rather than leaking the
handler.

Add prom-client metrics now: per-tool latency histogram, error counter by class,
rate_limit_hits, auth_failures. Expose /metrics behind its own scope.
```

### M4 — full 12 tools + security showcases

```
M4. Branch m4/tools. This is the biggest milestone; do it tool by tool, not all at
once. Start with url_metadata and stop for my review before continuing.

Remaining tools: text_summarize_stats, unit_convert, url_metadata, math_eval,
password_strength, regex_test, kv_store.

Hard requirements from CLAUDE.md §6 — do not shortcut these:
- url_metadata: host allow-list, reject IP literals, resolve DNS then validate EVERY
  resolved address against the private/loopback/link-local denylist, connect to the
  PINNED IP with an explicit Host header, redirects disabled, response byte cap,
  content-type check. Tests T06 and T07 must include a redirect chain aimed at
  169.254.169.254 and a hostname that resolves to a private address.
- math_eval: AST allow-list evaluator. No eval, no new Function, no vm — Node's vm is
  not a security boundary and I want that stated in a comment. Operator whitelist,
  depth cap, magnitude cap, no property access, no prototype reachability. T09 must
  include constructor/prototype escape attempts and a resource-exhaustion expression.
- regex_test: worker_threads with terminate() on timeout, or RE2. A setTimeout cannot
  interrupt backtracking on the event loop. T08 must use a pattern that provably
  hangs a naive implementation and assert we return an error within the budget.
- kv_store: every key namespaced by principal id, list/enumerate scoped. T10 must
  write as principal A and prove principal B can neither read nor enumerate it.
- All fetched third-party content sanitized and wrapped as untrusted in structured
  output (T13). Tool descriptions are static constants; T14 pins a hash of the tool
  manifest so a description change breaks the build.
- T15: CSPRNG session ids bound to principal; a session id presented with a different
  principal is rejected.

For each tool, before writing code, state in one sentence the threat it demonstrates
and how its test proves the control. Then implement, then test, then close the threat
model row.
```

### M5 — load test + evidence

```
M5. Branch m5/load-test.

Build loadtest/k6/agents.js driving genuinely concurrent MCP clients over Streamable
HTTP against the containerised server.

Scenarios:
1. baseline_50 — constant-vus 50, realistic mix (~70% valid cheap, 15% valid
   expensive, 10% schema-invalid, 5% unauthenticated), high-limit load-test principal.
2. ramp_to_break — ramping-vus until p99 or error rate degrades; find and report the knee.
3. limiter_under_load — normal-tier principal, prove 429s fire correctly under
   concurrency and that legitimate traffic on another principal is unaffected.

Rules (CLAUDE.md §9): 429 is NOT a success; break out 2xx / validation-4xx / 429 /
5xx / timeout as separate series. Report p50/p95/p99/max, RPS, duration, VU count,
container CPU/memory limits, and whether harness and server shared a host.

Emit k6 JSON summaries into loadtest/report/ and COMMIT them — they are the evidence.
Write docs/LOAD-TEST.md with method, raw numbers, and honest caveats.

Finally: rewrite the README results section with the real numbers, and give me a final
Claim Audit. For any phrase of the resume bullet that is PARTIAL or NOT YET, propose
replacement wording that is defensible. I would rather ship a smaller true claim.
```

---

## Driving rules

- `next` — advance within the current milestone.
- `audit` — re-run the Claim Audit against current repo state.
- `break it` — ask Claude Code to attack its own control and report what it found.
- After each control lands: **delete the control locally, confirm its test goes red,
  restore.** If the test stays green, the test is theatre. Do this yourself; it is
  the single highest-value habit in this project.
- Keep context clean: `/clear` between milestones, since `CLAUDE.md` reloads anyway.
