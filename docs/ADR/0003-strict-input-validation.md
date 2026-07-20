# ADR-0003: Strict input validation via SDK-fed strict ZodObjects

- Status: Accepted
- Date: 2026-07-19
- Milestone: M1

## Context
CLAUDE.md §3 requires every tool's `inputSchema` to reject extra/unknown keys (`.strict()`),
and §0 forbids a control that passes for the wrong reason. `@modelcontextprotocol/sdk@1.29.0`
parses `params.arguments` BEFORE the tool callback runs and hands the callback only the parsed
data; a plain raw shape is wrapped in a NON-strict `z.object()` that silently STRIPS unknown
keys. A strict re-parse inside `withGuards` on that already-stripped `args` would always pass —
a false-positive control.

## Evidence (installed package source, read directly, plus a live in-memory round-trip)
- `dist/esm/server/mcp.js` `validateToolInput` → `safeParseAsync(normalizeObjectSchema(inputSchema), request.params.arguments)`; `executeToolHandler` passes `parseResult.data` to the callback.
- `mcp.js` `getZodSchemaObject`: a raw shape → `objectFromShape` (non-strict); a pre-built Zod schema instance → stored as-is.
- `zod-compat.js` `normalizeObjectSchema`: a v3 `ZodObject` is returned unchanged (preserving `.strict()`); `objectFromShape` uses a plain, non-strict `z.object(shape)`.
- `shared/protocol.d.ts` `RequestHandlerExtra` does not carry `params.arguments` — the raw args are unreachable from the callback's `extra`.
- A live in-memory round-trip (real `Client`/`McpServer` over `InMemoryTransport`) confirms: a raw-shape registration silently strips an extra key (`success:true`); a strict-object registration rejects it with `"Unrecognized key(s) in object: '<key>'"`, surfaced to the client as an `isError` result whose first text block matches `/unrecognized key/i`, with `structuredContent` absent.

## Decision
`register()` hands the SDK `z.object(tool.inputSchema).strict()` (a pre-built Zod schema
instance, accepted by `registerTool`'s typed `inputSchema?: InputArgs` parameter where
`InputArgs extends undefined | ZodRawShapeCompat | AnySchema`). The SDK stores it verbatim and
strict-parses the RAW arguments, rejecting unknown keys before `withGuards` runs. The `ToolDef`
contract keeps `inputSchema: I extends z.ZodRawShape`; strictness is applied once, centrally, at
the registration seam. Alternatives rejected: (a) raw args from `extra` — not present on the
type or at runtime; (b) overriding `server.server.setRequestHandler(CallToolRequestSchema, …)` —
reimplements SDK dispatch (manifest listing, error formatting, output validation) for no gain and
strictly more risk of hand-rolling protocol framing (CLAUDE.md §12).

## Proof
End-to-end in-memory Client↔Server dispatch: `{message:'hi', evil:'DROP'}` → isError with a
message matching `/unrecognized key/i`; wrong type → a distinct SDK validation error; the
advertised tool manifest gains `additionalProperties:false`; no stack trace or file path appears
in any error surfaced to the client. Reproduced by `tests/adversarial/T05_schema_rejection.test.ts`
and proven load-bearing by the delete-the-control drill (removing the strict registration turns
T05 red; restoring it turns T05 green again — both runs recorded in the M1 PR body).

## Consequences
Strict INPUT rejection is owned by the SDK parse fed a strict schema (not a numbered withGuards
step) — this is a deliberate, documented exception to "withGuards owns validation," justified
because the SDK's own dispatch runs strictly before withGuards and there is no way to intercept
raw arguments from within withGuards itself. withGuards owns steps 4 (arg byte cap), 6 (strict
OUTPUT validation), 7 (control-char strip/cap; T13 wrapping deferred to M4), and 9
(internal-detail-free error mapping).
