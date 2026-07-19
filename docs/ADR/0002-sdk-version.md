# ADR-0002: MCP SDK version pin

- Status: Accepted
- Date: 2026-07-18
- Milestone: M0

## Decision
Pin `@modelcontextprotocol/sdk` to **1.29.0** (exact, in package.json). Pin `zod` to
**3.25.76**.

## Why 1.29.0
- Latest stable release per the npm registry (`dist-tags.latest = 1.29.0`, published
  2026-06-04; verified 2026-07-18). The only newer version is `2.0.0-alpha.2`, a
  pre-release, which is rejected for a portfolio build that must be reproducible.
- CLAUDE.md §1 warns the registration/transport API has drifted across versions
  (`tool()` vs `registerTool()`, transport constructors). Signatures below were
  verified against current docs, not training data.

## Why zod 3.25.76 (not 4.x)
- The SDK supports `zod: "^3.25 || ^4.0"` (its declared dependency/peer range).
- CLAUDE.md §3's ToolDef generics are written zod-3 style
  (`ToolDef<I extends z.ZodRawShape, O extends z.ZodRawShape>`, `z.infer<z.ZodObject<I>>`).
  Zod 4 reworks `ZodObject` generics; staying on zod 3.25.x keeps §3 typechecking
  clean with no contract change. 3.25.76 is the latest 3.x within the SDK range.

## Toolchain note (compat catch)
`typescript-eslint@8.64.0` peer-requires `typescript >=4.8.4 <6.1.0`. The current
`typescript@7.0.2` would break lint, so TypeScript is pinned to **5.9.3** (supports
all of `strict`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`, NodeNext).

## Verified API signatures (sources: Context7 `/modelcontextprotocol/typescript-sdk/v1.29.0`; npm registry)
- Server: `new McpServer({ name, version })`
- Tool: `server.registerTool(name, { title?, description?, inputSchema?: ZodRawShape, outputSchema?: ZodRawShape }, cb)`
  — the SDK generates JSON Schema from the raw shapes, validates input, and validates
  `structuredContent` against `outputSchema` before the result leaves the server.
  Handlers return `{ content: [...], structuredContent }`.
- HTTP transport (stateful): `new StreamableHTTPServerTransport({ sessionIdGenerator: () => randomUUID(), onsessioninitialized })`;
  `transport.handleRequest(req, res, req.body)`; `transport.sessionId`; `transport.onclose`.
  `isInitializeRequest(body)` imported from `@modelcontextprotocol/sdk/types.js`.
- stdio transport: `new StdioServerTransport()`; `await server.connect(transport)`.
- Client (for tests/Inspector): `new Client({ name, version })`;
  `new StreamableHTTPClientTransport(new URL(url))`; `client.connect(transport)`;
  `client.listTools()`; `client.callTool({ name, arguments })` (validates output
  against the advertised schema).
- Import subpaths (from the 1.29.0 `exports` map): `.../server/mcp.js`,
  `.../server/streamableHttp.js`, `.../server/stdio.js`, `.../client/index.js`,
  `.../client/streamableHttp.js`, `.../types.js`.

## Risk
Signatures were verified against Context7 (pinned to v1.29.0) and the npm registry,
not against a locally installed package. If `npm run typecheck`/`npm test` surface a
mismatch (e.g., `ToolCallback` export path, a transport option name), correct against
the pinned source above and update this ADR — do not guess or fall back to `any`.
