# M0 Bootstrap Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Do the tasks **in order**; each ends with a Verify step and a conventional commit. Do not start a task before its predecessor's Verify passes. Branch: `m0/bootstrap`.

**Goal:** Stand up the repository skeleton for a security-hardened Model Context Protocol server such that **one tool (`echo`) is reachable over both Streamable HTTP and stdio**, an integration smoke test drives it with a **real MCP SDK client**, and every architectural seam (middleware chain, `withGuards` pipeline, threat model, ADRs) is stubbed in its final shape so later milestones slot in without re-litigating ordering. Auth, rate limiting, and tools 2–12 are **out of scope** for M0.

M0 is "done" (CLAUDE.md §10) when: code merged, CI green, docs updated, and the human can demo `echo` over HTTP + stdio and connect MCP Inspector.

**Architecture:**

```
src/index.ts  (MODE=stdio|http)
   ├── runStdio()  → StdioServerTransport ── McpServer(createServer)
   └── runHttp()   → Express app (httpApp.ts)
         Middleware chain (CLAUDE.md §4, order FIXED here):
           requestId → originCheck → bodyLimit → auth → httpRateLimit → concurrencyCap
           (requestId real; bodyLimit = express.json; the rest are documented pass-throughs)
         POST/GET/DELETE /mcp → StreamableHTTPServerTransport (per-session) ── McpServer(createServer)
                                          └── McpServer dispatch
                                                └── registry.register() wires withGuards(tool)
                                                      withGuards = pass-through with 9 numbered TODOs (§3)
                                                        └── tool.handler(args, ctx)
```

Cross-cutting: `security/context.ts` = `AsyncLocalStorage<{requestId, principal}>`; `obs/logger.ts` = pino JSON **to stderr** (stdout is owned by the stdio protocol) with `requestId` auto-injected via a mixin.

**Tech Stack (pinned — see ADR-0002):**

| Layer | Package | Exact pin |
|---|---|---|
| Runtime | Node | 22 LTS (`.nvmrc`) |
| MCP SDK | `@modelcontextprotocol/sdk` | **1.29.0** |
| HTTP | `express` | 5.2.1 |
| Validation | `zod` | 3.25.76 |
| Logging | `pino` | 10.3.1 |
| Metrics (dep only in M0) | `prom-client` | 15.1.3 |
| Tests | `vitest` / `@vitest/coverage-v8` | 4.1.10 |
| HTTP test | `supertest` | 7.2.2 |
| TS | `typescript` | 5.9.3 |
| Dev runner | `tsx` | 4.23.1 |
| Lint | `eslint` 10.7.0 / `@eslint/js` 10.0.1 / `typescript-eslint` 8.64.0 | — |
| Types | `@types/node` 22.20.1 / `@types/express` 5.0.6 / `@types/supertest` 7.2.1 | — |
| Dev log pretty | `pino-pretty` 13.1.3 | — |

Import subpaths (verified against the `1.29.0` `exports` map): `@modelcontextprotocol/sdk/server/mcp.js`, `.../server/streamableHttp.js`, `.../server/stdio.js`, `.../client/index.js`, `.../client/streamableHttp.js`, `.../types.js`.

## Global Constraints (verbatim from CLAUDE.md — do not deviate)

- **`any` is banned** (§7). Use `unknown` + a Zod parse at the boundary.
- tsconfig: **`strict: true`, `noUncheckedIndexedAccess`, `exactOptionalPropertyTypes`** (Prompt 0 #3).
- Every input schema and output schema is **`.strict()`** (§5 T05 target; strict runtime rejection is wired in M1, but schemas are authored strict now).
- **Never hand-roll MCP protocol framing / raw JSON-RPC** (§1, §12). All protocol behavior via the SDK.
- Required `package.json` scripts: **`dev, build, start, test, test:adversarial, typecheck, lint`** (Prompt 0 #2).
- Docker: **multi-stage, distroless/alpine, non-root user** (§1, Prompt 0 #9); `docker-compose.yml` sets explicit `cpus`/`mem_limit` (reported in M5 load test).
- Smoke test drives a **real Streamable HTTP server via supertest with a real MCP client from the SDK** — not a direct handler call, not raw fetch (§8).
- **Middleware order (§4), fixed now:** `requestId → originCheck → bodyLimit → auth → httpRateLimit → concurrencyCap → StreamableHTTPServerTransport → McpServer dispatch`.
- **`withGuards` 9-step pipeline (§3), numbered TODOs that later milestones fill IN ORDER (never renumber):** 1 resolve Principal (absent ⇒ throw, never default) · 2 authorize scope · 3 per-tool-class rate limit · 4 serialized-arg byte cap · 5 execute under `timeoutMs` with `AbortSignal` · 6 validate output against `outputSchema` · 7 sanitize output · 8 emit metric + audit log · 9 map any throw to a structured MCP error (never leak internals).
- **ToolDef contract (§3), reproduce exactly** (see Task 3).
- **The 12 tools (§3):** `echo, get_time, hash_text, uuid_generate, json_validate, text_summarize_stats, unit_convert, url_metadata, math_eval, password_strength, regex_test, kv_store`. Only `echo` exists in M0.
- **Fail closed everywhere** (§4). No default principal, no `catch {}` that continues.
- `.env`/secrets never committed; fixtures use obviously-fake values (§12).

---

### Task 1: Repo scaffold + toolchain config

**Files:** `package.json`, `package-lock.json` (generated), `tsconfig.json`, `tsconfig.build.json`, `vitest.config.ts`, `eslint.config.js`, `.gitignore`, `.env.example`, `.nvmrc`, plus the directory tree with `.gitkeep` in empty dirs.

**Steps:**

1. [ ] Create `.nvmrc`:
```
22
```

2. [ ] Create `package.json` (note `"type": "module"`, all deps pinned exact — no `^`):
```json
{
  "name": "security-hardened-mcp-server",
  "version": "0.1.0",
  "private": true,
  "type": "module",
  "engines": { "node": ">=22 <25" },
  "scripts": {
    "dev": "tsx watch src/index.ts",
    "build": "tsc -p tsconfig.build.json",
    "start": "node dist/index.js",
    "test": "vitest run",
    "test:adversarial": "vitest run tests/adversarial --passWithNoTests",
    "typecheck": "tsc --noEmit -p tsconfig.json",
    "lint": "eslint ."
  },
  "dependencies": {
    "@modelcontextprotocol/sdk": "1.29.0",
    "express": "5.2.1",
    "pino": "10.3.1",
    "prom-client": "15.1.3",
    "zod": "3.25.76"
  },
  "devDependencies": {
    "@eslint/js": "10.0.1",
    "@types/express": "5.0.6",
    "@types/node": "22.20.1",
    "@types/supertest": "7.2.1",
    "@vitest/coverage-v8": "4.1.10",
    "eslint": "10.7.0",
    "pino-pretty": "13.1.3",
    "supertest": "7.2.2",
    "tsx": "4.23.1",
    "typescript": "5.9.3",
    "typescript-eslint": "8.64.0",
    "vitest": "4.1.10"
  }
}
```

3. [ ] Create `tsconfig.json` (base = typecheck config, covers `src` + `tests`):
```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "NodeNext",
    "moduleResolution": "NodeNext",
    "lib": ["ES2023"],
    "types": ["node"],
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "exactOptionalPropertyTypes": true,
    "noImplicitOverride": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "noFallthroughCasesInSwitch": true,
    "forceConsistentCasingInFileNames": true,
    "isolatedModules": true,
    "resolveJsonModule": true,
    "esModuleInterop": true,
    "skipLibCheck": true,
    "declaration": false,
    "sourceMap": true,
    "noEmit": true,
    "outDir": "dist",
    "rootDir": "."
  },
  "include": ["src/**/*.ts", "tests/**/*.ts"],
  "exclude": ["node_modules", "dist", "coverage"]
}
```

4. [ ] Create `tsconfig.build.json` (emits `src` only to `dist`):
```json
{
  "extends": "./tsconfig.json",
  "compilerOptions": {
    "noEmit": false,
    "rootDir": "src",
    "outDir": "dist"
  },
  "include": ["src/**/*.ts"],
  "exclude": ["node_modules", "dist", "coverage", "tests"]
}
```

5. [ ] Create `vitest.config.ts`:
```ts
import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    coverage: {
      provider: 'v8',
      reportsDirectory: './coverage',
      include: ['src/**/*.ts'],
      // CLAUDE.md §8 mandates an 80% floor on src/security/ and src/tools/lib/.
      // Those dirs are empty in M0; thresholds are enabled as they fill in M2–M4.
    },
  },
});
```

6. [ ] Create `eslint.config.js` (flat config, ESM; `recommended` already sets `no-explicit-any` to error — we restate it to satisfy CLAUDE.md §7 explicitly):
```js
import js from '@eslint/js';
import tseslint from 'typescript-eslint';

export default tseslint.config(
  { ignores: ['dist/**', 'coverage/**', 'node_modules/**'] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    rules: {
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
      ],
    },
  },
);
```

7. [ ] Create `.gitignore`:
```
node_modules/
dist/
coverage/
*.log
npm-debug.log*
.env
.env.*
!.env.example
.DS_Store
# loadtest/report/ holds committed load-test evidence — do NOT ignore it (CLAUDE.md §2).
```

8. [ ] Create `.env.example` (obviously no real values):
```
# Copy to .env for local runs. NEVER commit real values (CLAUDE.md §12).
# M0 uses only runtime settings below. Auth config arrives in M2.
MODE=http
PORT=3000
LOG_LEVEL=info

# --- Reserved for M2 (auth). Tokens are stored HASHED (SHA-256/argon2id);
# --- plaintext lives only in a local .env, never in git. Leave blank here.
# MCP_TOKENS=
```

9. [ ] Create the directory tree and `.gitkeep` files for dirs that stay empty in M0:
```
src/tools/lib/.gitkeep
tests/unit/.gitkeep
tests/adversarial/.gitkeep
loadtest/k6/.gitkeep
loadtest/report/.gitkeep
```
   Note: `src/security/`, `src/tools/`, `src/server/`, `src/obs/` get real files in later tasks (no `.gitkeep`). Files listed in §2 that belong to later milestones (`auth.ts`, `scopes.ts`, `rateLimit.ts`, `guards.ts`, `origin.ts`, `redact.ts`, `metrics.ts`, the other 11 tools, `lib/*`) are **not** created as empty stubs in M0 — they land with their controls.

10. [ ] Run `npm install` to generate `package-lock.json`, then confirm the toolchain resolves:
```
npm install
npm run lint        # expect: no TS files yet besides configs → passes
npx tsc --version   # expect: 5.9.3
```
   Commit `package-lock.json`. (CI uses `npm ci`, which requires it.)

**Verify & commit:** `npm install` succeeds; `package-lock.json` present. Commit: `chore(m0): scaffold repo, pin toolchain, tsconfig/eslint/vitest config`.

---

### Task 2: CI workflow

**Files:** `.github/workflows/ci.yml`

> Ordered right after scaffold because it depends only on the `package.json` scripts. This workflow will **not** go fully green until the source tasks (3–9) land; that is expected on the `m0/bootstrap` branch. The M0 merge gate (§10) requires it green only when the milestone is complete — do not merge to `main` before then.

**Steps:**

1. [ ] Create `.github/workflows/ci.yml`:
```yaml
name: CI

on:
  push:
    branches: ['**']
  pull_request:

jobs:
  build-and-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version-file: '.nvmrc'
          cache: 'npm'
      - run: npm ci
      - run: npm run typecheck
      - run: npm run lint
      - run: npm run build
      - run: npm test
      # CLAUDE.md §8 requires CI to run: typecheck, lint, unit, integration, adversarial,
      # `npm audit`, gitleaks. M0 has no adversarial tests, security controls, or committed
      # secrets surface yet, so those steps are added as their pieces land:
      #   - tests/adversarial/*  → from M1 onward (`npm run test:adversarial`)
      #   - `npm audit --omit=dev` + gitleaks → wired when auth/tools introduce that surface.
```

**Verify & commit:** YAML parses (`npx --yes yaml-lint .github/workflows/ci.yml` optional). Commit: `ci(m0): add typecheck/lint/build/test workflow (adversarial/audit/gitleaks deferred)`.

---

### Task 3: `src/types.ts` — Principal, Scope, ToolContext, ToolDef

**Files:** `src/types.ts`

**Interfaces exposed:** `Scope`, `RateLimitTier`, `Principal`, `ToolContext`, `ToolDef<I, O>`.

**Steps:**

1. [ ] Create `src/types.ts`. `ToolDef` is reproduced **exactly** per CLAUDE.md §3 (no `readonly` added there); surrounding types are defined to support it:
```ts
import type { z } from 'zod';
import type { Logger } from 'pino';

/**
 * Authorization scopes. One per capability; a Principal is granted a subset.
 * Finalized (with the principal→tool authorization map) in src/security/scopes.ts (M2).
 */
export type Scope =
  | 'echo:call'
  | 'time:read'
  | 'hash:compute'
  | 'uuid:generate'
  | 'json:validate'
  | 'text:analyze'
  | 'unit:convert'
  | 'url:read'
  | 'math:eval'
  | 'password:analyze'
  | 'regex:test'
  | 'kv:read'
  | 'kv:write';

export type RateLimitTier = 'default' | 'loadtest';

/** An authenticated caller. Resolved from a bearer token in M2; never fabricated. */
export interface Principal {
  readonly id: string;
  readonly scopes: readonly Scope[];
  readonly rateLimitTier: RateLimitTier;
}

/** Per-invocation context handed to a tool handler by withGuards. */
export interface ToolContext {
  readonly requestId: string;
  /** Cancels the handler when the per-tool timeout fires (withGuards step 5, M3). */
  readonly signal: AbortSignal;
  readonly logger: Logger;
  /**
   * The authenticated principal. `null` until auth lands (M2): M0 fabricates no
   * default principal (CLAUDE.md §4). withGuards step 1 will require it non-null.
   */
  readonly principal: Principal | null;
}

// --- ToolDef: reproduced verbatim from CLAUDE.md §3. Single source of truth. ---
export interface ToolDef<I extends z.ZodRawShape, O extends z.ZodRawShape> {
  name: string;
  title: string;
  description: string;        // treated as untrusted-adjacent: see §6 tool poisoning
  inputSchema: I;             // Zod, .strict() — extra keys rejected
  outputSchema: O;            // Zod — validated before return
  requiredScope: Scope;
  costClass: 'cheap' | 'expensive';
  timeoutMs: number;
  maxInputBytes: number;
  handler: (args: z.infer<z.ZodObject<I>>, ctx: ToolContext) => Promise<z.infer<z.ZodObject<O>>>;
}
```

**Verify & commit:** `npm run typecheck` passes. Commit: `feat(m0): add core types (Principal, Scope, ToolContext, ToolDef)`.

---

### Task 4: `src/security/context.ts` + `src/obs/logger.ts`

**Files:** `src/security/context.ts`, `src/obs/logger.ts`

**Interfaces exposed:** `RequestContext`, `runWithContext`, `getContext`, `requirePrincipal`; `logger`.

**Steps:**

1. [ ] Create `src/security/context.ts` (AsyncLocalStorage carrying requestId + principal):
```ts
import { AsyncLocalStorage } from 'node:async_hooks';
import type { Principal } from '../types.js';

export interface RequestContext {
  readonly requestId: string;
  readonly principal: Principal | null;
}

const storage = new AsyncLocalStorage<RequestContext>();

/** Runs `fn` with `ctx` bound to the async-local store for its entire async subtree. */
export function runWithContext<T>(ctx: RequestContext, fn: () => T): T {
  return storage.run(ctx, fn);
}

export function getContext(): RequestContext | undefined {
  return storage.getStore();
}

/**
 * Returns the authenticated principal or throws. Used by withGuards step 1 (M2+).
 * CLAUDE.md §3/§4: an absent principal must throw — never default, never best-effort.
 */
export function requirePrincipal(): Principal {
  const ctx = storage.getStore();
  if (ctx === undefined || ctx.principal === null) {
    // TODO(M2): map to a structured 401/AuthError instead of a bare Error.
    throw new Error('no authenticated principal in request context');
  }
  return ctx.principal;
}
```

2. [ ] Create `src/obs/logger.ts` (pino JSON, **stderr**, `requestId` auto-attached):
```ts
import pino from 'pino';
import { getContext } from '../security/context.js';

const LOG_LEVEL = process.env.LOG_LEVEL ?? 'info';

/**
 * JSON logger writing to STDERR (fd 2). The stdio MCP transport owns stdout for
 * JSON-RPC framing, so any log on stdout corrupts the protocol stream. stderr is
 * correct for http mode too. `requestId` is injected on every line from the
 * AsyncLocalStorage context (src/security/context.ts).
 */
export const logger = pino(
  {
    level: LOG_LEVEL,
    formatters: {
      level(label: string): { level: string } {
        return { level: label };
      },
    },
    mixin(): Record<string, unknown> {
      const ctx = getContext();
      return ctx === undefined ? {} : { requestId: ctx.requestId };
    },
    // TODO(M2, T12): register src/security/redact.ts as a serializer so token
    // material (Authorization headers, token fingerprints) never reaches logs.
  },
  process.stderr,
);
```

**Verify & commit:** `npm run typecheck` passes. Commit: `feat(m0): request-scoped context (ALS) and pino stderr logger with requestId`.

---

### Task 5: `src/tools/registry.ts` + `src/tools/echo.ts`

**Files:** `src/tools/registry.ts`, `src/tools/echo.ts`

**Interfaces exposed:** `withGuards(tool)`, `register(server, tool)`; `echoTool`.

**Steps:**

1. [ ] Create `src/tools/registry.ts` — `register()` + `withGuards()` pass-through carrying **all 9 numbered TODOs (§3), in order, never skipping a number**:
```ts
import type { z } from 'zod';
import type { McpServer, ToolCallback } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import type { ToolDef, ToolContext } from '../types.js';
import { getContext } from '../security/context.js';
import { logger } from '../obs/logger.js';

/**
 * Wraps a tool handler with the withGuards pipeline (CLAUDE.md §3).
 * M0: PASS-THROUGH. Each numbered slot is filled IN ORDER by a later milestone.
 * Do NOT renumber — later prompts reference these exact step numbers.
 */
export function withGuards<I extends z.ZodRawShape, O extends z.ZodRawShape>(
  tool: ToolDef<I, O>,
): ToolCallback<I> {
  const guarded: ToolCallback<I> = async (args, extra): Promise<CallToolResult> => {
    // 1. TODO(M2): resolve Principal from AsyncLocalStorage — absent ⇒ throw, never default.
    // 2. TODO(M2): authorize principal.scopes ⊇ tool.requiredScope (403 on miss).
    // 3. TODO(M3): per-tool-class rate limit check (see §4 for why this is ALSO at this layer).
    // 4. TODO(M3): serialized-arg byte cap against tool.maxInputBytes.
    // 5. TODO(M3): execute under tool.timeoutMs with an AbortSignal that cancels the handler.
    // 6. TODO(M1): validate output against z.object(tool.outputSchema).strict() before return.
    // 7. TODO(M4): sanitize output — strip control chars, cap length, wrap untrusted content (T13).
    // 8. TODO(M2/M3): emit prom-client metric + structured audit log line.
    // 9. TODO(M1): map any throw to a structured MCP error — never leak stack traces/internals.
    const context = getContext();
    const ctx: ToolContext = {
      requestId: context?.requestId ?? String(extra.requestId),
      signal: extra.signal,
      logger: logger.child({ tool: tool.name }),
      principal: context?.principal ?? null,
    };
    // `args` (SDK-inferred) and z.infer<z.ZodObject<I>> are the same zod-3 inference.
    // If tsc flags a mismatch, reconcile with `args as z.infer<z.ZodObject<I>>` (an
    // assertion between equivalent types — NOT `any`).
    const output = await tool.handler(args, ctx);
    return {
      content: [{ type: 'text', text: JSON.stringify(output) }],
      structuredContent: output,
    };
  };
  return guarded;
}

/**
 * Registers a ToolDef with an McpServer. The SDK generates JSON Schema from the raw
 * shapes, validates input, and validates `structuredContent` against outputSchema
 * before the response leaves the server. Strict unknown-key REJECTION on input is
 * enforced by withGuards (§3, T05) starting M1.
 */
export function register<I extends z.ZodRawShape, O extends z.ZodRawShape>(
  server: McpServer,
  tool: ToolDef<I, O>,
): void {
  server.registerTool(
    tool.name,
    {
      title: tool.title,
      description: tool.description,
      inputSchema: tool.inputSchema,
      outputSchema: tool.outputSchema,
    },
    withGuards(tool),
  );
}
```
   Note (SDK type risk): if `ToolCallback` is not exported from `.../server/mcp.js` in 1.29.0, replace the return type with an explicit `(args: z.infer<z.ZodObject<I>>, extra: { signal: AbortSignal; requestId: string | number }) => Promise<CallToolResult>` and let `registerTool` structurally check it. Confirm with `npm run typecheck`. Do not introduce `any`.

2. [ ] Create `src/tools/echo.ts` — one tool, strict Zod input **and** output shapes:
```ts
import { z } from 'zod';
import type { ToolDef } from '../types.js';

const ECHO_TIMEOUT_MS = 5_000;
const ECHO_MAX_INPUT_BYTES = 64 * 1024; // 64 KiB (CLAUDE.md §7 named-constant convention)
const ECHO_MAX_MESSAGE_CHARS = 4_096;

const inputSchema = {
  message: z
    .string()
    .min(1)
    .max(ECHO_MAX_MESSAGE_CHARS)
    .describe('The text to echo back verbatim.'),
} satisfies z.ZodRawShape;

const outputSchema = {
  message: z.string().describe('The echoed text, identical to the input.'),
} satisfies z.ZodRawShape;

export const echoTool: ToolDef<typeof inputSchema, typeof outputSchema> = {
  name: 'echo',
  title: 'Echo',
  description: 'Returns the provided message unchanged. Diagnostic connectivity check.',
  inputSchema,
  outputSchema,
  requiredScope: 'echo:call',
  costClass: 'cheap',
  timeoutMs: ECHO_TIMEOUT_MS,
  maxInputBytes: ECHO_MAX_INPUT_BYTES,
  handler: async ({ message }) => ({ message }),
};
```
   Note: the `.strict()` unknown-key rejection is applied centrally in `withGuards` (M1); the schemas here are authored as narrow field constraints so that step is a one-line change.

**Verify & commit:** `npm run typecheck` + `npm run lint` pass. Commit: `feat(m0): tool registry + withGuards pass-through (9 TODOs) and echo tool`.

---

### Task 6: Server layer — `createServer.ts`, `transports.ts`, `httpApp.ts`, `index.ts`

**Files:** `src/server/createServer.ts`, `src/server/transports.ts`, `src/server/httpApp.ts`, `src/index.ts`

**Interfaces exposed:** `createServer()`; `runStdio()`, `runHttp(port)`; `createHttpApp()`.

**Steps:**

1. [ ] Create `src/server/createServer.ts`:
```ts
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { register } from '../tools/registry.js';
import { echoTool } from '../tools/echo.js';

const SERVER_NAME = 'security-hardened-mcp-server';
const SERVER_VERSION = '0.1.0';

/** Builds a fresh McpServer with every tool registered. One instance per session. */
export function createServer(): McpServer {
  const server = new McpServer({ name: SERVER_NAME, version: SERVER_VERSION });
  // Tool registration loop — add one register() call per tool as milestones land.
  register(server, echoTool);
  return server;
}
```

2. [ ] Create `src/server/httpApp.ts` — Express app with the **§4 middleware chain stubbed in exact order** and stateful Streamable HTTP session management:
```ts
import express, {
  type Express,
  type NextFunction,
  type Request,
  type Response,
} from 'express';
import { randomUUID } from 'node:crypto';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import { createServer } from './createServer.js';
import { runWithContext } from '../security/context.js';

const MCP_ENDPOINT = '/mcp';
// Coarse M0 ceiling so the transport can parse bodies. TODO(M3, T04): replace with a
// structured 413 + per-tool arg byte cap; this is NOT the final body-limit control.
const MAX_BODY_BYTES = 1 * 1024 * 1024; // 1 MiB

export function createHttpApp(): Express {
  const app = express();
  app.disable('x-powered-by');

  // ===== Middleware chain — CLAUDE.md §4 order. This ordering is FIXED; do not reorder. =====

  // 1. requestId (IMPLEMENTED): assign id, bind ALS context, echo header.
  app.use((_req: Request, res: Response, next: NextFunction): void => {
    const requestId = randomUUID();
    res.setHeader('x-request-id', requestId);
    // principal stays null until auth (M2); never fabricate a default principal (§4).
    runWithContext({ requestId, principal: null }, () => {
      next();
    });
  });

  // 2. originCheck (STUB — TODO M2/M4, T07/T15): Origin/Host allow-list, DNS-rebinding defense.
  app.use((_req: Request, _res: Response, next: NextFunction): void => {
    next();
  });

  // 3. bodyLimit (parser + coarse cap): parse JSON so the transport receives req.body.
  app.use(express.json({ limit: MAX_BODY_BYTES }));

  // 4. auth (STUB — TODO M2, T01/T02): bearer -> Principal; reject pre-transport; 401 on failure.
  app.use((_req: Request, _res: Response, next: NextFunction): void => {
    next();
  });

  // 5. httpRateLimit (STUB — TODO M3, T11): per-principal request-volume token bucket; 429 + Retry-After.
  app.use((_req: Request, _res: Response, next: NextFunction): void => {
    next();
  });

  // 6. concurrencyCap (STUB — TODO M3): bound global in-flight requests; shed (503), never queue unbounded.
  app.use((_req: Request, _res: Response, next: NextFunction): void => {
    next();
  });

  // ===== Streamable HTTP transport — stateful per-session (sets up the T15 session infra) =====
  const transports = new Map<string, StreamableHTTPServerTransport>();

  app.post(MCP_ENDPOINT, async (req: Request, res: Response): Promise<void> => {
    const sessionId = req.header('mcp-session-id');
    let transport = sessionId !== undefined ? transports.get(sessionId) : undefined;

    if (transport === undefined && sessionId === undefined && isInitializeRequest(req.body)) {
      const created = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (sid: string): void => {
          transports.set(sid, created);
        },
      });
      created.onclose = (): void => {
        const sid = created.sessionId;
        if (sid !== undefined) transports.delete(sid);
      };
      const mcp = createServer();
      await mcp.connect(created);
      transport = created;
    }

    if (transport === undefined) {
      res.status(400).json({
        jsonrpc: '2.0',
        error: { code: -32000, message: 'Bad Request: no valid session for non-initialize request' },
        id: null,
      });
      return;
    }

    await transport.handleRequest(req, res, req.body);
  });

  const handleSessionRequest = async (req: Request, res: Response): Promise<void> => {
    const sessionId = req.header('mcp-session-id');
    const transport = sessionId !== undefined ? transports.get(sessionId) : undefined;
    if (transport === undefined) {
      res.status(400).send('Invalid or missing session id');
      return;
    }
    await transport.handleRequest(req, res);
  };

  app.get(MCP_ENDPOINT, handleSessionRequest);   // SSE stream for server->client messages
  app.delete(MCP_ENDPOINT, handleSessionRequest); // session teardown

  // Liveness probe — NOT part of the MCP protocol. Used by Docker HEALTHCHECK + smoke test.
  app.get('/healthz', (_req: Request, res: Response): void => {
    res.status(200).json({ status: 'ok' });
  });

  return app;
}
```
   Note (SDK constructor risk): `onsessioninitialized` and settable `onclose`/`sessionId` are the documented 1.29.0 stateful surface. If `npm run typecheck` reports a differing option name, consult ADR-0002's pinned Context7 source and adjust — do not silently guess.

3. [ ] Create `src/server/transports.ts` (stdio + HTTP adapters):
```ts
import type { Server } from 'node:http';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createServer } from './createServer.js';
import { createHttpApp } from './httpApp.js';
import { logger } from '../obs/logger.js';

/** stdio mode: JSON-RPC over stdin/stdout. Logs go to stderr (see logger.ts). */
export async function runStdio(): Promise<void> {
  const server = createServer();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  logger.info('stdio transport connected');
}

/** http mode: Streamable HTTP on the given port. Resolves once listening. */
export async function runHttp(port: number): Promise<Server> {
  const app = createHttpApp();
  return await new Promise<Server>((resolve) => {
    const httpServer = app.listen(port, () => {
      logger.info({ port }, 'http transport listening');
      resolve(httpServer);
    });
  });
}
```

4. [ ] Create `src/index.ts` (MODE dispatch):
```ts
import { runHttp, runStdio } from './server/transports.js';
import { logger } from './obs/logger.js';

const MODE = process.env.MODE ?? 'http';
const PORT = Number.parseInt(process.env.PORT ?? '3000', 10);

async function main(): Promise<void> {
  if (MODE === 'stdio') {
    await runStdio();
  } else if (MODE === 'http') {
    await runHttp(PORT);
  } else {
    logger.error({ mode: MODE }, 'unknown MODE (expected "stdio" or "http")');
    process.exit(1);
  }
}

main().catch((err: unknown) => {
  logger.error({ err }, 'fatal startup error');
  process.exit(1);
});
```

**Verify & commit:** `npm run typecheck`, `npm run lint`, `npm run build` pass. Manual smoke: `MODE=http PORT=3000 npm run dev` then `curl -s localhost:3000/healthz` → `{"status":"ok"}`. Commit: `feat(m0): server factory, stdio+http transports, express app with §4 chain, MODE entrypoint`.

---

### Task 7: Docker (multi-stage, non-root) + compose with explicit limits

**Files:** `Dockerfile`, `.dockerignore`, `docker-compose.yml`

**Steps:**

1. [ ] Create `.dockerignore`:
```
node_modules
dist
coverage
.git
.github
tests
docs
loadtest
*.md
.env
.env.*
!.env.example
```

2. [ ] Create `Dockerfile` (multi-stage; alpine runtime with a dedicated non-root user — chosen over distroless so the SHIP-CHECKLIST `docker exec … whoami` non-root check works; distroless noted as a later hardening upgrade):
```dockerfile
# syntax=docker/dockerfile:1

# ---- build stage ----
FROM node:22-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build && npm prune --omit=dev

# ---- runtime stage ----
FROM node:22-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production \
    MODE=http \
    PORT=3000 \
    LOG_LEVEL=info
# non-root user (alpine): the container must never run as root.
RUN addgroup -S app && adduser -S app -G app
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/package.json ./package.json
USER app
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:3000/healthz || exit 1
CMD ["node", "dist/index.js"]
```

3. [ ] Create `docker-compose.yml` with **explicit, justified** CPU/memory limits (reported verbatim in M5 `docs/LOAD-TEST.md`):
```yaml
services:
  mcp:
    build: .
    image: security-hardened-mcp-server:latest
    ports:
      - "3000:3000"
    environment:
      MODE: http
      PORT: "3000"
      LOG_LEVEL: info
    # Explicit resource envelope. 1.0 CPU + 512 MiB is a deliberately modest, reproducible
    # ceiling so M5 load-test numbers have a known, falsifiable breaking point (CLAUDE.md §9).
    # Both the compose-v2 top-level keys and deploy.resources are set for portability.
    cpus: 1.0
    mem_limit: 512m
    deploy:
      resources:
        limits:
          cpus: "1.0"
          memory: 512M
    read_only: true
    tmpfs:
      - /tmp
    security_opt:
      - "no-new-privileges:true"
    cap_drop:
      - ALL
    restart: unless-stopped
```

**Verify & commit:** `docker build -t security-hardened-mcp-server:latest .` succeeds; `docker run --rm -e MODE=http -p 3000:3000 security-hardened-mcp-server:latest` then `curl localhost:3000/healthz` → ok; `docker run --rm security-hardened-mcp-server:latest whoami` → `app` (non-root). Commit: `feat(m0): multi-stage non-root Dockerfile and compose with explicit cpu/mem limits`.

---

### Task 8: Integration smoke test (supertest + real SDK client)

**Files:** `tests/integration/smoke.test.ts`

**Steps:**

1. [ ] Create `tests/integration/smoke.test.ts` — boots the real HTTP app, probes it with **supertest**, then drives `/mcp` with a **real MCP SDK client** (not raw fetch, not a direct handler call), lists tools, calls `echo`, and asserts the structured output validates against a strict Zod object:
```ts
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import request from 'supertest';
import { z } from 'zod';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { createHttpApp } from '../../src/server/httpApp.js';

const echoOutputSchema = z.object({ message: z.string() }).strict();

describe('M0 smoke: echo over Streamable HTTP via a real MCP SDK client', () => {
  let httpServer: Server;
  let baseUrl: string;

  beforeAll(async () => {
    const app = createHttpApp();
    await new Promise<void>((resolve) => {
      httpServer = app.listen(0, '127.0.0.1', () => {
        resolve();
      });
    });
    const address = httpServer.address() as AddressInfo;
    baseUrl = `http://127.0.0.1:${address.port}`;
  });

  afterAll(async () => {
    await new Promise<void>((resolve, reject) => {
      httpServer.close((err) => {
        if (err) reject(err);
        else resolve();
      });
    });
  });

  it('serves a healthz liveness probe (supertest against the running app)', async () => {
    await request(baseUrl).get('/healthz').expect(200, { status: 'ok' });
  });

  it('lists tools and calls echo, and the structured output validates', async () => {
    const client = new Client({ name: 'm0-smoke-test', version: '0.0.0' });
    const transport = new StreamableHTTPClientTransport(new URL(`${baseUrl}/mcp`));
    await client.connect(transport);

    try {
      const { tools } = await client.listTools();
      expect(tools.map((t) => t.name)).toContain('echo');

      const result = await client.callTool({
        name: 'echo',
        arguments: { message: 'hello, mcp' },
      });

      // The SDK already validates structuredContent against the advertised outputSchema;
      // we re-validate with our own strict Zod object to make the assertion explicit.
      const parsed = echoOutputSchema.parse(result.structuredContent);
      expect(parsed).toEqual({ message: 'hello, mcp' });
      expect(result.isError ?? false).toBe(false);
    } finally {
      await transport.close();
    }
  });
});
```
   Note: Vite/Vitest resolves the `../../src/...js` specifiers to the `.ts` sources automatically. If the SDK client emits an unhandled connection warning on teardown, ensure `transport.close()` runs in the `finally` (already wired) and `httpServer.close()` in `afterAll`.

**Verify & commit:** `npm test` → both tests green. Commit: `test(m0): supertest+real-SDK-client smoke test for echo over Streamable HTTP`.

---

### Task 9: Docs — THREAT-MODEL, ADRs, LOAD-TEST stub, README

**Files:** `docs/THREAT-MODEL.md`, `docs/ADR/0001-language-choice.md`, `docs/ADR/0002-sdk-version.md`, `docs/LOAD-TEST.md`, `README.md`

**Steps:**

1. [ ] Create `docs/THREAT-MODEL.md` — full T01–T15 table (verbatim from §5) with a Status column, **every row OPEN**:
```markdown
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
```

2. [ ] Create `docs/ADR/0001-language-choice.md`:
```markdown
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
```

3. [ ] Create `docs/ADR/0002-sdk-version.md` (pinned version + verified signatures + sources):
```markdown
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
```

4. [ ] Create `docs/LOAD-TEST.md` (placeholder honoring the §2 layout):
```markdown
# Load Test — method, hardware, raw numbers, caveats

_Populated in M5 (CLAUDE.md §9). Will record: topology (server container CPU/memory
limits from docker-compose.yml, harness host), hardware, k6 scenarios
(baseline_50 / ramp_to_break / limiter_under_load), and the honest error breakdown
(2xx / validation-4xx / 429 / 5xx / timeout as separate series)._
```

5. [ ] Create `README.md` skeleton (architecture placeholder, 12-tool table, threat-model link, run instructions, honest limitations):
```markdown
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
```

**Verify & commit:** links resolve; `docs/ADR/` contains both ADRs. Commit: `docs(m0): threat model (all OPEN), ADR-0001/0002, load-test stub, README skeleton`.

---

### Task 10: Final verification, Claim Audit, M1 risk

**Files:** none (verification + reporting task).

**Steps:**

1. [ ] Run the full local verification gate and confirm each passes:
```bash
node -v                     # v22.x (nvm use)
npm ci
npm run typecheck           # tsc --noEmit, strict — 0 errors
npm run lint                # eslint . — 0 errors (no `any`)
npm run build               # tsc -p tsconfig.build.json — emits dist/
npm test                    # vitest run — smoke test green (2 tests)
npm run test:adversarial    # passes with no tests (none until M1)
```

2. [ ] Verify `echo` reachable over **HTTP**:
```bash
MODE=http PORT=3000 npm run dev
# in another shell:
curl -s localhost:3000/healthz    # {"status":"ok"}
npx @modelcontextprotocol/inspector   # connect Streamable HTTP to http://localhost:3000/mcp,
                                      # list tools, call echo {"message":"hi"} → structured output
```

3. [ ] Verify `echo` reachable over **stdio** with MCP Inspector:
```bash
npm run build
MODE=stdio npx @modelcontextprotocol/inspector node dist/index.js
# list tools → echo; call echo → structured output. (Server logs appear on stderr.)
```

4. [ ] Verify Docker + non-root:
```bash
docker build -t security-hardened-mcp-server:latest .
docker run --rm security-hardened-mcp-server:latest whoami        # -> app (non-root)
docker compose up --build -d && curl -s localhost:3000/healthz    # {"status":"ok"}
docker compose down
```

5. [ ] Print the **Claim Audit** (CLAUDE.md §10), blunt:

| Resume phrase | Artifact | Verdict |
|---|---|---|
| "12 authenticated tools" | Only `echo` exists; no auth | NOT YET |
| "schema validation" | `echo` has strict input+output Zod shapes; SDK validates output; smoke test asserts it. Strict unknown-key rejection is M1. | PARTIAL |
| "rate limiting" | none (M3) | NOT YET |
| "load-tested to 50+ concurrent" | none (M5) | NOT YET |

M0 proves only: the server is reachable over Streamable HTTP and stdio, `echo` returns
schema-valid structured output, and an integration test drives it with a real SDK client.

6. [ ] State the **single most likely M1 failure and how to avoid it:**
   > The SDK validates and **strips** unknown input keys before your handler sees `args`, so putting `z.object(shape).strict()` in `withGuards` and parsing the *already-stripped* `args` will silently accept extra keys and T05 will pass for the wrong reason. Mitigation: run the strict parse against the **raw** request arguments (before/independent of the SDK's coercion) so unknown keys are *rejected*, not dropped — then prove it: assert an extra key yields an error in `T05_schema_rejection.test.ts`, delete the strict line, watch T05 go red, restore.

**Verify & commit:** all gates green; open PR for `m0/bootstrap` with the Claim Audit and M1 risk in the body. Commit (if any doc tweaks): `chore(m0): finalize M0 verification and claim audit`.

---

## Self-review — spec coverage

**Prompt 0 twelve deliverables:** (1) scaffold+layout+.gitkeep → Task 1; (2) package.json pinned deps+scripts → Task 1; (3) tsconfig strict/noUncheckedIndexedAccess/exactOptionalPropertyTypes → Task 1; (4) types.ts → Task 3; (5) registry.ts withGuards 9 TODOs → Task 5; (6) echo.ts strict → Task 5; (7) createServer/transports/httpApp/index MODE → Task 6; (8) logger.ts + context.ts → Task 4; (9) Dockerfile non-root + compose limits → Task 7; (10) smoke.test.ts real SDK client → Task 8; (11) THREAT-MODEL all OPEN + ADR-0001 → Task 9; (12) .gitignore/.env.example/.nvmrc/README → Tasks 1 & 9. Plus ADR-0002 (SDK pin) → Task 9; CI → Task 2.

**CLAUDE.md coverage:** §2 layout → Task 1 (+ note on later-milestone files); §3 ToolDef verbatim → Task 3; §3 withGuards 9 steps → Task 5; §4 middleware order stubbed → Task 6; §5 threat table → Task 9; §8 supertest+real-client integration test → Task 8; §7 no-`any`/named constants/JSDoc → enforced in Task 1 eslint + throughout.

**Type/signature consistency:** `ToolDef`/`Scope`/`Principal`/`ToolContext` defined once in Task 3; imported unchanged by `registry.ts` (Task 5, `withGuards<I,O>`/`register<I,O>`), `echo.ts` (Task 5, `ToolDef<typeof inputSchema, typeof outputSchema>`), and `context.ts` (Task 4, `Principal`). `RequestContext.principal: Principal | null` (Task 4) matches `ToolContext.principal: Principal | null` (Task 3) and the httpApp `runWithContext({ principal: null })` (Task 6). No placeholders / TBD / "add appropriate error handling" remain; all code is complete.

## Risks / notes (flagged per the SDK-drift mandate)

1. **SDK API confidence: high but not locally compiled.** Signatures were verified against Context7 `/modelcontextprotocol/typescript-sdk/v1.29.0` and the npm registry (latest = 1.29.0), *not* against an installed package (this was a read-only planning pass). The two spots most likely to need a one-line adjustment: the `ToolCallback` export path in `registry.ts`, and the `StreamableHTTPServerTransport` option names (`onsessioninitialized`) in `httpApp.ts`. Task 5/6 notes give the fallback; ADR-0002 records the source. Reconcile via `npm run typecheck` — never with `any`.
2. **Toolchain majors are freshly released (mid-2026).** `typescript@5.9.3` was pinned deliberately (the current `7.0.2` breaks `typescript-eslint@8.64.0`'s peer range `>=4.8.4 <6.1.0`). Other majors (`eslint@10`, `vitest@4`, `express@5`, `pino@10`, `@types/node@22`) are current and mutually compatible per verified peer ranges; if `npm install` surfaces a peer warning, resolve within the same major.
3. **Vitest `.js`→`.ts` specifier resolution** relies on Vite's built-in TS resolution. If a test import fails to resolve, that is the cause; do not rewrite source imports (they must keep `.js` for NodeNext runtime emit).
4. **CI is intentionally red until source lands** on `m0/bootstrap`; the merge gate applies at end-of-M0 (Task 10).
