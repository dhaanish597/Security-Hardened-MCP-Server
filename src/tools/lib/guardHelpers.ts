import { z } from 'zod';
import type { Logger } from 'pino';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';

// --- Named constants (CLAUDE.md §7: no magic numbers) ---

/** withGuards step 4 (serialized-arg byte cap) rejection code. Referenced by T04/T05. */
export const ARGUMENTS_TOO_LARGE_CODE = 'arguments_too_large';
/** withGuards step 9 generic fallthrough: code + message for any UNEXPECTED throw. */
export const INTERNAL_ERROR_CODE = 'internal_error';
export const INTERNAL_ERROR_MESSAGE = 'Internal tool error.';
/** withGuards step 7: hard cap (chars) on any single output string after control-char stripping. */
export const MAX_OUTPUT_STRING_CHARS = 100_000;
/** withGuards step 4 precondition: generic nesting-depth ceiling, far above any tool's real
 * shape (json_validate's own finer-grained schema/data limits are 32/64) but well below the
 * depth at which JSON.stringify's native recursion throws RangeError (empirically ~5000). */
export const MAX_ARGS_DEPTH = 500;
/** Shared with jsonSchemaGuard.ts's SchemaComplexityError so both "too deep" paths (this
 * generic pre-check and the tool-specific complexity guard) report the same client-safe code. */
export const INPUT_TOO_COMPLEX_CODE = 'input_too_complex';

/**
 * C0/C1 control characters to strip from output strings, EXCLUDING tab (\t),
 * newline (\n), and carriage return (\r), which are preserved. withGuards step 7: these
 * control characters are matched DELIBERATELY so sanitizeString can strip them from output.
 */
// eslint-disable-next-line no-control-regex -- intentional: this IS the control-char denylist.
const CONTROL_CHARS = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g;

/**
 * A structured, CLIENT-SAFE tool error. Its `code` and `message` are intentionally safe to
 * surface to the calling agent: they must never carry stack traces, file paths, or other
 * internals. withGuards step 9 renders it as `{"error":{"code","message"}}`. Subclasses pass
 * a specific `code` (e.g. M1 Task 2's `SchemaComplexityError` calls `super(INPUT_TOO_COMPLEX_CODE, …)`).
 */
export class ToolError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'ToolError';
    this.code = code;
  }
}

/**
 * withGuards step 4 precondition: bound nesting depth with an EXPLICIT STACK (never native
 * recursion) before enforceInputByteCap's JSON.stringify walk below. Tools with z.unknown()
 * fields (e.g. json_validate) bypass Zod's shape validation, so args can be arbitrarily deep;
 * without this, an extreme-depth payload well under any byte cap crashes JSON.stringify's own
 * native recursion with a RangeError before a tool's finer-grained complexity guard (if any)
 * ever runs — surfacing as a generic internal_error instead of the correctly-labeled
 * input_too_complex. This ceiling is intentionally generous (MAX_ARGS_DEPTH) so it never
 * interferes with a tool's own tighter limits; it only stops truly pathological depth.
 */
function assertBoundedArgsDepth(value: unknown, toolName: string): void {
  const stack: Array<{ node: unknown; depth: number }> = [{ node: value, depth: 1 }];
  while (stack.length > 0) {
    const frame = stack.pop();
    if (frame === undefined) break; // unreachable (length checked); satisfies noUncheckedIndexedAccess
    const { node, depth } = frame;
    if (depth > MAX_ARGS_DEPTH) {
      throw new ToolError(
        INPUT_TOO_COMPLEX_CODE,
        `Arguments for tool "${toolName}" exceed the maximum nesting depth.`,
      );
    }
    if (Array.isArray(node)) {
      for (const child of node) stack.push({ node: child, depth: depth + 1 });
    } else if (node !== null && typeof node === 'object') {
      for (const child of Object.values(node)) stack.push({ node: child, depth: depth + 1 });
    }
  }
}

/**
 * withGuards step 4 (CLAUDE.md §3, T04): reject when the serialized arguments exceed the
 * tool's byte cap. Unknown keys are already rejected upstream by the SDK's strict input parse
 * (see registry.register), so `args` is the validated input the handler will actually process.
 */
export function enforceInputByteCap(args: unknown, maxInputBytes: number, toolName: string): void {
  assertBoundedArgsDepth(args, toolName);
  const bytes = Buffer.byteLength(JSON.stringify(args ?? null), 'utf8');
  if (bytes > maxInputBytes) {
    throw new ToolError(
      ARGUMENTS_TOO_LARGE_CODE,
      `Arguments for tool "${toolName}" exceed the ${maxInputBytes}-byte limit (${bytes} bytes).`,
    );
  }
}

/**
 * withGuards step 6 (CLAUDE.md §3): validate a handler's output against a STRICT object built
 * from the tool's declared outputSchema BEFORE it leaves the server. A shape violation (missing
 * field, wrong type, or EXTRA key) is a server-side bug: it must surface as an error — mapped to
 * a generic internal error by toStructuredToolError so the offending field is never disclosed —
 * and must never ship malformed structured content to the client.
 */
export function validateOutput<O extends z.ZodRawShape>(
  outputSchema: O,
  output: unknown,
): z.infer<z.ZodObject<O>> {
  return z.object(outputSchema).strict().parse(output);
}

/**
 * withGuards step 7 (M1 SCOPE ONLY): sanitize output — recursively strip control characters from
 * every string and cap each string's length. NOTE: T13 untrusted-content wrapping of fetched
 * third-party data is explicitly OUT OF SCOPE this milestone and lands in M4. Do not add more
 * than control-char strip + length cap here.
 */
export function sanitizeOutput<T>(output: T): T {
  return sanitizeValue(output) as T;
}

function sanitizeValue(value: unknown): unknown {
  if (typeof value === 'string') {
    return sanitizeString(value);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item));
  }
  if (value !== null && typeof value === 'object') {
    const result: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      result[key] = sanitizeValue(item);
    }
    return result;
  }
  return value;
}

function sanitizeString(value: string): string {
  const stripped = value.replace(CONTROL_CHARS, '');
  return stripped.length > MAX_OUTPUT_STRING_CHARS
    ? stripped.slice(0, MAX_OUTPUT_STRING_CHARS)
    : stripped;
}

/**
 * withGuards step 9 (CLAUDE.md §3, §6): map ANY throw to a structured, internal-detail-free MCP
 * tool error, returned as an isError CallToolResult. A ToolError carries a client-safe
 * code+message; anything else collapses to a generic internal error so stack traces, file paths,
 * and internals never leak. RETURNS (never re-throws): a raw throw would let the SDK surface
 * `error.message` verbatim to the client (verified against @modelcontextprotocol/sdk@1.29.0).
 */
export function toStructuredToolError(error: unknown, logger: Logger): CallToolResult {
  if (error instanceof ToolError) {
    return toErrorResult(error.code, error.message);
  }
  // Unexpected: record the real error server-side (stderr only), return an opaque message.
  logger.error({ err: error }, 'unhandled tool error');
  return toErrorResult(INTERNAL_ERROR_CODE, INTERNAL_ERROR_MESSAGE);
}

function toErrorResult(code: string, message: string): CallToolResult {
  return {
    content: [{ type: 'text', text: JSON.stringify({ error: { code, message } }) }],
    isError: true,
  };
}
