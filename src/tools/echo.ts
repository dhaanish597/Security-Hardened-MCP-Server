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
