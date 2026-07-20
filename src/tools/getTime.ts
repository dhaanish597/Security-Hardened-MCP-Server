import { z } from 'zod';
import type { ToolDef } from '../types.js';

const GET_TIME_TIMEOUT_MS = 5_000;
const GET_TIME_MAX_INPUT_BYTES = 4 * 1024;
const MAX_TIMEZONE_LEN = 64;
const DEFAULT_TIMEZONE = 'UTC';

/** True if `tz` is an IANA time zone Intl accepts. Rejects unknown zones before use. */
function isValidTimeZone(tz: string): boolean {
  try {
    new Intl.DateTimeFormat('en-US', { timeZone: tz });
    return true;
  } catch {
    return false;
  }
}

const inputSchema = {
  timezone: z
    .string()
    .max(MAX_TIMEZONE_LEN)
    .refine(isValidTimeZone, { message: 'Unknown IANA time zone.' })
    .optional()
    .describe('IANA time zone (e.g. "America/New_York"). Defaults to UTC.'),
} satisfies z.ZodRawShape;

const outputSchema = {
  unixMs: z.number().int().nonnegative().describe('Milliseconds since the Unix epoch (UTC).'),
  iso: z.string().describe('Current instant as an ISO-8601 UTC string.'),
  timezone: z.string().describe('The IANA time zone the localized field was rendered in.'),
  localized: z.string().describe('Human-readable current time rendered in `timezone`.'),
} satisfies z.ZodRawShape;

export const getTimeTool: ToolDef<typeof inputSchema, typeof outputSchema> = {
  name: 'get_time',
  title: 'Get Time',
  description:
    'Returns the current server time as epoch millis, an ISO-8601 UTC string, and a localized rendering in an optional IANA time zone.',
  inputSchema,
  outputSchema,
  requiredScope: 'time:read',
  costClass: 'cheap',
  timeoutMs: GET_TIME_TIMEOUT_MS,
  maxInputBytes: GET_TIME_MAX_INPUT_BYTES,
  handler: async ({ timezone }) => {
    const tz = timezone ?? DEFAULT_TIMEZONE;
    const now = new Date();
    const localized = new Intl.DateTimeFormat('en-US', {
      timeZone: tz,
      dateStyle: 'full',
      timeStyle: 'long',
    }).format(now);
    return { unixMs: now.getTime(), iso: now.toISOString(), timezone: tz, localized };
  },
};
