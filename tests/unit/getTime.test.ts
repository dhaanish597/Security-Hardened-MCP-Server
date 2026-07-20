import { describe, expect, it } from 'vitest';
import { getTimeTool } from '../../src/tools/getTime.js';

const ctx = {} as never; // handler ignores ctx

describe('get_time', () => {
  it('returns epoch millis, an ISO string, and a localized rendering', async () => {
    const before = Date.now();
    const out = await getTimeTool.handler({ timezone: 'America/New_York' }, ctx);
    expect(out.unixMs).toBeGreaterThanOrEqual(before);
    expect(new Date(out.iso).toISOString()).toBe(out.iso);
    expect(out.timezone).toBe('America/New_York');
    expect(out.localized.length).toBeGreaterThan(0);
  });

  it('defaults the time zone to UTC when omitted', async () => {
    const out = await getTimeTool.handler({}, ctx);
    expect(out.timezone).toBe('UTC');
  });

  it('the input schema rejects an unknown time zone', () => {
    const parsed = getTimeTool.inputSchema.timezone.safeParse('Mars/Olympus');
    expect(parsed.success).toBe(false);
  });
});
