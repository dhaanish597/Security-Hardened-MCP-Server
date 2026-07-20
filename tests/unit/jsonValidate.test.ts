import { describe, expect, it } from 'vitest';
import { jsonValidateTool } from '../../src/tools/jsonValidate.js';
import { SchemaComplexityError } from '../../src/tools/lib/jsonSchemaGuard.js';

const ctx = {} as never;

function nestedSchema(depth: number): unknown {
  let node: Record<string, unknown> = { type: 'string' };
  for (let i = 0; i < depth; i += 1) node = { type: 'object', properties: { child: node } };
  return node;
}

// Mirrors nestedSchema's shape but for the `data` argument: DATA_COMPLEXITY_LIMITS.maxDepth (64)
// is larger than SCHEMA_COMPLEXITY_LIMITS.maxDepth (32), so this must nest well past 64 to prove
// the DATA-side guard specifically (a benign schema paired with this must still be rejected).
function nestedData(depth: number): unknown {
  let node: unknown = 'leaf';
  for (let i = 0; i < depth; i += 1) node = { child: node };
  return node;
}

describe('json_validate', () => {
  it('reports valid data against a well-formed schema', async () => {
    const out = await jsonValidateTool.handler(
      { schema: { type: 'object', properties: { n: { type: 'integer' } }, required: ['n'] }, data: { n: 1 } },
      ctx,
    );
    expect(out).toEqual({ valid: true, errors: [] });
  });

  it('reports invalid data with errors', async () => {
    const out = await jsonValidateTool.handler({ schema: { type: 'string' }, data: 5 }, ctx);
    expect(out.valid).toBe(false);
    expect(out.errors.length).toBeGreaterThan(0);
  });

  it('throws SchemaComplexityError on a schema-of-death (deep nesting)', async () => {
    await expect(jsonValidateTool.handler({ schema: nestedSchema(50), data: 'x' }, ctx))
      .rejects.toBeInstanceOf(SchemaComplexityError);
  });

  // Task 6 gap fix: the schema-of-death test above only exercises the SCHEMA half of the
  // handler's dual assertWithinComplexityBudget calls. This locks in the DATA half — a benign,
  // shallow schema paired with hostile deeply-nested `data` must ALSO be rejected. Without this
  // test, silently deleting or misordering only the `data` guard call would leave every other
  // test in this file green.
  it('throws SchemaComplexityError on a data-of-death (deep nesting) with a benign schema', async () => {
    await expect(jsonValidateTool.handler({ schema: { type: 'string' }, data: nestedData(80) }, ctx))
      .rejects.toBeInstanceOf(SchemaComplexityError);
  });
});
