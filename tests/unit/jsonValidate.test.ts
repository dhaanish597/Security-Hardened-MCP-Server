import { describe, expect, it } from 'vitest';
import { jsonValidateTool } from '../../src/tools/jsonValidate.js';
import { SchemaComplexityError } from '../../src/tools/lib/jsonSchemaGuard.js';

const ctx = {} as never;

function nestedSchema(depth: number): unknown {
  let node: Record<string, unknown> = { type: 'string' };
  for (let i = 0; i < depth; i += 1) node = { type: 'object', properties: { child: node } };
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
});
