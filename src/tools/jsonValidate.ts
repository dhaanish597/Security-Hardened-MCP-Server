import { z } from 'zod';
import type { ToolDef } from '../types.js';
import {
  DATA_COMPLEXITY_LIMITS,
  SCHEMA_COMPLEXITY_LIMITS,
  assertWithinComplexityBudget,
  validateJsonAgainstSchema,
} from './lib/jsonSchemaGuard.js';

const JSON_VALIDATE_TIMEOUT_MS = 5_000;
const JSON_VALIDATE_MAX_INPUT_BYTES = 64 * 1024;

const inputSchema = {
  // `schema` and `data` are arbitrary JSON, typed `unknown` so Zod does NOT itself walk them
  // (a deep recursive Zod schema could be driven to overflow by the very payload we distrust).
  // The strict top-level object still REJECTS any key other than `schema`/`data`.
  schema: z.unknown().describe('A JSON Schema (documented subset) to validate against.'),
  data: z.unknown().describe('The JSON value to validate.'),
} satisfies z.ZodRawShape;

const outputSchema = {
  valid: z.boolean().describe('Whether `data` satisfies `schema`.'),
  errors: z.array(z.string()).describe('Human-readable validation errors (empty when valid).'),
} satisfies z.ZodRawShape;

/**
 * THREAT (schema-of-death / algorithmic complexity): the JSON Schema passed as `schema` is
 * ATTACKER-CONTROLLED. A hostile client can hand-craft a schema with thousands of nested
 * `properties`/`items` (deep) or a huge fan-out (wide). A validator that walks such a schema
 * with unbounded native recursion suffers catastrophic stack growth or memory blowup — a DoS.
 * DEFENSE: before validating, `assertWithinComplexityBudget` caps the nesting depth, node count,
 * and approximate byte size of BOTH `schema` and `data` using an ITERATIVE walk (no native
 * recursion in the guard itself). Only after depth is proven ≤ the cap does the recursive subset
 * validator run, so its recursion depth is bounded and safe.
 */
export const jsonValidateTool: ToolDef<typeof inputSchema, typeof outputSchema> = {
  name: 'json_validate',
  title: 'Validate JSON',
  description:
    'Validates a JSON value against a user-supplied JSON Schema (documented subset). The schema is treated as hostile input: its size and nesting depth are capped.',
  inputSchema,
  outputSchema,
  requiredScope: 'json:validate',
  costClass: 'cheap',
  timeoutMs: JSON_VALIDATE_TIMEOUT_MS,
  maxInputBytes: JSON_VALIDATE_MAX_INPUT_BYTES,
  handler: async ({ schema, data }) => {
    // Schema-of-death defense — cap the hostile schema AND the data before walking either.
    assertWithinComplexityBudget(schema, SCHEMA_COMPLEXITY_LIMITS, 'schema');
    assertWithinComplexityBudget(data, DATA_COMPLEXITY_LIMITS, 'data');
    const result = validateJsonAgainstSchema(schema, data);
    return { valid: result.valid, errors: result.errors };
  },
};
