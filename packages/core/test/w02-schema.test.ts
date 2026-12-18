import { describe, expect, it } from "vitest";
import { GatewayError } from "../src/contracts.js";
import {
  analyzeRegexSafety,
  checkRegexSafety,
  createSchemaValidator,
} from "../src/security/index.js";

function expectSchemaUnsupported(fn: () => unknown): GatewayError {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(GatewayError);
    const gwErr = err as GatewayError;
    expect(gwErr.code).toBe("schema_unsupported");
    expect(gwErr.httpStatus).toBe(400);
    expect(gwErr.specId).toBe("E-mcp-gateway-008");
    return gwErr;
  }
  throw new Error("Expected SCHEMA_UNSUPPORTED GatewayError, but call succeeded");
}

describe("W02 Schema Validator — ReDoS cost guard & bounded JSON Schema validation", () => {
  it("rejects ReDoS patterns (nested quantifiers, overlapping alternation, huge bounds, backreferences, >256 chars) BEFORE compiling RegExp", () => {
    const unsafePatterns = [
      "(a+)+",
      "([a-z]+)*",
      "(a|aa)+",
      "(.+)+",
      "(a*)*",
      "([a-z0-9]+)+$",
      "(a{1,5}){1,5}",
      "(\\w|\\d)+",
      "(a?)+",
      "a+a+",
      ".*.*",
      "a{1,10000}",
      "a{500}",
      "(a)\\1",
      "(?<tag>[a-z]+)\\k<tag>",
      "a".repeat(257),
      "(unclosed",
      "[unclosed",
      "a{10,2}",
    ];

    for (const pattern of unsafePatterns) {
      const check = checkRegexSafety(pattern);
      expect(check.safe, `expected '${pattern.slice(0, 40)}' to be unsafe`).toBe(false);
      expect(check.reason).toBeTruthy();

      expectSchemaUnsupported(() => analyzeRegexSafety(pattern));
    }

    // Safe real-world patterns pass static ReDoS checks
    const safePatterns = [
      "^[a-z0-9_-]{1,64}$",
      "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
      "^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$",
      "^[0-9]{4}-[0-9]{2}-[0-9]{2}$",
      "^(?:foo|bar|baz)+$",
      "^[a-z+b*]+$", // metacharacters inside character class are literal
      "a".repeat(256), // exact boundary allowed
    ];

    for (const pattern of safePatterns) {
      const res = analyzeRegexSafety(pattern);
      expect(res.safe, `expected '${pattern.slice(0, 40)}' to be safe`).toBe(true);
    }
  });

  it("rejects ReDoS patterns inside JSON Schemas with E-mcp-gateway-008 before executing against input", () => {
    const validator = createSchemaValidator();
    const evilSchema = {
      type: "object",
      properties: {
        query: { type: "string", pattern: "(a+)+$" },
      },
    };

    // Must fail immediately at compile/validate time even with catastrophic backtracking input
    const start = Date.now();
    expectSchemaUnsupported(() =>
      validator.validate(evilSchema, { query: `${"a".repeat(40)}!` })
    );
    expect(Date.now() - start).toBeLessThan(200);
  });

  it("rejects circular schemas, overly deep schemas (>16), $ref, overly deep inputs (>32), and huge inputs (>5000 nodes)", () => {
    const validator = createSchemaValidator();

    // Circular schema
    const circularSchema: Record<string, unknown> = { type: "object", properties: {} };
    (circularSchema.properties as Record<string, unknown>).self = circularSchema;
    expectSchemaUnsupported(() => validator.compile(circularSchema));

    // $ref is rejected
    expectSchemaUnsupported(() =>
      validator.compile({ type: "object", properties: { a: { $ref: "#/$defs/foo" } } })
    );

    // Schema depth 16 is allowed, depth 17 is rejected
    const buildNestedSchema = (depth: number): Record<string, unknown> => {
      let current: Record<string, unknown> = { type: "string" };
      for (let i = 0; i < depth; i += 1) {
        current = { type: "object", properties: { next: current } };
      }
      return current;
    };

    expect(() => validator.compile(buildNestedSchema(16))).not.toThrow();
    expectSchemaUnsupported(() => validator.compile(buildNestedSchema(17)));

    // Input depth 32 is allowed, depth 33 is rejected
    const buildNestedInput = (depth: number): unknown => {
      let current: unknown = "leaf";
      for (let i = 0; i < depth; i += 1) {
        current = { next: current };
      }
      return current;
    };

    expect(validator.validate({ type: "object" }, buildNestedInput(32)).valid).toBe(true);
    expectSchemaUnsupported(() => validator.validate({ type: "object" }, buildNestedInput(33)));

    // Input exceeding 5000 nodes is rejected
    const hugeArray = Array.from({ length: 5001 }, (_, i) => i);
    expectSchemaUnsupported(() =>
      validator.validate({ type: "array", items: { type: "integer" } }, hugeArray)
    );

    // Circular JS input is rejected
    const circularInput: Record<string, unknown> = {};
    circularInput.loop = circularInput;
    expectSchemaUnsupported(() => validator.validate({ type: "object" }, circularInput));
  });

  it("validates types, required, properties, additionalProperties, enum, const, string/number/array constraints, and exact JSON Pointers", () => {
    const validator = createSchemaValidator();

    const schema = {
      type: "object",
      required: ["name", "count", "tags"],
      additionalProperties: false,
      properties: {
        name: { type: "string", minLength: 2, maxLength: 10, pattern: "^[a-z-]+$" },
        count: {
          type: "integer",
          minimum: 1,
          maximum: 100,
          exclusiveMinimum: 0,
          exclusiveMaximum: 101,
        },
        ratio: { type: "number", exclusiveMinimum: 0, exclusiveMaximum: 1 },
        active: { type: "boolean" },
        note: { type: ["string", "null"] },
        role: { enum: ["admin", "member"] },
        version: { const: 2 },
        tags: {
          type: "array",
          minItems: 1,
          maxItems: 3,
          uniqueItems: true,
          items: { type: "string", minLength: 2 },
        },
        meta: {
          type: "object",
          additionalProperties: { type: "number" },
          properties: {
            "a/b~c": { type: "string" },
          },
        },
      },
    };

    const compiled = validator.compile(schema);

    const validInput = {
      name: "agent-sea",
      count: 42,
      ratio: 0.5,
      active: true,
      note: null,
      role: "admin",
      version: 2,
      tags: ["mcp", "gateway"],
      meta: { "a/b~c": "escaped-key", score: 99.5 },
    };
    expect(compiled.validate(validInput)).toEqual({ valid: true, issues: [] });
    expect(() => compiled.assertValid(validInput)).not.toThrow();

    // Invalid payload exercises every constraint and verifies exact RFC 6901 JSON Pointers
    const invalidInput = {
      name: "A", // minLength + pattern
      count: 1.5, // not integer
      ratio: 1, // fails exclusiveMaximum: 1
      active: "yes", // not boolean
      role: "guest", // not in enum
      version: 1, // fails const
      tags: ["ok", "ok", "x", "extra"], // maxItems + uniqueItems (/tags/1) + item minLength (/tags/2)
      meta: { "a/b~c": 123, badExtra: "nope" },
      rogueField: true, // additionalProperties: false
    };

    const result = compiled.validate(invalidInput);
    expect(result.valid).toBe(false);
    const pointers = result.issues.map((i) => i.pointer);

    expect(pointers).toContain("/name");
    expect(pointers).toContain("/count");
    expect(pointers).toContain("/ratio");
    expect(pointers).toContain("/active");
    expect(pointers).toContain("/role");
    expect(pointers).toContain("/version");
    expect(pointers).toContain("/tags");
    expect(pointers).toContain("/tags/1");
    expect(pointers).toContain("/tags/2");
    expect(pointers).toContain("/meta/a~1b~0c");
    expect(pointers).toContain("/meta/badExtra");
    expect(pointers).toContain("/rogueField");

    // Missing required field reports pointer to missing key
    const missingReq = compiled.validate({ name: "valid", tags: ["ab"] });
    expect(missingReq.valid).toBe(false);
    expect(missingReq.issues.map((i) => i.pointer)).toContain("/count");

    // assertValid throws GatewayError(SCHEMA_UNSUPPORTED) with issues details
    const err = expectSchemaUnsupported(() => compiled.assertValid(invalidInput));
    expect(err.details).toBeDefined();
  });

  it("validates combinators (allOf, anyOf, oneOf) accurately", () => {
    const validator = createSchemaValidator();

    // allOf
    const allOfSchema = {
      allOf: [
        { type: "object", required: ["id"], properties: { id: { type: "string" } } },
        { type: "object", required: ["count"], properties: { count: { type: "integer", minimum: 1 } } },
      ],
    };
    expect(validator.validate(allOfSchema, { id: "x", count: 2 }).valid).toBe(true);
    const allOfFail = validator.validate(allOfSchema, { id: "x", count: 0 });
    expect(allOfFail.valid).toBe(false);
    expect(allOfFail.issues.map((i) => i.pointer)).toContain("/count");

    // anyOf
    const anyOfSchema = {
      anyOf: [
        { type: "string", minLength: 3 },
        { type: "integer", minimum: 10 },
      ],
    };
    expect(validator.validate(anyOfSchema, "abc").valid).toBe(true);
    expect(validator.validate(anyOfSchema, 10).valid).toBe(true);
    expect(validator.validate(anyOfSchema, 5).valid).toBe(false);
    expect(validator.validate(anyOfSchema, "a").valid).toBe(false);

    // oneOf (must match strictly 1 branch, never 0 or 2+)
    const oneOfSchema = {
      oneOf: [
        { type: "integer", minimum: 0, maximum: 10 },
        { type: "integer", minimum: 5, maximum: 15 },
      ],
    };
    expect(validator.validate(oneOfSchema, 3).valid).toBe(true); // only branch 1
    expect(validator.validate(oneOfSchema, 12).valid).toBe(true); // only branch 2
    expect(validator.validate(oneOfSchema, 7).valid).toBe(false); // matches BOTH -> fails oneOf
    expect(validator.validate(oneOfSchema, 20).valid).toBe(false); // matches NONE -> fails oneOf
  });
});
