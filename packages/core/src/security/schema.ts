/**
 * Bounded JSON Schema Draft 2020-12 / Draft-07 subset validator with static
 * ReDoS cost guard and strict depth/node budgets.
 * Implements E-mcp-gateway-008 (400 schema_unsupported).
 */

import {
  canonicalJson,
  GatewayError,
  type SchemaValidationIssue,
  type SchemaValidationResult,
} from "../contracts.js";

export const DEFAULT_MAX_SCHEMA_DEPTH = 16;
export const DEFAULT_MAX_INPUT_DEPTH = 32;
export const DEFAULT_MAX_INPUT_NODES = 5000;
export const DEFAULT_MAX_PATTERN_LENGTH = 256;
export const DEFAULT_MAX_QUANTIFIER_BOUND = 256;
export const DEFAULT_MAX_REGEX_GROUP_DEPTH = 16;
export const DEFAULT_MAX_ISSUES = 100;

export interface RegexSafetyOptions {
  maxPatternLength?: number;
  maxQuantifierBound?: number;
  maxGroupDepth?: number;
}

export interface RegexSafetyResult {
  safe: boolean;
  reason?: string;
  length: number;
  maxStarHeight: number;
}

export interface SchemaValidatorOptions extends RegexSafetyOptions {
  maxSchemaDepth?: number;
  maxInputDepth?: number;
  maxInputNodes?: number;
  maxIssues?: number;
}

export interface CompiledSchemaValidator {
  validate(input: unknown): SchemaValidationResult;
  assertValid(input: unknown): void;
}

export interface SchemaValidator {
  compile(schema: unknown): CompiledSchemaValidator;
  validate(schema: unknown, input: unknown): SchemaValidationResult;
  assertValid(schema: unknown, input: unknown): void;
}

/* -------------------------------------------------------------------------- */
/* Static ReDoS Cost Guard (Regex AST Parser + Structural Analyzer)           */
/* -------------------------------------------------------------------------- */

const ALL_ASCII_MASK = (1n << 128n) - 1n;

interface CharSet {
  ascii: bigint;
  nonAscii: boolean;
}

const csEmpty = (): CharSet => ({ ascii: 0n, nonAscii: false });
const csAll = (): CharSet => ({ ascii: ALL_ASCII_MASK, nonAscii: true });
const csSingle = (code: number): CharSet =>
  code >= 0 && code < 128
    ? { ascii: 1n << BigInt(code), nonAscii: false }
    : { ascii: 0n, nonAscii: true };
const csUnion = (a: CharSet, b: CharSet): CharSet => ({
  ascii: a.ascii | b.ascii,
  nonAscii: a.nonAscii || b.nonAscii,
});
const csInvert = (a: CharSet): CharSet => ({ ascii: ALL_ASCII_MASK ^ a.ascii, nonAscii: true });
const csOverlaps = (a: CharSet, b: CharSet): boolean =>
  (a.ascii & b.ascii) !== 0n || (a.nonAscii && b.nonAscii);

function csRange(start: number, end: number): CharSet {
  const lo = Math.min(start, end);
  const hi = Math.max(start, end);
  let ascii = 0n;
  for (let c = Math.max(lo, 0); c <= Math.min(hi, 127); c += 1) ascii |= 1n << BigInt(c);
  return { ascii, nonAscii: hi >= 128 };
}

const CS_DIGIT = csRange(48, 57);
const CS_WORD = csUnion(
  csUnion(csRange(48, 57), csRange(65, 90)),
  csUnion(csRange(97, 122), csSingle(95))
);
const CS_SPACE: CharSet = {
  ascii: (1n << 9n) | (1n << 10n) | (1n << 11n) | (1n << 12n) | (1n << 13n) | (1n << 32n),
  nonAscii: true,
};
const CS_DOT: CharSet = { ascii: ALL_ASCII_MASK ^ ((1n << 10n) | (1n << 13n)), nonAscii: true };
const CONTROL_ESCAPES: Record<string, number> = { n: 10, r: 13, t: 9, f: 12, v: 11 };

function shorthandCharSet(ch: string): CharSet | null {
  if (ch === "d") return CS_DIGIT;
  if (ch === "D") return csInvert(CS_DIGIT);
  if (ch === "w") return CS_WORD;
  if (ch === "W") return csInvert(CS_WORD);
  if (ch === "s") return CS_SPACE;
  if (ch === "S") return csInvert(CS_SPACE);
  return null;
}

type RegexNode =
  | { kind: "atom"; chars: CharSet }
  | { kind: "anchor" }
  | { kind: "sequence"; items: RegexNode[] }
  | { kind: "alternation"; branches: RegexNode[] }
  | { kind: "group"; body: RegexNode; groupKind: "normal" | "lookaround" }
  | { kind: "quantifier"; body: RegexNode; min: number; max: number; lazy: boolean };

type ParseRes<T> = { ok: true; value: T } | { ok: false; reason: string };

function parseRegexAst(
  pattern: string,
  maxQuantifierBound: number,
  maxGroupDepth: number
): ParseRes<RegexNode> {
  let pos = 0;
  let groupDepth = 0;
  const fail = (reason: string): { ok: false; reason: string } => ({ ok: false, reason });

  function readHex(count: number): number | null {
    if (pos + count > pattern.length) return null;
    const slice = pattern.slice(pos, pos + count);
    if (!/^[0-9a-fA-F]+$/.test(slice)) return null;
    pos += count;
    return Number.parseInt(slice, 16);
  }

  function readEscapedAtom(
    inClass: boolean
  ): ParseRes<{ chars: CharSet; singleCode: number | null; isAnchor?: boolean }> {
    if (pos >= pattern.length) {
      return fail(inClass ? "Unterminated escape in character class" : "Trailing backslash in regex");
    }
    const ch = pattern[pos++];
    if (!inClass) {
      if (ch >= "1" && ch <= "9") return fail(`Backreference '\\${ch}' is not supported`);
      if (ch === "k" && pattern[pos] === "<") return fail("Named backreference '\\k<...>' is not supported");
      if (ch === "b" || ch === "B") return { ok: true, value: { chars: csEmpty(), singleCode: null, isAnchor: true } };
    }
    const shorthand = shorthandCharSet(ch);
    if (shorthand) return { ok: true, value: { chars: shorthand, singleCode: null } };
    if (Object.prototype.hasOwnProperty.call(CONTROL_ESCAPES, ch)) {
      const code = CONTROL_ESCAPES[ch];
      return { ok: true, value: { chars: csSingle(code), singleCode: code } };
    }
    if (inClass && ch === "b") return { ok: true, value: { chars: csSingle(8), singleCode: 8 } };
    if (ch === "0") return { ok: true, value: { chars: csSingle(0), singleCode: 0 } };
    if (ch === "x") {
      const code = readHex(2) ?? ch.charCodeAt(0);
      return { ok: true, value: { chars: csSingle(code), singleCode: code } };
    }
    if (ch === "u") {
      if (pattern[pos] === "{") {
        const close = pattern.indexOf("}", pos + 1);
        if (close === -1) return fail("Unterminated unicode escape");
        const hex = pattern.slice(pos + 1, close);
        if (!/^[0-9a-fA-F]{1,6}$/.test(hex)) return fail("Invalid unicode escape");
        pos = close + 1;
        const code = Number.parseInt(hex, 16);
        return { ok: true, value: { chars: csSingle(code), singleCode: code } };
      }
      const code = readHex(4) ?? ch.charCodeAt(0);
      return { ok: true, value: { chars: csSingle(code), singleCode: code } };
    }
    if ((ch === "p" || ch === "P") && pattern[pos] === "{") {
      const close = pattern.indexOf("}", pos + 1);
      if (close === -1) return fail("Unterminated unicode property escape");
      pos = close + 1;
      return { ok: true, value: { chars: csAll(), singleCode: null } };
    }
    if (!inClass && ch === "c" && pos < pattern.length && /[A-Za-z]/.test(pattern[pos])) {
      const code = pattern.charCodeAt(pos++) % 32;
      return { ok: true, value: { chars: csSingle(code), singleCode: code } };
    }
    const code = ch.charCodeAt(0);
    return { ok: true, value: { chars: csSingle(code), singleCode: code } };
  }

  function readClassItem(): ParseRes<{ chars: CharSet; singleCode: number | null }> {
    if (pattern[pos] === "\\") {
      pos += 1;
      return readEscapedAtom(true);
    }
    const code = pattern.charCodeAt(pos++);
    return { ok: true, value: { chars: csSingle(code), singleCode: code } };
  }

  function parseCharClass(): ParseRes<RegexNode> {
    let negated = false;
    if (pos < pattern.length && pattern[pos] === "^") {
      negated = true;
      pos += 1;
    }
    let chars = csEmpty();
    let first = true;
    while (pos < pattern.length) {
      if (pattern[pos] === "]" && !first) {
        pos += 1;
        return { ok: true, value: { kind: "atom", chars: negated ? csInvert(chars) : chars } };
      }
      first = false;
      const left = readClassItem();
      if (!left.ok) return left;
      if (
        left.value.singleCode !== null &&
        pos + 1 < pattern.length &&
        pattern[pos] === "-" &&
        pattern[pos + 1] !== "]"
      ) {
        pos += 1;
        const right = readClassItem();
        if (!right.ok) return right;
        if (right.value.singleCode !== null) {
          if (left.value.singleCode > right.value.singleCode) {
            return fail("Character class range out of order");
          }
          chars = csUnion(chars, csRange(left.value.singleCode, right.value.singleCode));
        } else {
          chars = csUnion(csUnion(chars, left.value.chars), csUnion(csSingle(45), right.value.chars));
        }
      } else {
        chars = csUnion(chars, left.value.chars);
      }
    }
    return fail("Unterminated character class '['");
  }

  function tryParseBraceQuantifier():
    | { matched: false }
    | { matched: true; ok: false; reason: string }
    | { matched: true; ok: true; min: number; max: number; lazy: boolean } {
    const match = /^\{(\d+)(,(\d*))?\}/.exec(pattern.slice(pos));
    if (!match) return { matched: false };
    pos += match[0].length;
    const min = Number(match[1]);
    const max = match[2] === undefined ? min : match[3] === "" ? Number.POSITIVE_INFINITY : Number(match[3]);
    if (!Number.isFinite(min) || min > maxQuantifierBound) {
      return { matched: true, ok: false, reason: `Quantifier lower bound ${match[1]} exceeds maximum ${maxQuantifierBound}` };
    }
    if (Number.isFinite(max) && max > maxQuantifierBound) {
      return { matched: true, ok: false, reason: `Quantifier upper bound ${match[3]} exceeds maximum ${maxQuantifierBound}` };
    }
    if (max < min) return { matched: true, ok: false, reason: `Invalid quantifier range ${match[0]}` };
    const lazy = pos < pattern.length && pattern[pos] === "?";
    if (lazy) pos += 1;
    return { matched: true, ok: true, min, max, lazy };
  }

  function parseAlternation(isRoot: boolean): ParseRes<RegexNode> {
    const branches: RegexNode[] = [];
    while (true) {
      const seq = parseSequence(isRoot);
      if (!seq.ok) return seq;
      branches.push(seq.value);
      if (pos < pattern.length && pattern[pos] === "|") {
        pos += 1;
        continue;
      }
      break;
    }
    return { ok: true, value: branches.length === 1 ? branches[0] : { kind: "alternation", branches } };
  }

  function parseSequence(isRoot: boolean): ParseRes<RegexNode> {
    const items: RegexNode[] = [];
    while (pos < pattern.length) {
      const ch = pattern[pos];
      if (ch === "|") break;
      if (ch === ")") {
        if (isRoot) return fail("Unmatched ')' in regex pattern");
        break;
      }
      if (ch === "*" || ch === "+" || ch === "?") {
        const last = items[items.length - 1];
        if (!last || last.kind === "anchor" || last.kind === "quantifier") {
          return fail(`Invalid or chained quantifier '${ch}'`);
        }
        pos += 1;
        const lazy = pos < pattern.length && pattern[pos] === "?";
        if (lazy) pos += 1;
        items[items.length - 1] = {
          kind: "quantifier",
          body: last,
          min: ch === "+" ? 1 : 0,
          max: ch === "?" ? 1 : Number.POSITIVE_INFINITY,
          lazy,
        };
        continue;
      }
      if (ch === "{") {
        const brace = tryParseBraceQuantifier();
        if (brace.matched) {
          if (!brace.ok) return fail(brace.reason);
          const last = items[items.length - 1];
          if (!last || last.kind === "anchor" || last.kind === "quantifier") {
            return fail("Invalid or chained brace quantifier");
          }
          items[items.length - 1] = {
            kind: "quantifier",
            body: last,
            min: brace.min,
            max: brace.max,
            lazy: brace.lazy,
          };
          continue;
        }
      }
      if (ch === "(") {
        pos += 1;
        groupDepth += 1;
        if (groupDepth > maxGroupDepth) {
          return fail(`Regex group nesting exceeds maximum depth of ${maxGroupDepth}`);
        }
        let groupKind: "normal" | "lookaround" = "normal";
        if (pattern[pos] === "?") {
          if (pattern.startsWith("?:", pos)) {
            pos += 2;
          } else if (pattern.startsWith("?=", pos) || pattern.startsWith("?!", pos)) {
            pos += 2;
            groupKind = "lookaround";
          } else if (pattern.startsWith("?<=", pos) || pattern.startsWith("?<!", pos)) {
            pos += 3;
            groupKind = "lookaround";
          } else if (pattern.startsWith("?<", pos)) {
            const close = pattern.indexOf(">", pos + 2);
            if (close === -1) return fail("Unterminated named capture group");
            pos = close + 1;
          } else {
            return fail("Unsupported regex group modifier syntax");
          }
        }
        const inner = parseAlternation(false);
        if (!inner.ok) return inner;
        if (pos >= pattern.length || pattern[pos] !== ")") return fail("Unclosed '(' group in regex pattern");
        pos += 1;
        groupDepth -= 1;
        items.push({ kind: "group", body: inner.value, groupKind });
        continue;
      }
      if (ch === "[") {
        pos += 1;
        const cc = parseCharClass();
        if (!cc.ok) return cc;
        items.push(cc.value);
        continue;
      }
      if (ch === "\\") {
        pos += 1;
        const esc = readEscapedAtom(false);
        if (!esc.ok) return esc;
        items.push(esc.value.isAnchor ? { kind: "anchor" } : { kind: "atom", chars: esc.value.chars });
        continue;
      }
      if (ch === "^" || ch === "$") {
        pos += 1;
        items.push({ kind: "anchor" });
        continue;
      }
      pos += 1;
      items.push({ kind: "atom", chars: ch === "." ? CS_DOT : csSingle(ch.charCodeAt(0)) });
    }
    return { ok: true, value: items.length === 1 ? items[0] : { kind: "sequence", items } };
  }

  const root = parseAlternation(true);
  if (!root.ok) return root;
  if (pos !== pattern.length) return fail("Unexpected trailing characters in regex pattern");
  return root;
}

function isNullable(node: RegexNode): boolean {
  switch (node.kind) {
    case "atom":
      return false;
    case "anchor":
      return true;
    case "group":
      return node.groupKind === "lookaround" ? true : isNullable(node.body);
    case "quantifier":
      return node.min === 0 || isNullable(node.body);
    case "sequence":
      return node.items.every(isNullable);
    case "alternation":
      return node.branches.some(isNullable);
  }
}

function boundaryChars(node: RegexNode, side: "first" | "last"): CharSet {
  switch (node.kind) {
    case "atom":
      return node.chars;
    case "anchor":
      return csEmpty();
    case "group":
      return node.groupKind === "lookaround" ? csEmpty() : boundaryChars(node.body, side);
    case "quantifier":
      return node.max === 0 ? csEmpty() : boundaryChars(node.body, side);
    case "sequence": {
      let acc = csEmpty();
      const ordered = side === "first" ? node.items : [...node.items].reverse();
      for (const item of ordered) {
        acc = csUnion(acc, boundaryChars(item, side));
        if (!isNullable(item)) break;
      }
      return acc;
    }
    case "alternation":
      return node.branches.reduce((acc, b) => csUnion(acc, boundaryChars(b, side)), csEmpty());
  }
}

function flattenBranchAtoms(node: RegexNode): CharSet[] | null {
  if (node.kind === "atom") return [node.chars];
  if (node.kind === "anchor") return [];
  if (node.kind === "group") return node.groupKind === "lookaround" ? [] : flattenBranchAtoms(node.body);
  if (node.kind === "sequence") {
    const out: CharSet[] = [];
    for (const item of node.items) {
      const flat = flattenBranchAtoms(item);
      if (!flat) return null;
      out.push(...flat);
    }
    return out;
  }
  return null;
}

function hasOverlappingAlternationBranches(branches: readonly RegexNode[]): boolean {
  for (let i = 0; i < branches.length; i += 1) {
    for (let j = i + 1; j < branches.length; j += 1) {
      if (!csOverlaps(boundaryChars(branches[i], "first"), boundaryChars(branches[j], "first"))) continue;
      const flat1 = flattenBranchAtoms(branches[i]);
      const flat2 = flattenBranchAtoms(branches[j]);
      if (!flat1 || !flat2) return true;
      const minLen = Math.min(flat1.length, flat2.length);
      let prefixMatches = true;
      for (let k = 0; k < minLen; k += 1) {
        if (!csOverlaps(flat1[k], flat2[k])) {
          prefixMatches = false;
          break;
        }
      }
      if (prefixMatches) return true;
    }
  }
  return false;
}

function inspectAstForRedos(
  node: RegexNode,
  insideRepeatDepth: number
): { safe: boolean; reason?: string; maxStarHeight: number } {
  switch (node.kind) {
    case "atom":
    case "anchor":
      return { safe: true, maxStarHeight: insideRepeatDepth };
    case "group": {
      if (node.groupKind === "lookaround" && insideRepeatDepth > 0) {
        return { safe: false, reason: "Lookaround inside a repeating quantifier is not allowed", maxStarHeight: insideRepeatDepth };
      }
      const res = inspectAstForRedos(node.body, insideRepeatDepth);
      if (!res.safe) return res;
      if (node.groupKind === "lookaround" && res.maxStarHeight > insideRepeatDepth) {
        return { safe: false, reason: "Repeating quantifier inside lookaround is not allowed", maxStarHeight: res.maxStarHeight };
      }
      return res;
    }
    case "quantifier": {
      const isRepeating = node.max > 1;
      if (isRepeating && insideRepeatDepth >= 1) {
        return { safe: false, reason: "Nested quantifiers (star-height >= 2) are rejected to prevent ReDoS", maxStarHeight: insideRepeatDepth + 1 };
      }
      if (isRepeating && isNullable(node.body)) {
        return { safe: false, reason: "Nullable expression inside repeating quantifier is rejected to prevent ReDoS", maxStarHeight: insideRepeatDepth + 1 };
      }
      return inspectAstForRedos(node.body, isRepeating ? insideRepeatDepth + 1 : insideRepeatDepth);
    }
    case "alternation": {
      if (insideRepeatDepth >= 1 && hasOverlappingAlternationBranches(node.branches)) {
        return { safe: false, reason: "Overlapping alternation inside repeating quantifier is rejected to prevent ReDoS", maxStarHeight: insideRepeatDepth };
      }
      let maxHeight = insideRepeatDepth;
      for (const branch of node.branches) {
        const res = inspectAstForRedos(branch, insideRepeatDepth);
        if (!res.safe) return res;
        if (res.maxStarHeight > maxHeight) maxHeight = res.maxStarHeight;
      }
      return { safe: true, maxStarHeight: maxHeight };
    }
    case "sequence": {
      let maxHeight = insideRepeatDepth;
      for (const item of node.items) {
        const res = inspectAstForRedos(item, insideRepeatDepth);
        if (!res.safe) return res;
        if (res.maxStarHeight > maxHeight) maxHeight = res.maxStarHeight;
      }
      for (let i = 0; i < node.items.length; i += 1) {
        const left = node.items[i];
        if (left.kind !== "quantifier" || left.max !== Number.POSITIVE_INFINITY) continue;
        for (let j = i + 1; j < node.items.length; j += 1) {
          const right = node.items[j];
          if (
            right.kind === "quantifier" &&
            right.max === Number.POSITIVE_INFINITY &&
            csOverlaps(boundaryChars(left, "last"), boundaryChars(right, "first"))
          ) {
            return {
              safe: false,
              reason: "Adjacent overlapping unbounded quantifiers are rejected to prevent ReDoS",
              maxStarHeight: maxHeight,
            };
          }
          if (!isNullable(right)) break;
        }
      }
      return { safe: true, maxStarHeight: maxHeight };
    }
  }
}

/** Non-throwing static regex safety check. Never compiles unsafe patterns. */
export function checkRegexSafety(
  pattern: string,
  options: RegexSafetyOptions = {}
): RegexSafetyResult {
  const maxPatternLength = options.maxPatternLength ?? DEFAULT_MAX_PATTERN_LENGTH;
  const maxQuantifierBound = options.maxQuantifierBound ?? DEFAULT_MAX_QUANTIFIER_BOUND;
  const maxGroupDepth = options.maxGroupDepth ?? DEFAULT_MAX_REGEX_GROUP_DEPTH;
  if (typeof pattern !== "string") {
    return { safe: false, reason: "Regex pattern must be a string", length: 0, maxStarHeight: 0 };
  }
  if (pattern.length > maxPatternLength) {
    return {
      safe: false,
      reason: `Regex pattern length (${pattern.length}) exceeds maximum of ${maxPatternLength}`,
      length: pattern.length,
      maxStarHeight: 0,
    };
  }
  const parsed = parseRegexAst(pattern, maxQuantifierBound, maxGroupDepth);
  if (!parsed.ok) return { safe: false, reason: parsed.reason, length: pattern.length, maxStarHeight: 0 };
  const analysis = inspectAstForRedos(parsed.value, 0);
  if (!analysis.safe) {
    return { safe: false, reason: analysis.reason, length: pattern.length, maxStarHeight: analysis.maxStarHeight };
  }
  return { safe: true, length: pattern.length, maxStarHeight: analysis.maxStarHeight };
}

/**
 * Static ReDoS cost guard. Rejects unsafe patterns with GatewayError("SCHEMA_UNSUPPORTED")
 * (E-mcp-gateway-008) BEFORE compiling RegExp.
 */
export function analyzeRegexSafety(
  pattern: string,
  options: RegexSafetyOptions = {}
): RegexSafetyResult {
  const result = checkRegexSafety(pattern, options);
  if (!result.safe) {
    throw new GatewayError(
      "SCHEMA_UNSUPPORTED",
      result.reason ?? "Regex pattern rejected by static ReDoS cost guard",
      { details: { reason: result.reason ?? "unsafe_regex", length: result.length } }
    );
  }
  return result;
}

/* -------------------------------------------------------------------------- */
/* Bounded JSON Schema Draft 2020-12 / Draft-07 Subset Validator              */
/* -------------------------------------------------------------------------- */

type SchemaPrimitiveType = "object" | "array" | "string" | "number" | "integer" | "boolean" | "null";

const VALID_SCHEMA_TYPES = new Set<SchemaPrimitiveType>([
  "object",
  "array",
  "string",
  "number",
  "integer",
  "boolean",
  "null",
]);
const UNSUPPORTED_SCHEMA_KEYWORDS = new Set<string>(["$ref", "$dynamicRef", "$recursiveRef"]);

type CompiledNode =
  | { kind: "boolean"; allow: boolean }
  | {
      kind: "object";
      types?: readonly SchemaPrimitiveType[];
      enumValues?: readonly unknown[];
      hasConst: boolean;
      constValue?: unknown;
      minLength?: number;
      maxLength?: number;
      patternSource?: string;
      patternRegex?: RegExp;
      minimum?: number;
      maximum?: number;
      exclusiveMinimum?: number;
      exclusiveMaximum?: number;
      multipleOf?: number;
      required?: readonly string[];
      properties?: Map<string, CompiledNode>;
      additionalProperties?: boolean | CompiledNode;
      minProperties?: number;
      maxProperties?: number;
      minItems?: number;
      maxItems?: number;
      items?: CompiledNode;
      tupleItems?: readonly CompiledNode[];
      uniqueItems?: boolean;
      allOf?: readonly CompiledNode[];
      anyOf?: readonly CompiledNode[];
      oneOf?: readonly CompiledNode[];
      not?: CompiledNode;
    };

const isPlainRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const hasOwn = (obj: Record<string, unknown>, key: string): boolean =>
  Object.prototype.hasOwnProperty.call(obj, key);
const appendPointer = (base: string, seg: string | number): string =>
  `${base}/${String(seg).replace(/~/g, "~0").replace(/\//g, "~1")}`;

function deepJsonEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== typeof b) return false;
  if (Array.isArray(a)) {
    return Array.isArray(b) && a.length === b.length && a.every((v, i) => deepJsonEqual(v, b[i]));
  }
  if (isPlainRecord(a) && isPlainRecord(b)) {
    const keysA = Object.keys(a).filter((k) => a[k] !== undefined);
    const keysB = Object.keys(b).filter((k) => b[k] !== undefined);
    return keysA.length === keysB.length && keysA.every((k) => hasOwn(b, k) && deepJsonEqual(a[k], b[k]));
  }
  return false;
}

function matchesSchemaType(value: unknown, expected: SchemaPrimitiveType): boolean {
  if (expected === "null") return value === null;
  if (expected === "boolean") return typeof value === "boolean";
  if (expected === "string") return typeof value === "string";
  if (expected === "number") return typeof value === "number" && Number.isFinite(value);
  if (expected === "integer") return typeof value === "number" && Number.isInteger(value);
  if (expected === "array") return Array.isArray(value);
  return isPlainRecord(value);
}

function assertNonNegInt(value: unknown, keyword: string): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) {
    throw new GatewayError("SCHEMA_UNSUPPORTED", `Schema keyword '${keyword}' must be a non-negative integer`);
  }
  return value;
}

function assertFiniteNumber(value: unknown, keyword: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new GatewayError("SCHEMA_UNSUPPORTED", `Schema keyword '${keyword}' must be a finite number`);
  }
  return value;
}

function compileSchemaNode(
  raw: unknown,
  depth: number,
  ancestors: Set<object>,
  maxSchemaDepth: number,
  regexOpts: RegexSafetyOptions
): CompiledNode {
  if (depth > maxSchemaDepth) {
    throw new GatewayError("SCHEMA_UNSUPPORTED", `JSON Schema exceeds maximum depth of ${maxSchemaDepth}`, {
      details: { maxSchemaDepth },
    });
  }
  if (typeof raw === "boolean") return { kind: "boolean", allow: raw };
  if (!isPlainRecord(raw)) {
    throw new GatewayError("SCHEMA_UNSUPPORTED", "JSON Schema must be an object or boolean");
  }
  if (ancestors.has(raw)) {
    throw new GatewayError("SCHEMA_UNSUPPORTED", "Circular JSON Schema reference is not supported");
  }
  for (const unsupported of UNSUPPORTED_SCHEMA_KEYWORDS) {
    if (hasOwn(raw, unsupported)) {
      throw new GatewayError("SCHEMA_UNSUPPORTED", `Schema keyword '${unsupported}' is not supported`);
    }
  }

  ancestors.add(raw);
  try {
    const compiled: Extract<CompiledNode, { kind: "object" }> = { kind: "object", hasConst: false };
    const sub = (node: unknown): CompiledNode =>
      compileSchemaNode(node, depth + 1, ancestors, maxSchemaDepth, regexOpts);

    if (hasOwn(raw, "type") && raw.type !== undefined) {
      const rawTypes = Array.isArray(raw.type) ? raw.type : [raw.type];
      if (rawTypes.length === 0) {
        throw new GatewayError("SCHEMA_UNSUPPORTED", "Schema 'type' array must not be empty");
      }
      compiled.types = rawTypes.map((entry) => {
        if (typeof entry !== "string" || !VALID_SCHEMA_TYPES.has(entry as SchemaPrimitiveType)) {
          throw new GatewayError("SCHEMA_UNSUPPORTED", `Unsupported JSON Schema type '${String(entry)}'`);
        }
        return entry as SchemaPrimitiveType;
      });
    }
    if (hasOwn(raw, "enum") && raw.enum !== undefined) {
      if (!Array.isArray(raw.enum)) {
        throw new GatewayError("SCHEMA_UNSUPPORTED", "Schema keyword 'enum' must be an array");
      }
      compiled.enumValues = raw.enum;
    }
    if (hasOwn(raw, "const")) {
      compiled.hasConst = true;
      compiled.constValue = raw.const;
    }

    if (hasOwn(raw, "minLength") && raw.minLength !== undefined) compiled.minLength = assertNonNegInt(raw.minLength, "minLength");
    if (hasOwn(raw, "maxLength") && raw.maxLength !== undefined) compiled.maxLength = assertNonNegInt(raw.maxLength, "maxLength");
    if (hasOwn(raw, "pattern") && raw.pattern !== undefined) {
      if (typeof raw.pattern !== "string") {
        throw new GatewayError("SCHEMA_UNSUPPORTED", "Schema keyword 'pattern' must be a string");
      }
      analyzeRegexSafety(raw.pattern, regexOpts);
      try {
        compiled.patternSource = raw.pattern;
        compiled.patternRegex = new RegExp(raw.pattern);
      } catch (err: unknown) {
        const msg = err instanceof Error ? err.message : "invalid syntax";
        throw new GatewayError("SCHEMA_UNSUPPORTED", `Invalid regex pattern in schema: ${msg}`);
      }
    }

    if (hasOwn(raw, "minimum") && raw.minimum !== undefined) compiled.minimum = assertFiniteNumber(raw.minimum, "minimum");
    if (hasOwn(raw, "maximum") && raw.maximum !== undefined) compiled.maximum = assertFiniteNumber(raw.maximum, "maximum");
    if (hasOwn(raw, "exclusiveMinimum") && raw.exclusiveMinimum !== undefined) {
      compiled.exclusiveMinimum = assertFiniteNumber(raw.exclusiveMinimum, "exclusiveMinimum");
    }
    if (hasOwn(raw, "exclusiveMaximum") && raw.exclusiveMaximum !== undefined) {
      compiled.exclusiveMaximum = assertFiniteNumber(raw.exclusiveMaximum, "exclusiveMaximum");
    }
    if (hasOwn(raw, "multipleOf") && raw.multipleOf !== undefined) {
      const m = assertFiniteNumber(raw.multipleOf, "multipleOf");
      if (m <= 0) throw new GatewayError("SCHEMA_UNSUPPORTED", "Schema keyword 'multipleOf' must be > 0");
      compiled.multipleOf = m;
    }

    if (hasOwn(raw, "required") && raw.required !== undefined) {
      if (!Array.isArray(raw.required) || !raw.required.every((k) => typeof k === "string")) {
        throw new GatewayError("SCHEMA_UNSUPPORTED", "Schema keyword 'required' must be an array of strings");
      }
      compiled.required = raw.required;
    }
    if (hasOwn(raw, "properties") && raw.properties !== undefined) {
      if (!isPlainRecord(raw.properties)) {
        throw new GatewayError("SCHEMA_UNSUPPORTED", "Schema keyword 'properties' must be an object");
      }
      const props = new Map<string, CompiledNode>();
      for (const key of Object.keys(raw.properties)) props.set(key, sub(raw.properties[key]));
      compiled.properties = props;
    }
    if (hasOwn(raw, "additionalProperties") && raw.additionalProperties !== undefined) {
      compiled.additionalProperties =
        typeof raw.additionalProperties === "boolean" ? raw.additionalProperties : sub(raw.additionalProperties);
    }
    if (hasOwn(raw, "minProperties") && raw.minProperties !== undefined) {
      compiled.minProperties = assertNonNegInt(raw.minProperties, "minProperties");
    }
    if (hasOwn(raw, "maxProperties") && raw.maxProperties !== undefined) {
      compiled.maxProperties = assertNonNegInt(raw.maxProperties, "maxProperties");
    }

    if (hasOwn(raw, "minItems") && raw.minItems !== undefined) compiled.minItems = assertNonNegInt(raw.minItems, "minItems");
    if (hasOwn(raw, "maxItems") && raw.maxItems !== undefined) compiled.maxItems = assertNonNegInt(raw.maxItems, "maxItems");
    if (hasOwn(raw, "uniqueItems") && raw.uniqueItems !== undefined) {
      if (typeof raw.uniqueItems !== "boolean") {
        throw new GatewayError("SCHEMA_UNSUPPORTED", "Schema keyword 'uniqueItems' must be a boolean");
      }
      compiled.uniqueItems = raw.uniqueItems;
    }
    if (hasOwn(raw, "items") && raw.items !== undefined) {
      if (Array.isArray(raw.items)) compiled.tupleItems = raw.items.map(sub);
      else compiled.items = sub(raw.items);
    }

    for (const combinator of ["allOf", "anyOf", "oneOf"] as const) {
      if (hasOwn(raw, combinator) && raw[combinator] !== undefined) {
        const list = raw[combinator];
        if (!Array.isArray(list) || list.length === 0) {
          throw new GatewayError("SCHEMA_UNSUPPORTED", `Schema keyword '${combinator}' must be a non-empty array`);
        }
        compiled[combinator] = list.map(sub);
      }
    }
    if (hasOwn(raw, "not") && raw.not !== undefined) compiled.not = sub(raw.not);

    return compiled;
  } finally {
    ancestors.delete(raw);
  }
}

function checkInputBounds(input: unknown, maxInputDepth: number, maxInputNodes: number): void {
  let nodeCount = 0;
  const ancestors = new Set<object>();

  function walk(value: unknown, depth: number): void {
    if (depth > maxInputDepth) {
      throw new GatewayError("SCHEMA_UNSUPPORTED", `Input exceeds maximum nesting depth of ${maxInputDepth}`, {
        details: { maxInputDepth },
      });
    }
    nodeCount += 1;
    if (nodeCount > maxInputNodes) {
      throw new GatewayError("SCHEMA_UNSUPPORTED", `Input exceeds maximum node count of ${maxInputNodes}`, {
        details: { maxInputNodes },
      });
    }
    if (value === null || typeof value !== "object") return;
    if (ancestors.has(value)) {
      throw new GatewayError("SCHEMA_UNSUPPORTED", "Circular input structure is not supported");
    }
    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        for (let i = 0; i < value.length; i += 1) walk(value[i], depth + 1);
      } else {
        const record = value as Record<string, unknown>;
        for (const key of Object.keys(record)) {
          if (record[key] !== undefined) walk(record[key], depth + 1);
        }
      }
    } finally {
      ancestors.delete(value);
    }
  }

  walk(input, 0);
}

function validateNode(
  schema: CompiledNode,
  value: unknown,
  pointer: string,
  issues: SchemaValidationIssue[],
  maxIssues: number
): void {
  if (issues.length >= maxIssues) return;
  const pushIssue = (ptr: string, message: string): void => {
    if (issues.length < maxIssues) issues.push({ pointer: ptr, message });
  };

  if (schema.kind === "boolean") {
    if (!schema.allow) pushIssue(pointer, "Value is disallowed by boolean schema 'false'");
    return;
  }

  if (schema.types !== undefined && !schema.types.some((t) => matchesSchemaType(value, t))) {
    pushIssue(pointer, `Expected type ${schema.types.join(" | ")}`);
  }
  if (schema.hasConst && !deepJsonEqual(value, schema.constValue)) {
    pushIssue(pointer, "Value does not match required 'const'");
  }
  if (schema.enumValues !== undefined && !schema.enumValues.some((e) => deepJsonEqual(value, e))) {
    pushIssue(pointer, "Value is not one of the allowed enum values");
  }

  if (typeof value === "string") {
    if (schema.minLength !== undefined || schema.maxLength !== undefined) {
      const len = Array.from(value).length;
      if (schema.minLength !== undefined && len < schema.minLength) {
        pushIssue(pointer, `String length ${len} is less than minLength ${schema.minLength}`);
      }
      if (schema.maxLength !== undefined && len > schema.maxLength) {
        pushIssue(pointer, `String length ${len} exceeds maxLength ${schema.maxLength}`);
      }
    }
    if (schema.patternRegex !== undefined && !schema.patternRegex.test(value)) {
      pushIssue(pointer, `String does not match pattern '${schema.patternSource ?? ""}'`);
    }
  }

  if (typeof value === "number" && Number.isFinite(value)) {
    if (schema.minimum !== undefined && value < schema.minimum) pushIssue(pointer, `Number ${value} is less than minimum ${schema.minimum}`);
    if (schema.maximum !== undefined && value > schema.maximum) pushIssue(pointer, `Number ${value} exceeds maximum ${schema.maximum}`);
    if (schema.exclusiveMinimum !== undefined && value <= schema.exclusiveMinimum) {
      pushIssue(pointer, `Number ${value} must be greater than exclusiveMinimum ${schema.exclusiveMinimum}`);
    }
    if (schema.exclusiveMaximum !== undefined && value >= schema.exclusiveMaximum) {
      pushIssue(pointer, `Number ${value} must be less than exclusiveMaximum ${schema.exclusiveMaximum}`);
    }
    if (schema.multipleOf !== undefined) {
      const ratio = value / schema.multipleOf;
      if (Math.abs(ratio - Math.round(ratio)) > 1e-9) {
        pushIssue(pointer, `Number ${value} is not a multiple of ${schema.multipleOf}`);
      }
    }
  }

  if (isPlainRecord(value)) {
    const presentKeys = Object.keys(value).filter((k) => value[k] !== undefined);
    if (schema.minProperties !== undefined && presentKeys.length < schema.minProperties) {
      pushIssue(pointer, `Object has ${presentKeys.length} properties, fewer than minProperties ${schema.minProperties}`);
    }
    if (schema.maxProperties !== undefined && presentKeys.length > schema.maxProperties) {
      pushIssue(pointer, `Object has ${presentKeys.length} properties, exceeding maxProperties ${schema.maxProperties}`);
    }
    if (schema.required !== undefined) {
      for (const reqKey of schema.required) {
        if (!hasOwn(value, reqKey) || value[reqKey] === undefined) {
          pushIssue(appendPointer(pointer, reqKey), `Missing required property '${reqKey}'`);
        }
      }
    }
    for (const key of presentKeys) {
      const childPtr = appendPointer(pointer, key);
      const propSchema = schema.properties?.get(key);
      if (propSchema !== undefined) {
        validateNode(propSchema, value[key], childPtr, issues, maxIssues);
      } else if (schema.additionalProperties === false) {
        pushIssue(childPtr, `Additional property '${key}' is not allowed`);
      } else if (schema.additionalProperties !== undefined && schema.additionalProperties !== true) {
        validateNode(schema.additionalProperties, value[key], childPtr, issues, maxIssues);
      }
    }
  }

  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) {
      pushIssue(pointer, `Array length ${value.length} is less than minItems ${schema.minItems}`);
    }
    if (schema.maxItems !== undefined && value.length > schema.maxItems) {
      pushIssue(pointer, `Array length ${value.length} exceeds maxItems ${schema.maxItems}`);
    }
    if (schema.tupleItems !== undefined) {
      for (let i = 0; i < Math.min(value.length, schema.tupleItems.length); i += 1) {
        validateNode(schema.tupleItems[i], value[i], appendPointer(pointer, i), issues, maxIssues);
      }
    } else if (schema.items !== undefined) {
      for (let i = 0; i < value.length; i += 1) {
        validateNode(schema.items, value[i], appendPointer(pointer, i), issues, maxIssues);
      }
    }
    if (schema.uniqueItems === true) {
      const seen = new Set<string>();
      for (let i = 0; i < value.length; i += 1) {
        const serialized = canonicalJson(value[i]);
        if (seen.has(serialized)) pushIssue(appendPointer(pointer, i), "Array items must be unique");
        else seen.add(serialized);
      }
    }
  }

  if (schema.allOf !== undefined) {
    for (const sub of schema.allOf) validateNode(sub, value, pointer, issues, maxIssues);
  }
  if (schema.anyOf !== undefined) {
    const matched = schema.anyOf.some((sub) => {
      const tmp: SchemaValidationIssue[] = [];
      validateNode(sub, value, pointer, tmp, 1);
      return tmp.length === 0;
    });
    if (!matched) pushIssue(pointer, "Value does not match any schema in 'anyOf'");
  }
  if (schema.oneOf !== undefined) {
    let matches = 0;
    for (const sub of schema.oneOf) {
      const tmp: SchemaValidationIssue[] = [];
      validateNode(sub, value, pointer, tmp, 1);
      if (tmp.length === 0) matches += 1;
    }
    if (matches !== 1) {
      pushIssue(
        pointer,
        matches === 0
          ? "Value does not match any schema in 'oneOf'"
          : `Value matched ${matches} schemas in 'oneOf', expected exactly 1`
      );
    }
  }
  if (schema.not !== undefined) {
    const tmp: SchemaValidationIssue[] = [];
    validateNode(schema.not, value, pointer, tmp, 1);
    if (tmp.length === 0) pushIssue(pointer, "Value must not match schema in 'not'");
  }
}

export function createSchemaValidator(options: SchemaValidatorOptions = {}): SchemaValidator {
  const maxSchemaDepth = options.maxSchemaDepth ?? DEFAULT_MAX_SCHEMA_DEPTH;
  const maxInputDepth = options.maxInputDepth ?? DEFAULT_MAX_INPUT_DEPTH;
  const maxInputNodes = options.maxInputNodes ?? DEFAULT_MAX_INPUT_NODES;
  const maxIssues = options.maxIssues ?? DEFAULT_MAX_ISSUES;
  const regexOpts: RegexSafetyOptions = {
    maxPatternLength: options.maxPatternLength ?? DEFAULT_MAX_PATTERN_LENGTH,
    maxQuantifierBound: options.maxQuantifierBound ?? DEFAULT_MAX_QUANTIFIER_BOUND,
    maxGroupDepth: options.maxGroupDepth ?? DEFAULT_MAX_REGEX_GROUP_DEPTH,
  };

  function compile(schema: unknown): CompiledSchemaValidator {
    const compiled = compileSchemaNode(schema, 0, new Set<object>(), maxSchemaDepth, regexOpts);
    const validateCompiled = (input: unknown): SchemaValidationResult => {
      checkInputBounds(input, maxInputDepth, maxInputNodes);
      const issues: SchemaValidationIssue[] = [];
      validateNode(compiled, input, "", issues, maxIssues);
      return { valid: issues.length === 0, issues: Object.freeze(issues) };
    };
    const assertValidCompiled = (input: unknown): void => {
      const result = validateCompiled(input);
      if (!result.valid) {
        throw new GatewayError("SCHEMA_UNSUPPORTED", "Input failed JSON Schema validation", {
          details: {
            issues: result.issues.map((issue) => ({ pointer: issue.pointer, message: issue.message })),
          },
        });
      }
    };
    return { validate: validateCompiled, assertValid: assertValidCompiled };
  }

  return {
    compile,
    validate: (schema: unknown, input: unknown) => compile(schema).validate(input),
    assertValid: (schema: unknown, input: unknown) => compile(schema).assertValid(input),
  };
}
