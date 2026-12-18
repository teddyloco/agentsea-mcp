/**
 * Canonical SHA-256 tool definition fingerprinting for @agentsea/mcp-gateway.
 * Spec traceability: FR-mcp-gateway-004, BR-mcp-gateway-005, E-mcp-gateway-005.
 */

import { timingSafeEqual } from "node:crypto";
import {
  canonicalJson,
  sha256Hex,
  type JsonObject,
  type ToolFingerprintInput,
} from "../contracts.js";

export interface CanonicalToolFingerprintPayload {
  name: string;
  description: string;
  inputSchema: JsonObject;
  outputSchema: JsonObject | null;
  annotations: JsonObject | null;
}

export interface FingerprintService {
  /** Returns canonical RFC 8785 JSON string for a tool definition. */
  canonicalize(input: ToolFingerprintInput): string;
  /** Computes lowercase 64-char SHA-256 hex digest over the canonical tool definition. */
  compute(input: ToolFingerprintInput): string;
  /** Verifies that an input tool definition matches the expected SHA-256 digest (constant-time). */
  verify(input: ToolFingerprintInput, expectedDigest: string): boolean;
  /** Constant-time comparison between two digest strings. */
  digestsEqual(a: string | null | undefined, b: string | null | undefined): boolean;
  /** Returns true if the tool definition digest differs from a previously recorded digest. */
  hasChanged(previousDigest: string, input: ToolFingerprintInput): boolean;
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * Normalizes a ToolFingerprintInput into the exact canonical structure hashed by SHA-256.
 * Undefined optional fields are normalized deterministically so round-tripping through SQLite
 * (where description defaults to '' and outputSchema/annotations default to NULL) produces
 * identical digests.
 */
export function normalizeToolFingerprintInput(
  input: ToolFingerprintInput
): CanonicalToolFingerprintPayload {
  return {
    name: input.name,
    description: input.description ?? "",
    inputSchema: input.inputSchema,
    outputSchema: input.outputSchema ?? null,
    annotations: input.annotations ?? null,
  };
}

/**
 * Serializes `{ name, description, inputSchema, outputSchema, annotations }` into
 * deterministic RFC 8785 key-ordered canonical JSON.
 */
export function canonicalizeToolInput(input: ToolFingerprintInput): string {
  return canonicalJson(normalizeToolFingerprintInput(input));
}

/**
 * Computes canonical lowercase SHA-256 hex digest over
 * `{ name, description, inputSchema, outputSchema, annotations }`.
 */
export function computeToolDigest(input: ToolFingerprintInput): string {
  return sha256Hex(canonicalizeToolInput(input));
}

/**
 * Constant-time equality check for two hex digest strings.
 */
export function digestsEqual(
  a: string | null | undefined,
  b: string | null | undefined
): boolean {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length === 0 || bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

/** Validates whether a string is a canonical lowercase 64-character SHA-256 hex digest. */
export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === "string" && SHA256_HEX_RE.test(value);
}

/**
 * Fail-closed extraction of MCP `readOnlyHint` from tool annotations.
 * Returns true ONLY when `annotations.readOnlyHint === true` AND `annotations.destructiveHint !== true`.
 */
export function extractReadOnlyHint(annotations?: JsonObject | null): boolean {
  if (!annotations || typeof annotations !== "object" || Array.isArray(annotations)) {
    return false;
  }
  if (annotations.destructiveHint === true) {
    return false;
  }
  return annotations.readOnlyHint === true;
}

/**
 * Pure factory creating a stateless canonical tool fingerprinting service.
 */
export function createFingerprint(): FingerprintService {
  return {
    canonicalize: canonicalizeToolInput,
    compute: computeToolDigest,
    verify(input: ToolFingerprintInput, expectedDigest: string): boolean {
      if (!isValidSha256Hex(expectedDigest)) {
        return false;
      }
      const actual = computeToolDigest(input);
      return digestsEqual(actual, expectedDigest);
    },
    digestsEqual,
    hasChanged(previousDigest: string, input: ToolFingerprintInput): boolean {
      const actual = computeToolDigest(input);
      return !digestsEqual(previousDigest, actual);
    },
  };
}
