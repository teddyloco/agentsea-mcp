/**
 * Pure deterministic BM25 capability search engine (English + Vietnamese Unicode).
 * Enforces strict visibility filtering (authorized && !quarantined) BEFORE corpus statistics
 * so unauthorized or quarantined capabilities can never leak through IDF or length norms.
 */

import type {
  DiscoveryCandidate,
  DiscoveryItemKind,
  DiscoveryMatch,
} from "../contracts.js";

export const DEFAULT_BM25_K1 = 1.2;
export const DEFAULT_BM25_B = 0.75;
export const DEFAULT_BM25_LIMIT = 20;
export const MAX_BM25_LIMIT = 200;

export interface Bm25FieldWeights {
  name?: number;
  tags?: number;
  description?: number;
}

export interface Bm25Options {
  /** Term frequency saturation parameter (default 1.2). */
  k1?: number;
  /** Document length normalization parameter in [0, 1] (default 0.75). */
  b?: number;
  /** Relative field weights for name, tags, and description. */
  fieldWeights?: Bm25FieldWeights;
}

export interface Bm25SearchOptions {
  /** Maximum number of matches to return (default 20, clamped to [0, 200]). */
  limit?: number;
  /** Optional filter restricting returned matches to specific capability kinds. */
  kinds?: readonly DiscoveryItemKind[];
  /** Include zero-score visible candidates (useful for browse/fallback). Default false. */
  includeZeroScore?: boolean;
}

export interface TokenizeOptions {
  /** Emit ASCII-folded equivalents alongside diacritic-preserving tokens (default true). */
  includeFolded?: boolean;
}

export interface Bm25Hit extends DiscoveryMatch {
  matchedTerms: readonly string[];
  sourceId?: string;
  tags?: readonly string[];
}

export interface Bm25Index {
  /** Number of visible (authorized and non-quarantined) candidates indexed. */
  readonly size: number;
  readonly k1: number;
  readonly b: number;
  readonly avgDocLength: number;
  /** Compute Lucene-style non-negative BM25 IDF for a single term over visible documents. */
  idf(term: string): number;
  /** Rank visible candidates deterministically against a query string. */
  search(query: string, opts?: Bm25SearchOptions): Bm25Hit[];
}

interface IndexedDocument {
  readonly candidate: DiscoveryCandidate;
  readonly termFreqs: ReadonlyMap<string, number>;
  readonly weightedLength: number;
}

const TOKEN_PATTERN = /[\p{L}\p{N}]+/gu;
const COMBINING_MARKS_PATTERN = /\p{Mn}+/gu;
const CAMEL_LOWER_TO_UPPER = /(?<=[\p{Ll}\p{N}])(?=[\p{Lu}])/gu;
const CAMEL_ACRONYM_BOUNDARY = /(?<=[\p{Lu}])(?=[\p{Lu}][\p{Ll}])/gu;

/**
 * Fold Vietnamese and general Latin diacritics to deterministic lowercase ASCII.
 * Explicitly maps `đ`/`Đ` -> `d` because U+0111 does not decompose under NFD.
 */
export function foldVietnameseAscii(text: string): string {
  if (!text) return "";
  return text
    .normalize("NFKC")
    .replace(/[\u0110\u0111]/g, "d")
    .normalize("NFD")
    .replace(COMBINING_MARKS_PATTERN, "")
    .toLowerCase();
}

/**
 * Tokenize English and Vietnamese Unicode text deterministically.
 * - Normalizes via NFKC and splits camelCase/PascalCase & non-alphanumeric boundaries.
 * - Lowercases deterministically.
 * - Preserves diacritic tokens AND emits ASCII-folded tokens when they differ,
 *   so both "bảo mật" and "bao mat" match while exact diacritics score higher.
 */
export function tokenize(text: string, opts?: TokenizeOptions): string[] {
  if (!text) return [];
  const includeFolded = opts?.includeFolded !== false;
  const normalized = text
    .normalize("NFKC")
    .replace(CAMEL_LOWER_TO_UPPER, " ")
    .replace(CAMEL_ACRONYM_BOUNDARY, " ")
    .toLowerCase();

  const rawMatches = normalized.match(TOKEN_PATTERN);
  if (!rawMatches || rawMatches.length === 0) {
    return [];
  }

  const tokens: string[] = [];
  for (const raw of rawMatches) {
    tokens.push(raw);
    if (includeFolded) {
      const folded = foldVietnameseAscii(raw);
      if (folded.length > 0 && folded !== raw) {
        tokens.push(folded);
      }
    }
  }
  return tokens;
}

function roundScore(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 0;
  return Math.round(value * 1e9) / 1e9;
}

function compareStringsAsc(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Deterministic comparator: (score DESC, name ASC, id ASC).
 */
export function compareDiscoveryOrder(
  a: Pick<DiscoveryMatch, "score" | "name" | "id">,
  b: Pick<DiscoveryMatch, "score" | "name" | "id">
): number {
  if (b.score !== a.score) return b.score - a.score;
  const nameCmp = compareStringsAsc(a.name, b.name);
  if (nameCmp !== 0) return nameCmp;
  return compareStringsAsc(a.id, b.id);
}

/**
 * Filter strictly to authorized, non-quarantined candidates BEFORE any indexing or IDF calculation.
 */
export function filterVisibleCandidates(
  candidates: readonly DiscoveryCandidate[]
): DiscoveryCandidate[] {
  const visible: DiscoveryCandidate[] = [];
  for (const candidate of candidates) {
    if (candidate.authorized === true && candidate.quarantined !== true) {
      visible.push(candidate);
    }
  }
  return visible;
}

function sanitizeParam(value: number | undefined, fallback: number, min: number, max: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, value));
}

function addFieldTokens(
  tokens: readonly string[],
  weight: number,
  termFreqs: Map<string, number>
): number {
  if (weight <= 0 || tokens.length === 0) return 0;
  for (const token of tokens) {
    termFreqs.set(token, (termFreqs.get(token) ?? 0) + weight);
  }
  return tokens.length * weight;
}

/**
 * Create an immutable, deterministic BM25 index over visible capabilities.
 * Unauthorized (`authorized !== true`) and quarantined (`quarantined === true`) candidates
 * are discarded BEFORE document count, document frequency, or average document length are computed.
 */
export function createBm25Index(
  candidates: readonly DiscoveryCandidate[],
  opts?: Bm25Options
): Bm25Index {
  const k1 = sanitizeParam(opts?.k1, DEFAULT_BM25_K1, 0, 100);
  const b = sanitizeParam(opts?.b, DEFAULT_BM25_B, 0, 1);
  const nameWeight = sanitizeParam(opts?.fieldWeights?.name, 2.0, 0, 100);
  const tagsWeight = sanitizeParam(opts?.fieldWeights?.tags, 1.5, 0, 100);
  const descWeight = sanitizeParam(opts?.fieldWeights?.description, 1.0, 0, 100);

  // CRITICAL SECURITY INVARIANT: drop unauthorized & quarantined candidates BEFORE corpus statistics.
  const visible = filterVisibleCandidates(candidates);
  const docFreqs = new Map<string, number>();
  const docs: IndexedDocument[] = [];
  let totalLength = 0;

  for (const candidate of visible) {
    const termFreqs = new Map<string, number>();
    let weightedLength = 0;

    weightedLength += addFieldTokens(tokenize(candidate.name), nameWeight, termFreqs);
    if (candidate.tags && candidate.tags.length > 0) {
      for (const tag of candidate.tags) {
        weightedLength += addFieldTokens(tokenize(tag), tagsWeight, termFreqs);
      }
    }
    weightedLength += addFieldTokens(tokenize(candidate.description), descWeight, termFreqs);

    for (const term of termFreqs.keys()) {
      docFreqs.set(term, (docFreqs.get(term) ?? 0) + 1);
    }

    totalLength += weightedLength;
    docs.push({
      candidate,
      termFreqs,
      weightedLength,
    });
  }

  const N = docs.length;
  const avgDocLength = N > 0 ? totalLength / N : 0;

  function computeIdf(term: string): number {
    if (N === 0 || !term) return 0;
    const df = docFreqs.get(term) ?? 0;
    if (df === 0) return 0;
    // Lucene BM25 IDF: strictly positive for all 1 <= df <= N, preventing negative/NaN scores.
    return Math.log(1 + (N - df + 0.5) / (df + 0.5));
  }

  return {
    get size(): number {
      return N;
    },
    get k1(): number {
      return k1;
    },
    get b(): number {
      return b;
    },
    get avgDocLength(): number {
      return avgDocLength;
    },
    idf(term: string): number {
      const tokens = tokenize(term, { includeFolded: false });
      if (tokens.length === 0) return 0;
      return computeIdf(tokens[0]);
    },
    search(query: string, searchOpts?: Bm25SearchOptions): Bm25Hit[] {
      const rawLimit = searchOpts?.limit ?? DEFAULT_BM25_LIMIT;
      const limit = Number.isFinite(rawLimit)
        ? Math.min(MAX_BM25_LIMIT, Math.max(0, Math.floor(rawLimit)))
        : DEFAULT_BM25_LIMIT;

      if (N === 0 || limit === 0) {
        return [];
      }

      const kindFilter =
        searchOpts?.kinds && searchOpts.kinds.length > 0
          ? new Set<DiscoveryItemKind>(searchOpts.kinds)
          : null;
      const includeZeroScore = searchOpts?.includeZeroScore === true;

      // Sort unique query terms for bit-identical floating-point summation regardless of word order.
      const uniqueQueryTerms = Array.from(new Set(tokenize(query))).sort(compareStringsAsc);
      if (uniqueQueryTerms.length === 0 && !includeZeroScore) {
        return [];
      }

      const hits: Bm25Hit[] = [];

      for (const doc of docs) {
        if (kindFilter && !kindFilter.has(doc.candidate.kind)) {
          continue;
        }

        let rawScore = 0;
        const matchedTerms: string[] = [];

        if (uniqueQueryTerms.length > 0 && avgDocLength > 0 && doc.weightedLength > 0) {
          const lengthNorm = 1 - b + b * (doc.weightedLength / avgDocLength);
          for (const term of uniqueQueryTerms) {
            const tf = doc.termFreqs.get(term) ?? 0;
            if (tf <= 0) continue;
            const idfVal = computeIdf(term);
            if (idfVal <= 0) continue;
            const denom = tf + k1 * lengthNorm;
            if (denom <= 0) continue;
            rawScore += idfVal * ((tf * (k1 + 1)) / denom);
            matchedTerms.push(term);
          }
        }

        const score = roundScore(rawScore);
        if (score <= 0 && !includeZeroScore) {
          continue;
        }

        hits.push({
          id: doc.candidate.id,
          kind: doc.candidate.kind,
          name: doc.candidate.name,
          description: doc.candidate.description,
          score,
          preference: "neutral",
          matchedTerms,
          ...(doc.candidate.sourceId !== undefined ? { sourceId: doc.candidate.sourceId } : {}),
          ...(doc.candidate.tags !== undefined ? { tags: [...doc.candidate.tags] } : {}),
        });
      }

      hits.sort(compareDiscoveryOrder);
      return hits.slice(0, limit);
    },
  };
}
