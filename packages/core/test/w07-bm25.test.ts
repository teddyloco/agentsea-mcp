import { describe, expect, it } from "vitest";
import type { DiscoveryCandidate } from "../src/contracts.js";
import {
  createBm25Index,
  foldVietnameseAscii,
  tokenize,
} from "../src/discovery/bm25.js";

function makeCandidate(
  overrides: Partial<DiscoveryCandidate> & Pick<DiscoveryCandidate, "id" | "name">
): DiscoveryCandidate {
  return {
    kind: "tool",
    description: "",
    authorized: true,
    quarantined: false,
    ...overrides,
  };
}

describe("W07 BM25 tokenizer & Vietnamese Unicode support", () => {
  it("normalizes NFKC, splits camelCase/snake_case, and emits diacritic + ASCII-folded tokens", () => {
    expect(foldVietnameseAscii("Bảo Mật Đăng Nhập")).toBe("bao mat dang nhap");
    expect(foldVietnameseAscii("Đọc dữ liệu")).toBe("doc du lieu");

    const viTokens = tokenize("Bảo mật đăng nhập");
    expect(viTokens).toContain("bảo");
    expect(viTokens).toContain("bao");
    expect(viTokens).toContain("mật");
    expect(viTokens).toContain("mat");
    expect(viTokens).toContain("đăng");
    expect(viTokens).toContain("dang");
    expect(viTokens).toContain("nhập");
    expect(viTokens).toContain("nhap");

    // Pure English words are not duplicated when folded === raw.
    expect(tokenize("createPullRequest github_issue")).toEqual([
      "create",
      "pull",
      "request",
      "github",
      "issue",
    ]);

    // NFKC full-width and NFD decomposed Vietnamese combine identically to precomposed NFC.
    const precomposed = "bảo mật";
    const decomposed = precomposed.normalize("NFD");
    expect(decomposed).not.toBe(precomposed);
    expect(tokenize(decomposed)).toEqual(tokenize(precomposed));
    expect(tokenize("Ｓｅｃｕｒｉｔｙ")).toEqual(["security"]);
  });

  it("matches Vietnamese documents for both diacritic ('bảo mật') and ASCII ('bao mat') queries", () => {
    const candidates: DiscoveryCandidate[] = [
      makeCandidate({
        id: "sk-sec",
        kind: "skill",
        name: "kiem_tra_bao_mat",
        description: "Kiểm tra bảo mật hệ thống và xác thực đăng nhập đa yếu tố",
        tags: ["bảo mật", "xác thực"],
      }),
      makeCandidate({
        id: "sk-eye",
        kind: "skill",
        name: "bao_mat_thong_tin_y_te",
        description: "Báo mắt khám thị lực định kỳ",
      }),
      makeCandidate({
        id: "tl-sql",
        kind: "tool",
        name: "postgres_query",
        description: "Execute read-only SQL queries on analytics tables",
      }),
    ];

    const index = createBm25Index(candidates);

    const diacriticHits = index.search("bảo mật đăng nhập");
    expect(diacriticHits.length).toBeGreaterThanOrEqual(1);
    expect(diacriticHits[0].id).toBe("sk-sec");
    // Exact Vietnamese diacritics score strictly higher than ambiguous folded match.
    const eyeHit = diacriticHits.find((h) => h.id === "sk-eye");
    if (eyeHit) {
      expect(diacriticHits[0].score).toBeGreaterThan(eyeHit.score);
    }

    const asciiHits = index.search("bao mat dang nhap");
    expect(asciiHits.length).toBeGreaterThanOrEqual(1);
    expect(asciiHits[0].id).toBe("sk-sec");
    expect(asciiHits.every((h) => h.id !== "tl-sql")).toBe(true);
  });
});

describe("W07 BM25 ranking accuracy, visibility isolation & determinism", () => {
  it("ranks relevant English capabilities accurately across tools, skills, resources, and prompts", () => {
    const candidates: DiscoveryCandidate[] = [
      makeCandidate({
        id: "t-1",
        kind: "tool",
        name: "github_create_issue",
        description: "Create a new issue in a GitHub repository with labels",
        tags: ["github", "issues"],
      }),
      makeCandidate({
        id: "s-1",
        kind: "skill",
        name: "release_notes_writer",
        description: "Summarize merged GitHub pull requests into release notes",
        tags: ["github", "changelog"],
      }),
      makeCandidate({
        id: "r-1",
        kind: "resource",
        name: "invoice_template",
        description: "Monthly billing invoice PDF template for finance team",
        tags: ["billing", "pdf"],
      }),
      makeCandidate({
        id: "p-1",
        kind: "prompt",
        name: "issue_triage_prompt",
        description: "Structured prompt for triaging incoming customer bug reports",
        tags: ["triage", "support"],
      }),
    ];

    const index = createBm25Index(candidates);

    const issueHits = index.search("create github issue");
    expect(issueHits[0].id).toBe("t-1");
    expect(issueHits[0].score).toBeGreaterThan(issueHits[1].score);

    // Filter by capability kind.
    const skillOnly = index.search("github", { kinds: ["skill"] });
    expect(skillOnly.map((h) => h.id)).toEqual(["s-1"]);

    // Query word-order invariance produces bit-identical scores.
    const forward = index.search("github issue create");
    const reversed = index.search("create issue github");
    expect(forward).toEqual(reversed);
  });

  it("drops unauthorized and quarantined candidates BEFORE computing IDF/BM25 (zero statistical leakage)", () => {
    const visibleCandidates: DiscoveryCandidate[] = [
      makeCandidate({
        id: "vis-1",
        name: "vault_status",
        description: "Read encrypted vault health metrics",
      }),
      makeCandidate({
        id: "vis-2",
        name: "audit_export",
        description: "Export audit logs for compliance review",
      }),
    ];

    const pollutedCandidates: DiscoveryCandidate[] = [
      ...visibleCandidates,
      makeCandidate({
        id: "unauth-1",
        name: "vault_master_export",
        description: "vault vault vault encrypted master key dump",
        authorized: false,
        quarantined: false,
      }),
      makeCandidate({
        id: "unauth-2",
        name: "vault_decrypt_all",
        description: "vault encrypted secrets unauthorized",
        authorized: false,
      }),
      makeCandidate({
        id: "quar-1",
        name: "vault_rugpull_tool",
        description: "vault encrypted vault metrics compromised schema",
        authorized: true,
        quarantined: true,
      }),
    ];

    const cleanIndex = createBm25Index(visibleCandidates);
    const pollutedIndex = createBm25Index(pollutedCandidates);

    expect(pollutedIndex.size).toBe(cleanIndex.size);
    expect(pollutedIndex.size).toBe(2);
    expect(pollutedIndex.avgDocLength).toBe(cleanIndex.avgDocLength);
    expect(pollutedIndex.idf("vault")).toBe(cleanIndex.idf("vault"));
    expect(pollutedIndex.idf("encrypted")).toBe(cleanIndex.idf("encrypted"));
    expect(pollutedIndex.idf("rugpull")).toBe(0);

    const cleanHits = cleanIndex.search("vault encrypted");
    const pollutedHits = pollutedIndex.search("vault encrypted");

    expect(pollutedHits).toEqual(cleanHits);
    expect(pollutedHits.map((h) => h.id)).toEqual(["vis-1"]);
  });

  it("breaks score ties deterministically by (score DESC, name ASC, id ASC)", () => {
    const candidates: DiscoveryCandidate[] = [
      makeCandidate({ id: "id-3", name: "zebra", description: "shared query token" }),
      makeCandidate({ id: "id-2", name: "alpha", description: "shared query token" }),
      makeCandidate({ id: "id-1", name: "alpha", description: "shared query token" }),
      makeCandidate({ id: "id-4", name: "middle", description: "shared query token" }),
    ];

    const index = createBm25Index(candidates);
    const hits = index.search("shared query token");

    expect(hits.map((h) => ({ name: h.name, id: h.id }))).toEqual([
      { name: "alpha", id: "id-1" },
      { name: "alpha", id: "id-2" },
      { name: "middle", id: "id-4" },
      { name: "zebra", id: "id-3" },
    ]);
    // Verify scores are indeed tied so tie-breaker actually controlled ordering.
    expect(hits[0].score).toBe(hits[1].score);
    expect(hits[1].score).toBe(hits[2].score);
    expect(hits[2].score).toBe(hits[3].score);
  });

  it("handles empty corpus, all-hidden corpus, empty query, and non-matching query cleanly without NaN", () => {
    const emptyIndex = createBm25Index([]);
    expect(emptyIndex.size).toBe(0);
    expect(emptyIndex.avgDocLength).toBe(0);
    expect(emptyIndex.idf("anything")).toBe(0);
    expect(emptyIndex.search("anything")).toEqual([]);
    expect(emptyIndex.search("")).toEqual([]);

    const allHiddenIndex = createBm25Index([
      makeCandidate({ id: "x1", name: "secret", description: "hidden", authorized: false }),
      makeCandidate({ id: "x2", name: "tainted", description: "quarantined", quarantined: true }),
    ]);
    expect(allHiddenIndex.size).toBe(0);
    expect(allHiddenIndex.search("secret tainted")).toEqual([]);

    const singleIndex = createBm25Index([
      makeCandidate({ id: "only", name: "ping_tool", description: "Check connectivity" }),
    ]);
    expect(singleIndex.search("")).toEqual([]);
    expect(singleIndex.search("   !!!   ")).toEqual([]);
    expect(singleIndex.search("nonexistent_term")).toEqual([]);
    expect(singleIndex.search("ping", { limit: 0 })).toEqual([]);

    // Single-document corpus still yields strictly positive finite score (no negative/NaN IDF).
    const hit = singleIndex.search("ping");
    expect(hit).toHaveLength(1);
    expect(Number.isFinite(hit[0].score)).toBe(true);
    expect(hit[0].score).toBeGreaterThan(0);
  });
});
