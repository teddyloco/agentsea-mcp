import { describe, expect, it } from 'vitest';
import { type TreeFile, treeDigest } from '../../src/skillx/skill-tree.js';

/**
 * The file list and `releaseDigest` of a release the production registry signed:
 * `GET https://skillx.sh/api/v1/packages/@bestagentkits/plan/releases/0.1.0` (read 2026-12-18).
 * The tree schema string is hashed into the digest, so a gateway that spells it differently from
 * the registry refuses every real release with `release.tree_digest_mismatch`.
 */
const RELEASE_DIGEST = 'sha256:08b0fce1b56819e0e85f9edcc479432f4f3e56c0a79c9f91c95e58fe84cbac65';
const FILES = [
  '100644 e6cb813c15f311a2fd7955bf12f97f681c0ec2da21774a6b5327e1285ab3debc 8749 SKILL.md',
  '100644 294db785c7b73b3461e47a8ad14faeb4616d8138b65cc3a6f4273cb507b1e739 7242 references/advice-handover-plan.md',
  '100644 d5917f197bd88810ae1527a17bda31eb0d353b6b28a4d9bb51572e307834bbea 4352 references/archive-workflow.md',
  '100644 24aacf22c7ec193ea6e54086311e44ee1d7a037f75e220253b6e5d64ec289d7b 1895 references/cli-integration.md',
  '100644 3ed0416058ef338cc98cef1feca9aa1765a925d6b5eea96e65594981e2810573 2033 references/codebase-understanding.md',
  '100644 cf34773cc60789c7e0877b1826147f48b470c9529a9fe5fe660feb3b35fb35c8 1657 references/debate-mode.md',
  '100644 b7a6490b84b6a7e6d114cfe6463814a6ff9f60ce540aa28d9af67eb9fec97f61 1675 references/github-wiki-publish.md',
  '100644 8c00ee43eca7c600394b3e7d581583c0efa7739c1cab929cd3ef1d8fec68d988 3195 references/html-output.md',
  '100644 62a7bff65a40ee03cf93633c41f2f079bec7bfb6bdc7a5a4fa8826af325491a7 9351 references/output-standards.md',
  '100644 563f7320f7fd624eb62e642e7179e4d0db250e63cb793b1ece958ee69ce911e6 9849 references/plan-organization.md',
  '100644 545c942f158960d6f57f87b4765ad129c2db23f8d18f71dea67694e7fbde7460 673 references/planning-rules.md',
  '100644 a70bdbd87bb7845e3a412e7e9e34b1d1989375d3a8ac0d9e891c8bae3f394442 1165 references/post-plan-handoff.md',
  '100644 a91c96bd279d9f291f302c25f3b688b7315a8ea0e0a7eba6ed61b37b7238f422 4913 references/red-team-personas.md',
  '100644 5d6237ce87840a6dee7dcfc3ec3c07f7f6e34457f041fb5c98aac5c988bd87f9 4313 references/red-team-workflow.md',
  '100644 86d250efe92b74d7ee51a66bf219d867663f5e9bb258f4d87c03587d762bca04 1573 references/research-phase.md',
  '100644 754426b0395043dad301525deeb2eae3f6e9d0186c1c976f5cb2859ce07c5d7d 3990 references/scope-challenge.md',
  '100644 36b1f57deac111939e1e1215a093fc71cc693561303c82c0f941d7ee574a1860 3076 references/solution-design.md',
  '100644 9daf5d7b9da405b797a9561d6bcbeaa82447b46ac0adb1ef55194ecc3081d058 2168 references/task-management.md',
  '100644 e72119ad9689823ea104f62980404a2f78be4b81e89efb16b2ff3c73961b5197 1382 references/ultra-mode.md',
  '100644 d868ac6e03e395857186f801127b2f4b47c8aaabf5326fc2a25982804a0c113c 2361 references/validate-question-framework.md',
  '100644 0601b271af6f0e4df612c2c72d80fa91fef157ced931e8c510d96592a40815d9 4940 references/validate-workflow.md',
  '100644 5cdf4d92e655bb1ea31afff352ab13a4a393411c22b3c5d3717a7c4e1054aa38 6593 references/verification-roles.md',
  '100644 a2618fb4c55ae7c995867515151961dc8e7b3bd37098687838eec19f4416c08b 3755 references/workflow-modes.md',
].map((line): TreeFile => {
  const [mode, sha256, size, path] = line.split(' ') as [TreeFile['mode'], string, string, string];
  return { mode, sha256, size: Number(size), path };
});

describe('SkillX registry tree digest', () => {
  it('reproduces the releaseDigest the production registry signed', async () => {
    // Listed out of order on purpose: the digest sorts by UTF-8 path bytes itself.
    expect(await treeDigest([...FILES].reverse())).toBe(RELEASE_DIGEST);
  });
});
