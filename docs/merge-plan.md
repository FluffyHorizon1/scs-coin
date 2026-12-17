# Merge plan for open pull requests #32–#53

Private testnet only. Nothing here is a merge, a tag, or a change to repository settings.

Checked 2026-12-17 against `gh pr list --state open`. #34 is closed. #39, #43, and #47 do not exist.

The repository allows merge commits, squash, and rebase. `delete_branch_on_merge` is false. **Use a merge commit for every stacked pull request.** A squash writes a new commit on `main`, so the next pull request in the stack still contains the parent's commits and its diff repeats the parent until that branch is rebased, which is a force-push. A merge commit keeps the SHAs. After a parent lands, retarget the child's base to `main` (the parent branch is not deleted) before merging the child.

Every pull request waits until GitHub Actions is green. As of 2026-12-17 the jobs do not start, because billing or the spending limit is blocked. Do not treat that red as a code failure. **Finnian owns repository settings, required checks, and branch protection (B-N10).** This plan does not change them.

## Land these on `main` before the devnet stack

#49 (`916c7c5`) already contains merge commits of #41, #42, #45, #46, and #48. Those pull requests are still the review surface for that work. Merge them to `main` on their own pull requests first. Squashing #49 first would bury that review in one commit. Merging #49 first makes those pull requests conflict or show the wrong diff.

### Seed and note stack

| Order | PR | Base now | Head | After the parent lands |
| --- | --- | --- | --- | --- |
| 1 | [#33](https://github.com/FluffyHorizon1/scs-coin/pull/33) | `main` | `cursor/ml-dsa-cold-approval-5cd6` | — |
| 2 | [#40](https://github.com/FluffyHorizon1/scs-coin/pull/40) | #33 | `cursor/seed-copy-zeroize-4ead` | Retarget to `main` |
| 3 | [#46](https://github.com/FluffyHorizon1/scs-coin/pull/46) | #40 | `cursor/spend-seed-expand-bbcd` | Retarget to `main` |
| 4 | [#45](https://github.com/FluffyHorizon1/scs-coin/pull/45) | #46 | `cursor/note-enc-mlkem-bbcd` | Retarget to `main` |

### Anchor and journal stack

| Order | PR | Base now | Head | After the parent lands |
| --- | --- | --- | --- | --- |
| 5 | [#37](https://github.com/FluffyHorizon1/scs-coin/pull/37) | `main` | `cursor/spend-anchor-pairs-4ead` | — |
| 6 | [#38](https://github.com/FluffyHorizon1/scs-coin/pull/38) | #37 | `cursor/coinbase-maturity-journal-v2-4ead` | Retarget to `main` |
| 7 | [#41](https://github.com/FluffyHorizon1/scs-coin/pull/41) | #38 | `cursor/journal-tail-corrupt-4ead` | Retarget to `main` |

### Already merged into #49, still their own pull requests

| Order | PR | Base now | Why it is not redundant |
| --- | --- | --- | --- |
| 8 | [#42](https://github.com/FluffyHorizon1/scs-coin/pull/42) | `main` | Coinbase fee rule. #49 has a merge commit of it. The pull request is still the review for that rule. |
| 9 | [#48](https://github.com/FluffyHorizon1/scs-coin/pull/48) | `main` | One public-value vector for the transfer verifier. #49 has a merge commit of it. |

Land the seed stack before #48 if the two conflict, then merge `main` into #48. #49 merged #45 (which includes #46) and then #48, in that order.

### Docs, crypto cleanup, and CI pins

These are not contained in #49.

| Order | PR | Base now | Notes |
| --- | --- | --- | --- |
| 10 | [#36](https://github.com/FluffyHorizon1/scs-coin/pull/36) | `main` | ADR doc consistency. Shares ADR 0010, `architecture.md`, and `tx-format.md` with #51. |
| 11 | [#51](https://github.com/FluffyHorizon1/scs-coin/pull/51) | `main` | Deletes the CLSAG and Bulletproofs+ placeholders. #49 still has `clsag.rs` and `range_proof.rs`. Land #51 before #49, then merge `main` into the devnet stack so the deletion stays deleted. |
| 12 | [#32](https://github.com/FluffyHorizon1/scs-coin/pull/32) | `main` | Pins checkout, checksums the secret scan, and edits dependabot and `.gitleaks.toml`. #53 copies the action SHAs and adds jobs. It does not include #32's dependabot or gitleaks edits. #53 does not replace #32. |

#36 and #51 can land in either order. The second one merges `main` and resolves the shared docs.

## Devnet stack

After the rows above are on `main`, merge `main` into #35, then merge this stack bottom-up with merge commits. Retarget each child's base to `main` after its parent lands.

| Order | PR | Base now | Head | State |
| --- | --- | --- | --- | --- |
| 13 | [#35](https://github.com/FluffyHorizon1/scs-coin/pull/35) | `main` | `cursor/randomx-pow-check-5cd6` | open |
| 14 | [#44](https://github.com/FluffyHorizon1/scs-coin/pull/44) | #35 | `cursor/devnet-block-template-65d8` | draft |
| 15 | [#49](https://github.com/FluffyHorizon1/scs-coin/pull/49) | #44 | `cursor/devnet-e2e-reorg-ad5a` | draft |
| 16 | [#52](https://github.com/FluffyHorizon1/scs-coin/pull/52) | #49 | `cursor/devnet-runbook-92fa` | open |
| 17 | [#53](https://github.com/FluffyHorizon1/scs-coin/pull/53) | #52 | `cursor/ci-devnet-smoke-92fa` | open |

After #49, and only once each branch has been refreshed onto that head:

| | PR | Base now | Head | What to do |
| --- | --- | --- | --- | --- |
| | [#50](https://github.com/FluffyHorizon1/scs-coin/pull/50) | #49 | `qa/devnet-adversarial-and-vectors` | Test-only draft at `e053c8c`. It already contains #49 `a951b79` and rolls back through `rollback_together` and `rollback_together_with_store`. |
| | [#54](https://github.com/FluffyHorizon1/scs-coin/pull/54) | #49 | `qa/fuzz-pqc-decoders` | Test-only draft at `7c0119a`. It already contains #49 `a951b79`. It adds `fuzz/` (including `fuzz/deny.toml`) and `.github/workflows/fuzz.yml`, which stays out of this pull request's `ci.yml`. |

#49's branch already merged #41, #42, #45, #46, and #48. After those are on `main`, merge `main` into #49 before merging #49, so the pull request diff is the devnet work.

#53's workflow and #32's workflow both edit `.github/workflows/ci.yml`. After #32 is on `main`, merge `main` into #53 and keep #32's gitleaks and dependabot changes together with #53's `property tests` and `devnet smoke` jobs.

## PQC M2 drafts stacked on #53

These are drafts above this pull request. Merge them only after #53, bottom-up, and retarget each child to `main` once its parent has landed. #57 is not an open pull request.

| Order | PR | Base now | Head | Subject |
| --- | --- | --- | --- | --- |
| 18 | [#55](https://github.com/FluffyHorizon1/scs-coin/pull/55) | #53 | `cursor/pqc-m2-0a-block-body-162a` | Block bodies carrying shielded transactions |
| 19 | [#56](https://github.com/FluffyHorizon1/scs-coin/pull/56) | #55 | `cursor/pqc-m2-0b-genesis-id-162a` | Fixed shared devnet genesis |
| 20 | [#58](https://github.com/FluffyHorizon1/scs-coin/pull/58) | #56 | `cursor/pqc-m2-0c-chain-store-162a` | Persistent devnet chain store |
| 21 | [#59](https://github.com/FluffyHorizon1/scs-coin/pull/59) | #58 | `cursor/pqc-m2-1-p2p-162a` | Devnet peer transport, handshake, and peer table |
| 22 | [#60](https://github.com/FluffyHorizon1/scs-coin/pull/60) | #59 | `cursor/pqc-m2-2-ibd-162a` | Headers-first IBD and chain sync |

## Do not modify #50 or #54 from this plan

[#50](https://github.com/FluffyHorizon1/scs-coin/pull/50) (`qa/devnet-adversarial-and-vectors`, `e053c8c`) and [#54](https://github.com/FluffyHorizon1/scs-coin/pull/54) (`qa/fuzz-pqc-decoders`, `7c0119a`) are test-only drafts. Both already contain #49 `a951b79`. #50 rolls the chain and the ledger back through the public `rollback_together` and `rollback_together_with_store`. It does not call crate-private rollback methods, and `qa_gap_reorg_proof_escapes_rollback_together` is not on that branch. #54 adds `fuzz/deny.toml` and `.github/workflows/fuzz.yml`, separate from the pull-request `ci.yml` jobs. This plan does not modify those branches.

## What is not redundant

No open pull request in this range is fully subsumed by another. #49 contains the trees of #41, #42, #45, #46, and #48, and those pull requests stay open so that work reviews on its own diff. #53 does not subsume #32. #34 is already closed.
