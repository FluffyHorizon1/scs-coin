# Supply-chain controls

**Private testnet and local development only.** This note records which controls CI enforces today. It does not change repository settings, branch protection, secrets, visibility, tags, or releases. Those stay with Finnian.

## In force

CI (`.github/workflows/ci.yml`) runs on pull requests and on pushes to `main`.

| Control | What it enforces |
|---|---|
| `rustfmt` | `cargo fmt --all -- --check` |
| `clippy` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `test` | `cargo test --workspace` |
| `cargo deny check` | Licence allow-list, bans, crate sources, yanked crates, and the RustSec advisory database. The advisory ignore list in `deny.toml` is empty. |
| gitleaks | Secret scan of the full git history on pull requests and on pushes to `main`, using gitleaks 8.30.1. The binary is the upstream release archive, and CI checks it against the sha256 published with that release before running it. The version and the sha256 are bumped by hand. Dependabot does not update them. The job is not given a token. |
| Action pins | Every action under `.github/workflows` is pinned to a full commit SHA. The version tag is a trailing comment. `actions/checkout` is v5.1.0 (Node 24). |
| Dependabot | `.github/dependabot.yml` opens weekly update pull requests for `github-actions` and for Cargo. GitHub Actions updates are one group. Cargo minor and patch updates are one group. Each ecosystem is limited to five open pull requests. Dependabot does not merge them, and it does not bump the hand-pinned gitleaks version or sha256. |
| Runners | Each job runs on `ubuntu-24.04` and has a `timeout-minutes` limit. |

`cargo deny check` must keep failing on **RUSTSEC-2026-0387** (`crypto-bigint` before 0.7.6) and **RUSTSEC-2026-0620** (`curve25519-dalek` 4.x on x86_64, patched in `>= 5.1.0`). Those identifiers are not in `deny.toml`'s `ignore` list, and they must not be added. The workspace does not link the `monero-oxide` 0.1.0 line that pulls both.

The gitleaks config is `.gitleaks.toml`. It sets `minVersion` to 8.30.1 and extends the default rules. Allowlists are `[[allowlists]]` entries, not a single `[allowlist]` table. A finding is skipped only when the whole captured secret equals one of two fixtures: `TESTNET-PLACEHOLDER-NOT-A-KEY!!!`, or the eight-character marker `FAKEKEY!`. Those strings are not secrets. The patterns are anchored, so a real secret that merely contains one of them still fails the scan. The allowlist does not ignore a path. A second exception, approved by Finnian on 10 December 2026, applies to the `generic-api-key` rule only: in `Cargo.lock`, a match that is exactly two quoted lowercase dependency names is skipped. That rule read the crate name `libcrux-secrets` as a key. Every other rule and every other match in `Cargo.lock` is still scanned. The job does not upload a SARIF artifact and does not comment on the pull request. It fails the check when gitleaks reports a leak.

No signing key, token, or licence secret is used. CI installs the gitleaks binary itself and does not pass `GITHUB_TOKEN` into the scan.

## Planned, not in force

These are not configured, and this change does not turn them on.

- **Required signed commits.** Needs a signing-key setup and a repository setting. That is Finnian's decision.
- **Branch protection with required checks.** Pending Finnian. The checks above are the ones that would be required. They are not required by a ruleset today.
- **A reproducible-build check before any testnet binaries ship.** No testnet binary is published from this repository. The check has to exist before one is.
