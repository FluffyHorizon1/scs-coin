# Supply-chain controls

**Private testnet and local development only.** This note records which controls CI enforces today. It does not change repository settings, branch protection, secrets, visibility, tags, or releases. Those stay with Finnian.

## In force

CI (`.github/workflows/ci.yml`) runs on pull requests and on pushes to `main`.

| Control | What it enforces |
|---|---|
| `rustfmt` | `cargo fmt --all -- --check` |
| `clippy` | `cargo clippy --workspace --all-targets -- -D warnings` |
| `test` | `cargo test --workspace` on `ubuntu-latest` and `windows-latest` |
| MSRV | `cargo check --workspace --all-targets --locked` on the `rust-version` in the workspace `Cargo.toml` (Rust 1.88.0). `rust-toolchain.toml` stays on the developer toolchain, Rust 1.100.1. |
| `cargo deny check` | Licence allow-list, bans, crate sources, yanked crates, and the RustSec advisory database. The advisory ignore list in `deny.toml` is empty. |
| `cargo audit` | The RustSec advisory database, via cargo-audit 0.23.0. There is no `audit.toml` and the job passes no `--ignore`. |
| gitleaks | Secret scan of pull-request commits and of pushes to `main`, using the default gitleaks rules. |
| Action pins | Every action under `.github/workflows` is pinned to a full commit SHA. The version tag is a trailing comment. cargo-audit is pinned to 0.23.0 and installed by a SHA-pinned action whose manifest carries that release's checksum. |

`cargo deny check` and `cargo audit` must keep failing on **RUSTSEC-2026-0387** (`crypto-bigint` before 0.7.6) and **RUSTSEC-2026-0620** (`curve25519-dalek` 4.x on x86_64, patched in `>= 5.1.0`). Those identifiers are not in `deny.toml`'s `ignore` list, `cargo audit` is not passed `--ignore`, and there is no `audit.toml`. The workspace does not link the `monero-oxide` 0.1.0 line that pulls both, and `curve25519-dalek` is 5.1.0, so both commands succeed on the current lockfile. The jobs are green because the affected crates are absent. A dependency that pulls either advisory fails both jobs.

The gitleaks config is `.gitleaks.toml`. It extends the default rules. The only extra allowlist is the captured-secret text of clearly fake fixtures: the testnet placeholder treasury key `TESTNET-PLACEHOLDER-NOT-A-KEY!!!`, and the `FAKEKEY!` prefix used to build other testnet placeholders. Those strings are not secrets. The allowlist does not ignore a path, so a real secret in the same file still fails the job. The job does not upload a SARIF artifact and does not comment on the pull request. It fails the check when gitleaks reports a leak.

No signing key, token, or licence secret was added for this job. The repository owner is a personal account, which is the case where `gitleaks-action` does not require `GITLEAKS_LICENSE`.

## Planned, not in force

These are not configured, and this change does not turn them on. The plan for signed commits, release artefacts, the reproducible-build check, and a later Ledger app is [release-signing-and-reproducible-builds.md](release-signing-and-reproducible-builds.md). No release, tag, or key exists. Every step in that plan that needs a key or a repository setting is Finnian's.

- **Required signed commits.** SSH signing for humans and for bots. Enforcing it is a repository setting. That is Finnian's decision.
- **Branch protection with required checks.** Pending Finnian. The checks above are the ones that would be required. They are not required by a ruleset today. `.github/CODEOWNERS` names `@FluffyHorizon1` for the repository and, explicitly, for `crates/scs-crypto`, `crates/scs-emission`, `.github`, and `docs/adr`. There is no separate consensus crate. Requiring a code-owner review is part of the same branch-protection decision.
- **A reproducible-build check before any testnet binaries ship.** No testnet binary is published from this repository. The check has to exist before one is. It is two independent `--locked` builds on a pinned toolchain with `SOURCE_DATE_EPOCH`, compared by hash.

## Also recorded

These files are in the repository. They are not CI jobs, and adding them does not change repository settings.

- **Dependabot.** `.github/dependabot.yml` requests weekly updates for Cargo and for GitHub Actions. Minor and patch updates are grouped. `curve25519-dalek`, `curve25519-dalek-*`, `monero-*`, and any crate whose name contains `bulletproofs` or `clsag` are outside the Cargo group, so each of those updates is its own pull request. Major updates are outside the groups as well.
- **CODEOWNERS.** The owners in the planned branch-protection item above. The file is present. It is not enforced until Finnian requires code-owner reviews.
