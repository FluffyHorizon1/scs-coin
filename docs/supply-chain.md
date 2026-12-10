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
| gitleaks | Secret scan of pull-request commits and of pushes to `main`, using the default gitleaks rules. |
| Action pins | Every action under `.github/workflows` is pinned to a full commit SHA. The version tag is a trailing comment. |

`cargo deny check` must keep failing on **RUSTSEC-2026-0387** (`crypto-bigint` before 0.7.6) and **RUSTSEC-2026-0620** (`curve25519-dalek` 4.x on x86_64, patched in `>= 5.1.0`). Those identifiers are not in `deny.toml`'s `ignore` list, and they must not be added. The workspace does not link the `monero-oxide` 0.1.0 line that pulls both.

The gitleaks config is `.gitleaks.toml`. It extends the default rules. The only extra allowlist is the captured-secret text of clearly fake fixtures: the testnet placeholder treasury key `TESTNET-PLACEHOLDER-NOT-A-KEY!!!`, and the `FAKEKEY!` prefix used to build other testnet placeholders. Those strings are not secrets. The allowlist does not ignore a path, so a real secret in the same file still fails the job. A second exception, approved by Finnian on 10 December 2026, applies to the `generic-api-key` rule only: in `Cargo.lock`, a match that is exactly two quoted lowercase dependency names is skipped. That rule read the crate name `libcrux-secrets` as a key. Every other rule and every other match in `Cargo.lock` is still scanned. The job does not upload a SARIF artifact and does not comment on the pull request. It fails the check when gitleaks reports a leak.

No signing key, token, or licence secret was added for this job. The repository owner is a personal account, which is the case where `gitleaks-action` does not require `GITLEAKS_LICENSE`.

## Planned, not in force

These are not configured, and this change does not turn them on.

- **Required signed commits.** Needs a signing-key setup and a repository setting. That is Finnian's decision.
- **Branch protection with required checks.** Pending Finnian. The checks above are the ones that would be required. They are not required by a ruleset today.
- **A reproducible-build check before any testnet binaries ship.** No testnet binary is published from this repository. The check has to exist before one is.
