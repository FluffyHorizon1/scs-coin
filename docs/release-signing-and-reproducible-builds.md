# Release signing and reproducible builds

**Plan only. Nothing in this document is in force.** Private testnet and local development only. No release, no tag, and no signing key exists. This document does not create a release, a tag, or a key, and it does not change repository settings, branch protection, or secrets. Every step that needs a key or a repository setting is Finnian's.

## Commit signing

Humans sign commits with SSH. The Git format is `ssh` (`gpg.format = ssh`). The signing key is an SSH key, and that same key is registered on the person's GitHub account as a signing key. `commit.gpgsign` is each person's own Git config.

A bot that commits has its own SSH signing key, registered as a signing key on the bot's GitHub account. The bot's key is separate from any person's key.

Making signed commits mandatory is a repository setting: a ruleset or a branch-protection rule on this repository. That setting stays off until Finnian turns it on. The keys above have to exist first. With the setting on, GitHub rejects an unsigned commit, including one from automation that has no signing key yet.

## Release artefacts

No binary is published from this repository. When a testnet artefact is published, the release contains:

| File | Role |
|---|---|
| Built artefacts | The testnet binaries for that tag. |
| `SHA256SUMS` | SHA-256 of each file in the release, one line per file. |
| A signature over `SHA256SUMS` | A minisign signature (`SHA256SUMS.minisig`), a Sigstore bundle, or both. Finnian chooses and holds the minisign key or the Sigstore identity. |
| A CycloneDX SBOM | The locked dependency tree. The SBOM file is listed in `SHA256SUMS`, so the signature covers it. |

The SBOM is generated from `Cargo.lock` when a release is cut, with a CycloneDX tool pinned to a locked version (`cargo-cyclonedx`, or another CycloneDX generator Finnian accepts). CI does not generate one today.

minisign: Finnian keeps the secret key offline. The public key is committed when he creates the pair.

Sigstore: a keyless signature over `SHA256SUMS`. The signing identity, and the Fulcio and Rekor policy, are Finnian's.

## Reproducible build check

Two independent builds of the same commit have to produce the same hashes before a testnet binary is published. The check is not a CI job yet, because nothing is shipped.

Each build:

- starts from a clean directory
- installs the exact toolchain committed for that revision (`rust-toolchain.toml`), as that release rather than a floating `stable` channel
- runs `cargo build --locked --release` for the target triple recorded with the artefact
- sets `SOURCE_DATE_EPOCH` to the commit's committer timestamp (`git log -1 --format=%ct`)
- sets `CARGO_INCREMENTAL=0`
- passes one shared `--remap-path-prefix`, so the absolute build path is not part of the binary

The check compares the two hashes. A difference fails the check.

## Ledger app

This repository has no Ledger app. When one is added, it is built in Ledger's own container, `ghcr.io/ledgerhq/ledger-app-builder/ledger-app-builder`, the full image Ledger publishes for Rust device apps. The workflow pins that image by digest. The digest is chosen when the app exists.

The reproducible check inside that image is the same shape: two builds, `--locked`, `SOURCE_DATE_EPOCH`, and a hash comparison. A device-install signature is Ledger's own signing step, separate from the minisign or Sigstore signature over `SHA256SUMS`, and it is Finnian's as well.

## Left with Finnian

- SSH signing keys for people and for bots, and registering those keys on GitHub.
- The repository setting that requires signed commits.
- The minisign key pair or the Sigstore identity, and which of the two signs the first release.
- The first tag, the first release, and the toolchain and image digest recorded for it.
