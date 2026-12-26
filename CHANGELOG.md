# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.3] - 2026-12-26

### Changed

- gopinfo is v0.7.1 (was v0.3.0). Nothing gowindowlicker uses of it changed.
- CI calls BalrogsGate v0.5.0, which holds this repository to BalrogsGate's latest release.
  Dependabot takes that release the next day, and the modules of Get-Sybers without its
  seven days of waiting.

## [0.3.2] - 2026-12-26

### Added

- **MIT licence.** `LICENSE` (MIT, Copyright (c) 2026 Get-Sybers), the same text as gopinfo's and
  gomount's. BalrogsGate's lint tier requires the file.

### Changed

- **CI is a caller of BalrogsGate.** `.github/workflows/ci.yml` calls BalrogsGate's reusable
  workflows at a pinned release: the lint and docs tiers, the Go gate (structure, gofmt, vet, tidy,
  golangci-lint, build and test on two platforms, a build for `windows/amd64`, the `go generate` check, govulncheck),
  the verdict behind `all_green`. `make conform` stays as the gate on a developer's
  machine. The configuration the lint and docs tiers read is new under `.github/`.
- **A weekly "Update pins" workflow.** `.github/workflows/update.yml` calls BalrogsGate's update
  workflow every Monday: the hook revisions in `.github/.pre-commit-config.yaml` move to the newest
  release at least seven days old and the `go` directive to the newest Go, in one signed pull
  request that the gate then judges.
- Raised: `modernc.org/sqlite` 1.64.0 (was 1.60.1), `golang.org/x/sys` 0.51.0 (0.49.0) and
  `github.com/richardlehane/mscfb` 1.0.10 (1.0.9).
- **A release is made from this file.** A version section here, once every check has passed on
  `main`, is tagged and released by BalrogsGate's release workflow, as in gomount, gopinfo and
  godaemonhunter. The sections for 0.3.0 and 0.3.1 are cut to match their tags.

### Fixed

- The `input` mount is no longer declared `required`. The flattened lane binds a
  loose event-log host at `/input/<host>` (so its one flat file is named for the
  host) and a live run reads the raw NTFS volume with no `/input` at all, so an
  orchestrator that enforces required mounts (godfir_run's argv gate) rejected
  those runs — the mount was only ever required at the literal `/input`. Now
  optional, matching godaemonhunter; only `/output` stays required. No behaviour
  change — the tool never enforced the flag itself.
- **`scripts/go-conform.sh` could skip the `go generate` drift check.** It tested for a directive
  with a pipe that ended in `grep -q`, which under `pipefail` is a race: a module with a directive
  could be taken for one without. The files are listed first now and the list is tested.
  `scripts/structlint.sh` reads `go.mod`'s JSON from a here-string for the same reason. shellcheck
  0.12 reports both, and the weekly pin raise brings that version.

### Security

- **The `go` directive is 1.27.5.** Go 1.27.1's standard library carries seven vulnerabilities that
  this module reaches, in `net/http`, its HTTP/2 code and `encoding/json` (GO-2026-6603,
  GO-2026-6611, GO-2026-6613, GO-2026-6617, GO-2026-6859, GO-2026-7038 and GO-2026-7052). Go 1.27.5
  has every fix. The vulnerability job that was here ran on the newest Go whatever `go.mod` named,
  so it never saw this. BalrogsGate's Go gate checks with the Go that `go.mod` names.

## [0.3.1] - 2026-10-20

### Changed

- **Flat lane output — one record file per (sub-tool, evidence asset).** The
  sweep, the single-sub-tool image/live runs and the plain batch run now write
  `<OUT_DIR>/<subtool>/<asset-id>.jsonl` instead of the runtime's
  `<subtool>/<image>/<item>/<subtool>.jsonl` tree: no per-artefact directory and
  no duplicated `<subtool>.jsonl` leaf. The asset id is the strongest gomount
  stage-manifest identifier (`disk_serial` → `volume_guid` → `image_sha256`),
  falling back to the image item name (loose/live: the host dir name); the
  per-artefact source path is each row's `Origin.Path`, so the collapse loses no
  provenance. Two acquisitions of one disk share an asset id and **merge by
  appending** within a run (byakugan's row-level spindle guid dedupes at load);
  a whole re-run rebuilds. gopinfo is unchanged — it still writes its per-item
  tree into a private temp dir, which the engine merges (`flatten.go`,
  `origin.AssetID`).

## [0.3.0] - 2026-10-19

### Added

- Evidence-asset identity on every JSONL row (the frozen gopinfo↔gomount Origin
  field contract). Each of the twelve parsers now stamps an `Origin` —
  `Image`/`Volume`/`FSUUID`/`Label`/`Path` plus the asset keys `ImageSHA256`,
  `DiskSerial`, `DiskID`, `VolumeGUID`, `PartGUID`, `PartOffset` (all omitempty)
  — joined from the gomount stage manifest, and a `Host.MachineID` (`host.id`)
  read as the MachineGuid from the staged SOFTWARE hive
  (`HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid`). The wiring is the new
  gopinfo v0.3.0 `framework` Tool.Stamp hook, shared by every parser through the
  new `origin` package; goese stamps each per-table row and its index. Rows with
  no provenance (a loose tree, a live collection with no manifest, an argv debug
  pass) are unchanged, and CSV output — flat by format — does not carry the block.
- `GOWINDOWLICKER_IMAGE_HASH` (default on): opt out of the container `image_sha256`
  hash for a very large image where the extra full-container read is not worth it.
- The conformance gate of the get-sybers standard (DX_DFIR
  `docs/reference/build-and-test.md`): `make conform` (gofmt, vet, build,
  shuffled tests with coverage, `go mod tidy -diff`, a Windows cross-compile,
  a `go:generate` drift check and `scripts/structlint.sh`), `make lint`
  (golangci-lint v2, `.golangci.yml`) and `make vuln` (govulncheck), run by the
  `CI` workflow on pull requests and `main` — on amd64 and arm64 — with
  `all_green` as the one required status check.
- Repository hygiene: `.editorconfig`, `.gitattributes`, `.shellcheckrc`,
  Dependabot (actions and Go modules, weekly, grouped), `CODEOWNERS`, a
  security policy and a pull-request template.

### Changed

- gopinfo raised to v0.3.0 (the Origin asset fields, the manifest-key reader and
  the `framework` stamp hook). A disk-image run now materialises WITH
  `gomount materialise --manifest --hash` (and always stages the SOFTWARE hive),
  so the manifest the Origin join reads is written and the host MachineGuid is
  available; run against gomount v0.4.0.

### Fixed

- The findings the new lint gate surfaced, none of which changes behaviour:
  the tar readers no longer test for the deprecated `tar.TypeRegA` (the Go
  reader has normalised it to `TypeReg` since 1.11); `errors.Is` for the
  `io.EOF` and `ErrUnsupported` comparisons; the summary, contract and live
  closer writes explicitly discarded; import grouping on eight files; a test
  fixture built with `slices.Concat`; a comment on the sqlite driver import
  and a spelling.

## [0.2.1] - 2026-10-03

The last release before this changelog was started; see the git history for
this and the earlier tags.

## [0.2.0] - 2026-10-03

## [0.1.0] - 2026-09-28

[Unreleased]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.3.3...HEAD
[0.3.3]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Get-Sybers/gowindowlicker/releases/tag/v0.1.0
