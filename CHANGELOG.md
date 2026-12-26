# Changelog

All notable changes are documented here, following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.1] - 2026-12-26

No record changes.

### Changed

- gomount is v0.7.1 (was v0.7.0). CI calls BalrogsGate v0.8.0 (was v0.7.0).

## [0.4.0] - 2026-12-26

**Run every Windows case again.** Records were wrong or missing, and nothing said so:

- in any case: the sizes of alternate data streams, events with an empty value, ShimCache entries
  without a time, shortcuts with letters beyond ASCII, and every second file whose name differs from
  another one's only in a space or another character that becomes `_`; every string value of gore had
  a NUL character at its end;
- Windows 10: jump lists; Windows 7, 8, Server 2008 and XP: the names in shellbags;
- a domain controller's `ntds.dit` and the search index `Windows.edb`: numbers and GUIDs;
- a run over several disk images whose names become one that way: only the last one was read;
- a live run: the times that shortcuts and prefetch files have themselves were those of the collection.

Take gomount 0.7.0 with it. Event logs and other files that Windows has compressed came out of a disk
image empty before.

### Added

- **Fuzz tests for every parser**, 28 in all, and for what a live run reads: `go test -fuzz` makes up
  damaged artefacts by the million. The ones that did harm are kept in `testdata/fuzz`, and every
  `go test` reads them.
- **A file that breaks a parser fails alone.** The parsers share one process, so a crash in one of
  them took the rest of the run with it. It is counted as failed now and named under `failures`, and
  the other files are read. This is for what nobody has found yet; what was found is repaired.
- **The practices of the [OpenSSF](https://openssf.org/).** Its Scorecard runs every
  week and shows what it finds under *Security, Code scanning*. `SECURITY.md` says by
  when a report is answered, and GitHub's form for a private report is switched on. The
  scan reads a clone, because GitHub's archive of this repository leaves out `.github/`.

### Changed

- **A live run reads the volume as gomount reads a disk image**, with its package `ntfsfs`: files that
  Windows has compressed or packed come out whole, and so do those in very many pieces. A file that is
  damaged in part is collected, with zeros for that part.
- **A disk image or live volume that can only be read in part is parsed all the same**, and the run ends
  as partial (exit 3), with the image or `live` under `failures`. One damaged file used to cost the
  whole image, and in a live run only stderr told of it.
- goevtx keeps the events in front of the tear in a torn chunk; it used to drop them all.
- goprefetch gives a record for a file that is damaged or cut off, with what is still there, and says
  on stderr what is missing.
- The CSV files of a disk image or a live host are in a folder with its name, below that of the parser.
  Those of two images had the same paths, and the second image wrote over the first.
- gopinfo is v0.8.1 (was v0.7.1), and gomount v0.7.0 is new. CI calls BalrogsGate v0.7.0.

### Fixed

What was wrong or missing in the records:

- **One file could keep another from being read, by its name alone.** `a b.lnk` and `a_b.lnk` had one
  output folder, so the second counted as done. Of two disk images `a b.E01` and `a_b.E01` only the
  second was read, and the run ended with a config error. Each has a name of its own now, the same in a
  run over one image as over all.
- gomft: every alternate data stream had a `FileSize` of 64, and a file with an empty main stream that
  of its first alternate one. Both have their own size now. A time that was never set is empty; it was
  given as 2185-07-21.
- gojle: jump lists of Windows 10 (DestList version 3) with more than one entry failed. In lists with
  more than 15 entries, those numbered 10 to 15 had the `CreatedOn` of another one.
- gosbe: folders lost the first two letters of their names on Windows 7, 8 and Server 2008
  ("ogram Files"), had their short names on Windows XP ("DOCUME~1"), and none at all in other scripts
  than Latin.
- gole and gojle: letters beyond ASCII were lost from the name, paths and arguments of a shortcut
  (the last one of "Qualité"), and one with more than 32767 characters of arguments failed; hostile
  shortcuts use such lengths to hide what they run.
- goappcompat: an entry without a time had 1970-01-01T00:00:00Z; it is empty now. The last entry of a
  cache could be one that does not exist.
- goevtx: as soon as one named value of an event was empty, all of them came in a single `Data` as Go
  text. Each has its own `@Name` and `#text` again. Binary values are in hex.
- goese: numbers and GUIDs in tagged columns, as in `ntds.dit` and `Windows.edb`, were the first bytes
  of the row instead of the value, and a compressed text could change the value behind it. Two tables
  whose names make the same file name wrote over each other.
- gore: every string value ended with a NUL character.
- gore, gosbe, goamcache and goappcompat: names of keys and values with letters beyond ASCII are
  decoded; values of less than four bytes no longer have bytes that are not theirs; a list of strings
  without its end mark keeps the last one.
- goprefetch, gorb, gore, gosbe and goamcache: a time that was never set is empty. It came out as a
  year like 60056, or as 1601. No parser gives a time past the year 9999 any more: readers of RFC 3339
  refuse the whole record for it.
- gole and goprefetch in a live run: `SourceModified` and `SourceAccessed` were the time of the
  collection. They are those that the file has on the volume now.
- gowxt: a database with a `?`, `%` or `#` in its path was not found, without a word.
- An asset id that is longer than a file name may be, which an image can bring with it, made every
  output fail. It is cut at 200 characters.

What a hostile or damaged file could do:

- **End the whole run, or never let it end.** These did it, most of them with less than 100 KB, and are
  now refused, or read as far as they are sound:
  - gole: a shortcut whose link information points outside of itself.
  - gojle: a jump list that claims a stream of 4 GB, which was allocated.
  - gore, gosbe, goamcache, goappcompat and the lookup of the machine GUID: a hive with a value outside
    of the file, an index that lists itself, keys that lead back to themselves, or a transaction log
    with an entry of no length. goappcompat: a cache of 280 KB whose entries claim 1 GB of paths.
  - goevtx: a record of no length, one with four billion values, or binary XML nested without end.
  - goese: a row with an offset outside of itself, or a page that claims 65535 values.
  - gomft: a file record with an impossible compression unit or number of clusters.
  - goprefetch: compressed data that break off, a file of 8 bytes that claims 4 GB, or one of 100 bytes
    that claims four billion names.
  - gowxt: a database whose pages lead back to themselves, or with columns that are computed. Any
    SQLite file in the tree could do it, not only a timeline.
  - a live run: a folder or file of an impossible size, and a compressed file that is being written
    while it is read.
- **Lead a live run out of its work folder.** A volume that another system has written can have a folder
  named `..\..\Windows`, and the path for the files in it led there. It has `_` for what is special in
  it now, and the number of its record behind it. No collected file is written over by another.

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

[Unreleased]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/Get-Sybers/gowindowlicker/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Get-Sybers/gowindowlicker/releases/tag/v0.1.0
