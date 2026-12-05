# Changelog

Notable user-visible changes are recorded here. The project follows semantic
versioning for release tags.

## Unreleased

### Changed

- Faster again with every core busy. On an M2 Max at twelve threads,
  VerusHash 2.3 goes from 33.0 to 34.3 MH/s and VerusHash 2.2 from 34.8 to
  37.9 MH/s. See [`docs/ENGINEERING.md`](docs/ENGINEERING.md).
- The miner and `vh22-bench` default to 48 lanes, down from 96. With a few
  threads, 96 lanes is slightly faster.

## 1.3.0 — 2026-12-04

### Changed

- Faster hashing engine. On an M2 Max, VerusHash 2.3 now runs faster than
  VerusHash 2.2 did in 1.2.0: 3.76 against 3.41 MH/s on one thread and 32.0
  against 30.9 MH/s on twelve. VerusHash 2.2 itself gains 11% to 23%. See
  [`docs/ENGINEERING.md`](docs/ENGINEERING.md) for the conditions.
- The miner defaults to 96 lanes, up from 64, and the lane control steps
  through 8, 16, 32, 48, 64, 96 and 128.
- `vh22-bench` defaults to 96 lanes and its lane sweep runs to 128.

## 1.2.0 — 2026-12-04

### Added

- VerusHash 2.3. A job whose solution version is 9 or higher is hashed as 2.3,
  matching [monkins1010/ccminer `Verus2.3`](https://github.com/monkins1010/ccminer/tree/Verus2.3).
  The dashboard shows the version in use.
- `vh22-bench --hash 2.3`.

### Fixed

- VerusHash 2.2 gave a wrong hash when a step's two key slots were the same
  vector in case 3 (even side) or case 4, about 2 hashes in 1,000. The engine
  now keeps the slot's old value, as the VerusCoin reference and current
  ccminer do.

## 1.1.2 — 2026-08-07

### Changed

- Homebrew now installs a prebuilt binary cask, avoiding local compiler and
  Xcode Command Line Tools requirements.
- The ticker data is discovered beside the executable, allowing packaged
  installs to use the full ticker without a launcher wrapper.
- The documented install command launches only after Homebrew succeeds, which
  avoids a misleading `command not found` message after an interrupted install.

## 1.1.1 — 2026-08-07

### Changed

- Added prominent beta, no-warranty, heat, and sustained-load notices to the
  documentation and future release archives.

## 1.1.0 — 2026-08-07

### Added

- One-screen `?` help for all dashboard controls.
- Homebrew installation through `aelder/tap/vh22-top`, including the full
  ticker data.
- Optional terminal animation support through `VH22_FILM` or
  `~/.config/vh22/film`.
- User-selectable 100 ms, 300 ms, and frozen graph refresh modes.

### Changed

- The dashboard automatically reduces its repaint rate while mining to leave
  more CPU time for hashing; keyboard input still repaints immediately.
- Release and source-install documentation now matches the published archive
  names and repository layout.

## 1.0.0 — 2026-07-25

Initial public release.

### Added

- Native Apple silicon VerusHash 2.2 engine.
- Dependency-free Verus PBaaS stratum client.
- `vh22-top` terminal dashboard with per-core load, hashrate history, pool
  status, and accepted/stale/rejected share counts.
- Persistent payout identity and pool configuration stored with mode `0600`.
- Bounded connection phases and automatic reconnect with exponential backoff.
- Differential, independent cross-check, mock-pool, and disassembly-audit
  release gates on Apple silicon CI.
- Tagged macOS ARM64 release archives with SHA-256 checksum files.
