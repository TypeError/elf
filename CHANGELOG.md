# Changelog

Notable user-facing changes to elf are documented here.

## 1.2.3 (unreleased)

### Added

- `elf leaderboard --url URL` and `get_private_leaderboard(url=...)` accept official HTML and JSON private leaderboard links. Elf extracts the year, board ID, and optional read-only view key.
- GitHub Actions examples show how to export multiple boards with independent secrets and how to use an existing session cookie.

### Fixed

- The documentation version badge now uses the package version in the checkout. Production documentation builds from the release commit after a successful stable PyPI publication.

### Security

- Leaderboard requests send one credential to the official JSON endpoint. Redirects, malformed share links, and conflicting keys fail without retrying with another credential.
- HTTP diagnostics omit keyed leaderboard URLs. Cached payloads and exports redact credential fields and keys embedded in links. Equivalent URL and numeric requests reuse the existing 15-minute cache for the same event, board, and credential.

## 1.2.2

### Added

- Five optional functions in `elf.helpers` cover common puzzle operations: `ints`, `neighbors4`, `neighbors8`, `manhattan`, and `md5`.
- The Python puzzle cookbook includes runnable examples for parsing, grids, search, timing, and debugging.

### Changed

- `elf new` generates four interactive cells. Start offline with an inline example, set the expected answer for each part, and run only the selected part. Submission requires uncommenting the matching block. Rerun Setup and the selected part after changing the input, part, or account.
- Concurrent reads for the same input share one fetch. Cache hits preserve the original line endings. Reading a private leaderboard validates its model once.

### Fixed

- Incomplete input responses, explicit HTML error pages, and invalid UTF-8 are rejected before writing to the input cache.
- Submission POSTs stop on redirects and respect HTTP 429 retry deadlines. Guess history retains numeric-looking text answers and selects current account caches ahead of stale legacy copies.

### Security

- A leaderboard view key authorizes its request independently of the session cookie. View-key caches start fresh on upgrade, and HTTP status errors omit URLs carrying share keys.

### Upgrade

For a uv tool installation, run `uv tool upgrade elf`. For a pip installation, run `python -m pip install --upgrade elf`. Python 3.11+ remains supported. Existing solution files and session-scoped caches require no migration.

## 1.2.1

### Fixed

- A wrong-level reply no longer blocks a valid Part 2 retry. Elf ignores ambiguous completion entries from older guess caches.
- Newly generated puzzle files require a fresh opt-in for each submission and a recomputed answer after an Advent of Code session change.
- Cache locks now use operating-system locking to prevent a waiting process from deleting another process’s lock.
- `elf open` reports browser launch failures and prints the URL for manual use.

### Changed

- Streamlined the interactive puzzle template and documented the Positron workflow.
- Expanded the getting-started guide, CLI workflows, and Python API reference at [typeerror.com/elf](https://typeerror.com/elf/). The repository moves to [typeerror/elf](https://github.com/typeerror/elf).
- Refreshed locked dependencies and updated the Quarto version used by docs CI.

## 1.2.0 — 2026-11-15

### Added

- Calendar-aware defaults for archived, active, and reduced-length Advent of Code events.
- Persistent private-leaderboard caching with the required 15-minute refresh interval.
- `elf doctor` for offline configuration, version, clock, and cache diagnostics.
- `elf new YEAR DAY` for safe creation of interactive Python puzzle files with `# %%` cells.
- First-star leaderboard timestamps and deterministic one-row-per-member CSV exports.
- Account-scoped input and submission caches, atomic writes, private permissions, and safe legacy-cache migration.
- Cross-process protection for leaderboard refreshes, guess history, and answer submission.
- Exact server-provided submission cooldown deadlines, exposed as `SubmissionResult.retry_at`.
- Ruff, mypy, network-blocked tests, and Linux, macOS, and Windows CI coverage.

### Changed

- Default commands select the latest relevant puzzle outside December while explicit year and day arguments remain authoritative.
- Internally created HTTP clients now have explicit ownership and are closed reliably; injected clients remain caller-owned.
- JSON and user-provided text are emitted without Rich markup interpretation.
- Existing four-column guess histories are upgraded safely on their next write.

### Fixed

- Cache sharing between different Advent of Code accounts.
- Partial cache files and lost rows during interrupted or concurrent writes.
- Duplicate concurrent submissions and submissions to a locally known completed part.
- Authentication-page handling, malformed cache handling, historical calendar parsing, and several HTTP error messages.
- Windows startup failures on systems without an operating-system timezone database.

### Compatibility

- The documented top-level Python API remains compatible.
- Existing inputs and guess histories are preserved; legacy files remain available for manual recovery.
- `SubmissionResult.retry_at` is an additive optional field and is `None` outside cooldown responses.
