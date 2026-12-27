# Changelog

All notable changes to unpackvet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The JSON report schema, finding codes, and exit codes are part of the
public contract: breaking changes to any of them require a major
version bump and an explicit entry here.

## [Unreleased]

## [0.1.1] — 2026-12-27

### Added

- `BIDI_SPOOF` check (`high`): entry names containing bidirectional
  text controls (U+202A–U+202E, U+2066–U+2069) — the RTLO trick
  that makes `photo<U+202E>gpj.exe` display with a fake extension.
  Direction marks U+200E/U+200F are not flagged; they are normal in
  RTL-language filenames.
- `CONTROL_CHARS` check (`high`): entry names containing control
  characters (e.g. ESC) — terminal-escape injection when listed, and
  an illegal/odd name after extraction. Names are still printed
  as-is in the human report (flagged, not sanitised); prefer
  `--json` in scripts.
- 1 new CLI test (20 total) covering both checks plus the
  U+200F no-false-positive case.
- Binary size re-measured on a Linux x86_64 release build, stripped:
  563,064 bytes (~550 KiB).

## [0.1.0] — 2026-12-26

First public release. Scope is deliberately narrow: pre-extraction
checking only — not an extractor, not antivirus, ZIP and uncompressed
TAR only (compressed TAR, RAR and 7z are reported as unsupported,
exit code 2).

### Added

- `unpackvet check <file> [--json] [--max-ratio N]` for ZIP and
  uncompressed TAR, read-only.
- Exit-code contract: `0` no high/critical findings, `1` blocked
  (high/critical finding present), `2` usage/parse error or
  unsupported format.
- JSON report: `tool`, `version`, `file`, `format`
  (`zip`/`tar`/`unsupported`/`unknown`), `entries`,
  `total_uncompressed`, `total_compressed`, `verdict`
  (`ok`/`warn`/`block`), and `findings[]` with `severity`
  (`info`/`warn`/`high`/`critical`), `code`, `entry`, `message`,
  `suggestion`, and optional `preview`.
- Checks: `PATH_TRAVERSAL`, `ABSOLUTE_PATH`, `SYMLINK`, `HARDLINK`,
  `BOMB_RATIO`, `LONG_PATH`, `UNSUPPORTED_FORMAT`, `ENCRYPTED`,
  `DOUBLE_EXTENSION`, `EXECUTABLE`, `NESTED_ARCHIVE`,
  `CASE_COLLISION`, `DUPLICATE_ENTRY`, `WINDOWS_RESERVED`,
  `ENCODING_LEGACY` (GBK filename decoding for ZIP names without a
  UTF-8 flag).
- English and Simplified Chinese READMEs, MIT license, contributing
  guide, agent usage skill (`SKILL.md`), MCP interface draft
  (`docs/mcp.md`, not yet implemented), offline Chinese demo page,
  sample archives in `examples/`, and CI.

### Notes

- ZIP checking reads only the central directory's declared values;
  CRCs are not verified and ok ≠ safe. See the Limitations section
  in the README.
- Binary size measured on the Linux x86_64 release build, stripped:
  562,432 bytes (~549 KiB).
