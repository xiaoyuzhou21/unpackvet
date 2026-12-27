# Changelog

All notable changes to unpackvet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The JSON report schema, finding codes, and exit codes are part of the
public contract: breaking changes to any of them require a major
version bump and an explicit entry here.

## [Unreleased]

## [0.1.2] — 2026-12-28

### Added

- Bilingual interface: `--lang zh|en` (explicit, any position,
  including `--help` and errors) wins; without it the locale decides
  (`LC_ALL` > `LC_MESSAGES` > `LANG`, first non-empty value;
  containing `zh` means Chinese, otherwise English). Help, the human
  report, all finding messages/suggestions and all errors are fully
  bilingual. Previously the interface was Chinese-only; Chinese-locale
  users still get Chinese by default.
- Demo page: Chinese by default with an English toggle (static text,
  findings, verdict and errors all switch; the last report
  re-renders in the new language).
- Release notes are now bilingual, Chinese first, generated from a
  bilingual workflow template; existing release notes updated too.
  Repository description was already bilingual, Chinese first.

### Changed

- Chinese severity/verdict terms unified with the vet family:
  警告 (warn) / 高 (high) / 严重 (critical), verdicts 通过 / 警告 /
  未通过, 修复建议 for suggestions (previously 注意/危险/严重危险/怎么办).
  The ok ≠ 安全 / "ok does not mean safe" wording is kept in both
  languages.
- JSON field names and machine values (`severity`, `code`,
  `verdict`, exit codes) are unchanged and stay English; JSON
  `message`/`suggestion` values now follow the selected language
  (previously always Chinese).
- Language tests added (help/report/errors in zh and en, locale
  precedence, JSON keys unchanged): 24 CLI tests + 3 unit tests.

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
