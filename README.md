**🌐 语言 / Language：[简体中文](README.zh-CN.md) · English** · 中文界面：`unpackvet --lang zh --help`（默认跟随 locale，中文 locale 自动中文）

# unpackvet

> Vet an archive **before** you extract it.
>
> 解压之前，先给压缩包做一次体检：只读检查 ZIP / TAR / `.tar.gz` 的路径穿越、链接逃逸、解压炸弹、双扩展名伪装与 GBK 中文乱码，**ok ≠ 安全**。完整中文说明见 [README.zh-CN.md](README.zh-CN.md)。

[![CI](https://img.shields.io/github/actions/workflow/status/xiaoyuzhou21/unpackvet/ci.yml?branch=main&label=CI)](https://github.com/xiaoyuzhou21/unpackvet/actions)
[![Release](https://img.shields.io/github/v/release/xiaoyuzhou21/unpackvet)](https://github.com/xiaoyuzhou21/unpackvet/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![xiaoyuzhou21/unpackvet MCP server](https://glama.ai/mcp/servers/xiaoyuzhou21/unpackvet/badges/score.svg)](https://glama.ai/mcp/servers/xiaoyuzhou21/unpackvet)

**~699 KiB · read-only · ZIP + TAR + `.tar.gz`/`.tgz` + single-file gzip · JSON + exit codes for agents/CI.** Install: grab a [release binary](https://github.com/xiaoyuzhou21/unpackvet/releases) (Linux/macOS/Windows), or `git clone https://github.com/xiaoyuzhou21/unpackvet && cd unpackvet && cargo build --release --locked`

`unpackvet` is a small, read-only pre-extraction checker for ZIP, TAR
(uncompressed and `.tar.gz`/`.tgz`) and single-file gzip archives.
A `.tar.gz` is stream-decompressed in memory only (never written to
disk) and its entries get the full TAR checks; single-file gzip is
verified as a whole stream, then vetted at the outer layer only.
It inspects entry names, links, sizes and structure, and reports the
things that tend
to bite *after* extraction: path traversal (Zip-Slip), escaping
symlinks/hardlinks, write-through-link entries, device/FIFO special
files, setuid/setgid bits, decompression-bomb ratios, nested archives,
double-extension disguises, case collisions, Windows reserved names,
and ZIP filenames without a UTF-8 flag that are probably legacy-encoded
(GBK/Big5/Shift_JIS/EUC-KR), with a decoded preview.

It is built to be used as a gate: a human runs it before extracting a
download, and an AI agent or CI job runs it with `--json` and obeys the
exit code before any extraction step.

## Desktop app (no command line, direct install)

Drag a ZIP/TAR/gzip archive in for a read-only pre-extraction check: path traversal, link escapes, zip bombs, double-extension disguises, legacy-encoding filename mojibake. Never extracts, never modifies the file.

**[⬇️ Download the desktop app (v0.2.0, same Release as the CLI)](https://github.com/xiaoyuzhou21/unpackvet/releases/tag/v0.2.0)**: macOS `.dmg` / Windows `setup.exe` / Linux `.deb` (plus a portable AppImage) — double-click to install, no tar.gz unpacking. Unsigned build (no certificate bought): macOS right-click → Open on first launch; Windows SmartScreen → More info → Run anyway. Intel Mac not covered yet. See [app/README.md](app/README.md) (Chinese).

## Install (one line / let your AI do it / manual)

macOS / Linux, one line (detects OS/arch, verifies SHA256, installs to `~/.local/bin`, no sudo):

```sh
curl -fsSL https://raw.githubusercontent.com/xiaoyuzhou21/unpackvet/main/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/xiaoyuzhou21/unpackvet/main/install.ps1 | iex
```

> Wary of `curl | sh`? Fair. The script is short — read [install.sh](install.sh) first, or grab the package for your OS from [Releases](https://github.com/xiaoyuzhou21/unpackvet/releases) and check it against `SHA256SUMS.txt`. Verify with `unpackvet --version`.

**Let your AI install it** — paste this one sentence to your AI agent:

> Please install unpackvet for me: download the build for my OS from the latest Release at https://github.com/xiaoyuzhou21/unpackvet, verify its SHA256, put it on my PATH, run `unpackvet --version` to verify, then tell me how to use it (in one line: inspect an archive before extracting it: `unpackvet <file.zip>`).

## What unpackvet is — and is not

unpackvet replaces exactly one slice of the archive workflow: the
**pre-extraction check**. To be explicit:

- ❌ **Not an extractor.** unpackvet never extracts to disk, writes,
  or modifies archive contents (`.tar.gz`/gzip is stream-decompressed
  in memory only, for the check). Extraction stays with your usual tool.
- ❌ **Not antivirus.** It does not scan file contents for malware and
  makes no claim that an archive is "safe" — only that its structure did
  or did not trip the checks below. **ok ≠ safe.**
- ❌ **ZIP, TAR (uncompressed and `.tar.gz`/`.tgz`) and single-file
  gzip only.** `.tar.gz`/`.tgz` is stream-decompressed in memory
  (never to disk, no files written), each gzip member's
  CRC32/ISIZE/FHCRC is verified, and entries get the full TAR
  checks; trailing garbage or a glued-on second archive is refused
  (exit code `2`). bzip2/xz/zstd-compressed TAR, RAR and 7z are
  **not** supported; they are reported as `UNSUPPORTED_FORMAT`
  with exit code `2`, never silently passed. Single-file gzip is
  verified as a whole stream (CRC/ISIZE, measured decompressed
  size), then vetted at the outer layer only (original name and
  size); inner contents are not checked.
- ❌ **Not affiliated with WinRAR or 7-Zip**, or with any other archiver.

## Status

v0.2.0 — SARIF 2.1.0 output (`--sarif`, for GitHub code scanning),
policy presets (`--policy default|strict-ci|windows|linux|agent|release`,
bundling gate threshold, ratio ceiling and per-code severity
adjustments; MCP `check_archive` gains the matching `policy`), and a
GitHub Action entry point (`uses: xiaoyuzhou21/unpackvet@v0.2.0`).
v0.1.8 added full `.tar.gz`/`.tgz` vetting (in-memory streaming
decompression, never to disk; per-member CRC32/ISIZE/FHCRC
verification; trailing garbage / glued second archive refused;
4 GiB decompressed-stream safety cap); single-file gzip now
whole-stream verified with a measured decompressed size (a forged
ISIZE is now a parse error, exit `2`), still outer layer only;
JSON gains `status`/`coverage`/`fail_on`, and `ENCODING_LEGACY`
gains an auditable `encoding` field; new
`--fail-on info|warn|high|critical` (default `high`; MCP
`check_archive` gains the matching optional `fail_on`); the human
report escapes control/bidi-control characters. Legacy
filename-encoding guess (GBK/Big5/Shift_JIS/EUC-KR),
special-file/setuid/link-through checks, MCP server mode
(`unpackvet mcp`, read-only `check_archive` tool; see
[docs/mcp.md](docs/mcp.md)) and the bilingual interface
(`--lang zh|en`, locale-following by default) carry over.
Binary size: 716,008 bytes (~699 KiB), measured on a local
Linux x86_64 release build (2026-12-29). Other platforms will differ.

## Install

Download a binary (Linux x86_64, macOS arm64/x86_64, Windows x86_64) from the
[latest release](https://github.com/xiaoyuzhou21/unpackvet/releases),
or build from source:

```sh
git clone https://github.com/xiaoyuzhou21/unpackvet.git
cd unpackvet
cargo build --release --locked
./target/release/unpackvet check some-archive.zip
```

With a Rust toolchain, install from [crates.io](https://crates.io/crates/unpackvet): `cargo install unpackvet` (the crates.io version may lag the latest Release; for the newest build use the Release binary or build from source).

There is also a single-file offline drag-and-drop demo page
([demo/index.html](demo/index.html), also attached to the release;
Chinese by default, with an English toggle) that
checks a ZIP's central directory in your browser — files never leave
your device. The demo implements a simplified subset of the CLI rules.

## Usage

```sh
unpackvet check <file> [--json|--sarif] [--policy PRESET] [--max-ratio N] [--fail-on LEVEL] [--lang zh|en]
unpackvet mcp [--lang zh|en]   # MCP server (stdio, read-only check_archive)
```

| Option          | Meaning                                                                 |
| --------------- | ----------------------------------------------------------------------- |
| `--json`        | Emit machine-readable JSON (single line) instead of the human report.   |
| `--sarif`       | Emit SARIF 2.1.0 (rules = finding codes; levels error/warning/note) for GitHub code scanning and similar. `--format human\|json\|sarif` is equivalent. Exit codes unchanged; parse errors emit a failed-invocation SARIF log, never a pass shape. |
| `--policy PRESET` | Policy preset `default\|strict-ci\|windows\|linux\|agent\|release`: bundles the gate threshold, ratio ceiling and per-code severity adjustments (table below). Explicit `--fail-on`/`--max-ratio` override the preset. The report echoes `policy`. |
| `--max-ratio N` | Flag entries/archives whose uncompressed:compressed ratio exceeds `N`. Default follows the preset (100 for `default`); only entries (or archives) with at least 10 MiB uncompressed are flagged. |
| `--fail-on LEVEL` | Findings at or above this severity fail the gate (`verdict` `block`, exit `1`): `info\|warn\|high\|critical`, default follows the preset (`high` for `default`). |
| `--lang zh\|en` | Interface language for help, the human report and errors. Explicit `--lang` wins (any position); without it the locale decides (`LC_ALL` > `LC_MESSAGES` > `LANG`; containing `zh` means Chinese, otherwise English). JSON field names always stay English; JSON values follow the language. |

### Exit codes

| Code | Meaning                                                                 |
| ---- | ----------------------------------------------------------------------- |
| `0`  | Checked: no findings at or above `--fail-on` (default `high`; warnings may exist). |
| `1`  | Blocked: at least one finding at or above `--fail-on` (default `high`/`critical`). Do not extract. |
| `2`  | Usage or parse error: bad arguments, unreadable file, unsupported or corrupt archive. Nothing was verified — treat as "unknown", not "safe". |

### Policy presets

| Preset | `--fail-on` | `--max-ratio` | Severity adjustments |
| --- | --- | --- | --- |
| `default` | `high` | 100 | none |
| `strict-ci` | `warn` | 50 | none (any warning blocks) |
| `windows` | `high` | 100 | `WINDOWS_RESERVED`/`LONG_PATH`/`CASE_COLLISION` warn→high |
| `linux` | `high` | 100 | `SYMLINK`/`HARDLINK` warn→high; `WINDOWS_RESERVED`/`LONG_PATH` warn→info |
| `agent` | `warn` | 50 | `NESTED_ARCHIVE`/`GZIP_INNER_UNKNOWN`/`ENCODING_LEGACY`/`EXECUTABLE`/`ENCRYPTED` warn→high |
| `release` | `warn` | 20 | `DUPLICATE_ENTRY`/`CASE_COLLISION`/`ENCODING_LEGACY`/`NESTED_ARCHIVE`/`GZIP_INNER_UNKNOWN` warn→high |

### GitHub Action

```yaml
- uses: xiaoyuzhou21/unpackvet@v0.2.0
  with:
    path: dist/release.tar.gz
    policy: strict-ci
    sarif-file: unpackvet.sarif   # optional, e.g. for upload-sarif
```

The action downloads the release binary for the runner platform,
verifies it against `SHA256SUMS.txt`, runs the gate, exposes
`verdict`/`exit-code` outputs, and fails the step on exit 1/2.

### Example (human output, real capture)

```text
$ unpackvet check examples/evil.zip --lang en
Verdict: BLOCK (critical) — do not extract yet; this archive has high/critical findings.
File: examples/evil.zip (ZIP)
5 entries, 215 B compressed, about 261 B extracted.

Report: 4 finding(s):

1. [critical] the entry name contains ../ and may write outside the folder you chose (Zip-Slip)
   Entry: ../../evil.txt
   Fix: do not extract this archive; delete it if the source is untrusted

2. [high] differs only by case from "A.txt" in the archive; on Windows/macOS they overwrite each other on extraction
   Entry: a.txt
   Fix: do not extract directly; ask the sender to rename, or handle it on a case-sensitive filesystem

3. [high] double-extension disguise: looks like a .pdf file but is really an executable .exe program
   Entry: 发票.pdf.exe
   Fix: do not double-click it; this is most likely malware disguised as a document or image

4. [warn] the archive contains another archive whose contents were not checked this time
   Entry: inner.zip
   Fix: after extracting, run unpackvet check on the inner archive too

(unpackvet checked structure read-only; it extracted nothing and wrote no files. ok does not mean safe.)
$ echo $?
1
```

(With `--lang zh` — or a Chinese locale — the same report is in
Chinese: 结论：未通过（严重）, severity labels 严重/高/警告, 修复建议.
JSON codes, severities and exit codes are the language-neutral
contract; JSON field names stay English in both languages.)

### Example (JSON output, real capture, pretty-printed)

```sh
unpackvet check examples/evil.zip --json --lang en
```

```json
{
  "tool": "unpackvet",
  "version": "0.2.0",
  "file": "examples/evil.zip",
  "format": "zip",
  "entries": 5,
  "total_uncompressed": 261,
  "total_compressed": 215,
  "verdict": "block",
  "status": "structural_findings_present",
  "coverage": {"structure": "checked", "contents": "not_checked",
               "crc": "not_checked", "nested_archives": "not_checked",
               "sizes": "declared_only"},
  "fail_on": "high",
  "findings": [
    {"severity": "critical", "code": "PATH_TRAVERSAL", "entry": "../../evil.txt",
     "message": "the entry name contains ../ and may write outside the folder you chose (Zip-Slip)",
     "suggestion": "do not extract this archive; delete it if the source is untrusted"},
    {"severity": "high", "code": "CASE_COLLISION", "entry": "a.txt",
     "message": "differs only by case from \"A.txt\" in the archive; on Windows/macOS they overwrite each other on extraction",
     "suggestion": "do not extract directly; ask the sender to rename, or handle it on a case-sensitive filesystem"},
    {"severity": "high", "code": "DOUBLE_EXTENSION", "entry": "发票.pdf.exe",
     "message": "double-extension disguise: looks like a .pdf file but is really an executable .exe program",
     "suggestion": "do not double-click it; this is most likely malware disguised as a document or image"},
    {"severity": "warn", "code": "NESTED_ARCHIVE", "entry": "inner.zip",
     "message": "the archive contains another archive whose contents were not checked this time",
     "suggestion": "after extracting, run unpackvet check on the inner archive too"}
  ]
}
```

Field notes:

- `format`: `"zip"`, `"tar"`, `"tar.gz"` (`.tar.gz`/`.tgz`),
  `"gzip"` (single-file gzip), `"unsupported"` (recognised but
  unsupported format, exit `2`), or `"unknown"` (usage/parse error,
  exit `2`, with an extra `error` field).
- `verdict`: `"block"` (any finding at or above `fail_on`), `"warn"`
  (none at or above `fail_on`, but some `warn` or worse), or `"ok"`
  (otherwise). Note that `verdict: "block"` also appears with exit
  code `2` for unsupported formats and parse errors — always branch
  on the exit code first.
- `status`: `"no_structural_findings"` (no structural findings — not
  the same as safe), `"structural_findings_present"`, or
  `"not_checked"` (unsupported format or usage/parse error; nothing
  was checked).
- `coverage`: what was actually checked, so `ok` cannot be misread
  as "safe": `structure`/`contents`/`crc`/`nested_archives`/`sizes`,
  with values such as `checked`, `not_checked`, `outer_only`
  (single-file gzip structure), `declared_only` (ZIP/TAR sizes are
  declared values), `measured_stream` (gzip/tar.gz sizes measured
  from the decompressed stream), `partial`/`measured_partial` (a
  proven bomb ratio or the 4 GiB cap stopped the stream early;
  `crc` is then `not_checked`), `not_applicable` (TAR has no CRC),
  `none` (not checked). File contents and nested-archive contents
  are currently always `not_checked`.
- `fail_on`: the gate threshold used for this report (`--fail-on`,
  default `"high"`).
- `findings[].severity`: `"info" | "warn" | "high" | "critical"`
  (`info` is reserved in the contract; no current check emits it).
- `findings[].preview`: optional; for `ENCODING_LEGACY` it holds the
  filename decoded with the guessed legacy encoding
  (GBK/Big5/Shift_JIS/EUC-KR, named in `message`) — the same string
  as `entry`, which is already shown decoded. It is not a
  raw-vs-decoded pair, and the guess can be wrong for short
  kanji/hanzi-only names that look valid in several encodings.
- `findings[].encoding`: optional; for `ENCODING_LEGACY`, the
  auditable basis for the guess: `raw_hex` (raw name bytes),
  `guess` (guessed encoding, may be `null`), `confidence`
  (heuristic score, **not a probability**), `alternatives`
  (other candidate encodings).

## Checks

The finding codes, severities, JSON report and exit codes are a
public versioned spec — **archive-check/1** (codes never reused
or redefined): [docs/archive-check-1.md](docs/archive-check-1.md).
Part of the [vet spec suite](https://github.com/xiaoyuzhou21/vetkit/blob/main/docs/specs.md).

| Code                       | Severity | What it catches                                                                 |
| -------------------------- | -------- | ------------------------------------------------------------------------------- |
| `PATH_TRAVERSAL`           | critical | Entry path contains `..` segments that escape the extraction directory (Zip-Slip). |
| `ABSOLUTE_PATH`            | high     | Entry path is absolute (`/etc/...`, `C:\...`, `\\share\...`).                   |
| `SYMLINK`                  | warn, **high** if the target is absolute or contains `..` | Symlink entry. In ZIP the target lives in the data region, which unpackvet does not read, so ZIP symlinks are always `warn` (target unseen, never blocking). |
| `HARDLINK`                 | warn, **high** if the target is absolute or contains `..` | Hardlink entry. |
| `LINK_THROUGH`             | high   | Entry sits under a symlinked directory; extraction may write through the link, outside the archive (order-independent). |
| `SPECIAL_FILE`             | high   | Special file: character/block device or FIFO (TAR typeflag or ZIP unix mode), plus socket in ZIP. Extraction may create device/pipe nodes. |
| `SETUID`                   | high   | Entry carries setuid/setgid bits; running it after extraction may escalate privileges. |
| `BOMB_RATIO`               | high; **critical** past the 4 GiB stream cap | Uncompressed:compressed ratio exceeds `--max-ratio` (decompression-bomb signal); a gzip/tar.gz decompressed stream past the 4 GiB safety cap is also reported here (only the part up to the cut-off was checked). |
| `ENCRYPTED`                | high     | Entry is encrypted, so its contents cannot be verified before extraction.       |
| `DOUBLE_EXTENSION`         | high     | Name disguises its real type, e.g. `invoice.pdf.exe` or `photo.jpg.scr`.        |
| `CASE_COLLISION`           | high     | Two entries differ only by case (`Readme.md` vs `README.md`) — they collide on case-insensitive filesystems. |
| `UNSUPPORTED_FORMAT`       | high, exit `2` | bzip2/xz/zstd-compressed TAR, RAR, 7z etc. — explicitly reported, never pretended checked. |
| `GZIP_INNER_UNKNOWN`       | warn     | Single-file gzip with unknown inner type: the whole stream was verified and its size measured, but only the outer layer was checked; inner contents were not checked. |
| `LONG_PATH`                | warn     | Path over 260 chars or a segment over 255; Windows extraction may fail.          |
| `EXECUTABLE`               | warn     | Entry is an executable/script type (`.exe`, `.bat`, `.sh`, …) — worth a look, not proof of harm. |
| `NESTED_ARCHIVE`           | warn     | Entry is itself an archive; check it recursively before extracting it.          |
| `DUPLICATE_ENTRY`          | warn     | The same entry path appears more than once; later copies silently overwrite earlier ones. |
| `WINDOWS_RESERVED`         | warn     | Name is a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), contains Windows-illegal characters, or ends in a space/dot Windows will strip (a trailing space on the stem counts too, e.g. `con .txt`). |
| `BIDI_SPOOF`               | high     | Name contains bidirectional-text controls (U+202A–U+202E, U+2066–U+2069, e.g. RTLO) that can visually swap the displayed extension. Direction marks U+200E/U+200F are not flagged — they are normal in RTL-language filenames. |
| `CONTROL_CHARS`            | high     | Name contains control characters (e.g. ESC) — terminal-escape injection when listed, and an illegal/odd name after extraction. |
| `ENCODING_LEGACY`          | warn     | ZIP entry name is non-ASCII without the UTF-8 flag (or flagged UTF-8 but not valid UTF-8); unpackvet guesses GBK/Big5/Shift_JIS/EUC-KR heuristically, names the guess in the message, and shows the decoded result as `entry`/`preview`. A valid UTF-8 name that merely lacks the flag is also flagged, worded as such — a known false-positive shape. The guess can be wrong for short names valid in several encodings. |

## Limitations (read this before trusting a verdict)

- **gzip/tar.gz: in-memory streaming decompression, for the check
  only.** A hand-written inflate runs in memory (never to disk, no
  files written), verifying each gzip member's CRC32/ISIZE/FHCRC;
  trailing garbage or a glued-on second archive (non-zero data
  after the TAR end-of-archive marker) is refused (exit `2`); the
  decompressed stream has a 4 GiB safety cap, past which a
  `critical` `BOMB_RATIO` is reported. `.tar.gz`/`.tgz` entries get
  the full TAR checks; a file named `.tar.gz` (or with FNAME `.tar`)
  whose inner content is not tar is a parse error (exit `2`).
  Single-file gzip uses the measured decompressed size (the ISIZE
  declaration is no longer trusted as the size; a forged ISIZE is
  now a parse error, exit `2`), but is still vetted at the outer
  layer only — inner contents are not checked, and an unknown inner
  type is flagged `GZIP_INNER_UNKNOWN` (warn). bzip2/xz/zstd TAR,
  RAR and 7z remain unsupported (`UNSUPPORTED_FORMAT`, exit `2`).
- **ZIP checking reads only the central directory.** Local file
  headers and data regions are not read, CRCs are not verified, and
  entry sizes/ratios are the *declared* values from the directory —
  a crafted archive can lie about them. unpackvet verifies structure
  as declared, not the bytes you will actually extract.
- **ok ≠ safe.** No structural findings says nothing about file
  contents, malware, or the sender's intent.
- **Hard limits:** archives over 2 GiB, over 1,000,000 entries, or
  with a filename/link target over 64 KiB are refused (exit `2`).
  Multi-disk (split) ZIPs are not supported.
- **Terminal injection is flagged and escaped in the human report:**
  names containing control characters trip `CONTROL_CHARS` (high)
  and bidi controls trip `BIDI_SPOOF` (high); the human report
  escapes control/bidi-control characters as `\u{001B}` instead of
  printing them raw into your terminal. JSON still carries the raw
  value (escaped per JSON rules). Prefer `--json` in scripts.
- **The demo page is a simplified subset** of the CLI rules (ZIP
  central directory only) and its severities may differ from the CLI.
  It is Chinese by default with an English toggle.

## Using unpackvet as an agent / CI gate

```sh
unpackvet check "$ARCHIVE" --json > unpackvet-report.json
case $? in
  0) echo "no findings at/above --fail-on (default high); extraction may proceed" ;;
  1) echo "blocked by unpackvet; do not extract" >&2; exit 1 ;;
  2) echo "unpackvet could not verify this archive; stopping" >&2; exit 2 ;;
esac
```

For AI-agent usage rules, see [SKILL.md](SKILL.md). MCP hosts can
use `unpackvet mcp` directly (stdio, read-only `check_archive`;
both `block` and `isError` mean do not extract) — configuration
and semantics in [docs/mcp.md](docs/mcp.md).

Sample archives live in [examples/](examples/)

Pre-commit hook (vet archives before commit): [docs/pre-commit.md](docs/pre-commit.md). GitHub Actions / GitLab CI templates: [vetkit CI template pack](https://github.com/xiaoyuzhou21/vetkit/tree/main/examples/ci).

(`normal.zip`, `evil.zip`, `gbk.zip`, `bomb.zip`, `link.tar`,
`sample.txt.gz`, plus the generator script).

## Roadmap

- Later, if there is demand: recursive checking of nested archives
  and possibly more formats (bzip2/xz/zstd-compressed TAR, RAR, 7z
  are currently unsupported and reported as `UNSUPPORTED_FORMAT`,
  never pretended checked). The MCP server mode landed in v0.1.3
  ([docs/mcp.md](docs/mcp.md)); full `.tar.gz` vetting and the
  configurable `--fail-on` threshold landed in v0.1.8.

## Series

unpackvet is one of a small portfolio of independent tools for the AI
era — different audiences, shared standards: agent-first interfaces
(JSON + exit codes), tiny measured binaries, one command to start,
MIT licensed, honest scope statements.

| Project | Audience | Slice it covers |
| ------- | -------- | --------------- |
| [pipefit](https://github.com/xiaoyuzhou21/pipefit) | Developers | Scores how agent-friendly a CLI is; validates/packs/verifies agent Skills. |
| [enclofit](https://github.com/xiaoyuzhou21/enclofit) | Makers | Parametric electronics-enclosure generator (JSON in, STL + validation report out). |
| [sendvet](https://github.com/xiaoyuzhou21/sendvet) | Office users | Checks Word/Excel/PPT files for hidden data before you send them. |
| [allowvet](https://github.com/xiaoyuzhou21/allowvet) | Agent users | Audits Claude Code / Codex / Cursor allowlists against 24 dangerous commands; scores blast radius. |
| **unpackvet** (this repo) | Everyone who receives an archive | Pre-extraction archive check for people and their agents. |

## Acknowledgements

unpackvet is a clean-room, from-scratch implementation. Projects in
the neighbouring space that we respect and reference as prior art (no
code copied): NanaZip, ouch, zipcheck, and the many archivers —
including WinRAR and 7-Zip — that people will keep using for the
actual extraction step.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports:
[SECURITY.md](SECURITY.md).

## MCP Registry

- MCP Registry name: `mcp-name: io.github.xiaoyuzhou21/unpackvet`
- Run as an MCP server (stdio): `unpackvet mcp`

## License

MIT. See [LICENSE](LICENSE).
