**🌐 语言 / Language：[简体中文](README.zh-CN.md) · English** · 中文界面：`unpackvet --lang zh --help`（默认跟随 locale，中文 locale 自动中文）

# unpackvet

> Vet an archive **before** you extract it.
>
> 解压之前，先给压缩包做一次体检：只读检查 ZIP / 未压缩 TAR 的路径穿越、链接逃逸、解压炸弹、双扩展名伪装与 GBK 中文乱码，**ok ≠ 安全**。完整中文说明见 [README.zh-CN.md](README.zh-CN.md)。

[![CI](https://img.shields.io/github/actions/workflow/status/xiaoyuzhou21/unpackvet/ci.yml?branch=main&label=CI)](https://github.com/xiaoyuzhou21/unpackvet/actions)
[![Release](https://img.shields.io/github/v/release/xiaoyuzhou21/unpackvet)](https://github.com/xiaoyuzhou21/unpackvet/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![xiaoyuzhou21/unpackvet MCP server](https://glama.ai/mcp/servers/xiaoyuzhou21/unpackvet/badges/score.svg)](https://glama.ai/mcp/servers/xiaoyuzhou21/unpackvet)

**~624 KiB · read-only · ZIP + uncompressed TAR + single-file gzip · JSON + exit codes for agents/CI.** Install: grab a [release binary](https://github.com/xiaoyuzhou21/unpackvet/releases) (Linux/macOS/Windows), or `git clone https://github.com/xiaoyuzhou21/unpackvet && cd unpackvet && cargo build --release --locked`

`unpackvet` is a small, read-only pre-extraction checker for ZIP and
uncompressed TAR archives. It inspects archive metadata — entry names,
links, declared sizes and structure — and reports the things that tend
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

**[⬇️ Download the desktop app (v0.1.7, same Release as the CLI)](https://github.com/xiaoyuzhou21/unpackvet/releases/tag/v0.1.7)**: macOS `.dmg` / Windows `setup.exe` / Linux `.deb` (plus a portable AppImage) — double-click to install, no tar.gz unpacking. Unsigned build (no certificate bought): macOS right-click → Open on first launch; Windows SmartScreen → More info → Run anyway. Intel Mac not covered yet. See [app/README.md](app/README.md) (Chinese).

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

- ❌ **Not an extractor.** unpackvet never extracts, writes, or modifies
  archive contents. Extraction stays with your usual tool.
- ❌ **Not antivirus.** It does not scan file contents for malware and
  makes no claim that an archive is "safe" — only that its structure did
  or did not trip the checks below. **ok ≠ safe.**
- ❌ **ZIP, uncompressed TAR and single-file gzip only.** Compressed
  TAR (`.tar.gz`, `.tgz`, `.tar.bz2`, … — the entry list lives inside
  the compressed data and cannot be seen without decompressing), RAR
  and 7z are **not** supported; they are reported as
  `UNSUPPORTED_FORMAT` with exit code `2`, never silently passed.
  Single-file gzip is vetted at the outer layer only: original name
  (FNAME) and declared uncompressed size (trailer ISIZE); never
  decompressed, contents never read.
- ❌ **Not affiliated with WinRAR or 7-Zip**, or with any other archiver.

## Status

v0.1.7 — legacy filename-encoding guess widened from GBK-only to
GBK/Big5/Shift_JIS/EUC-KR (heuristic preview, guessed encoding named
in the finding; unflagged-but-valid UTF-8 and flagged-but-invalid
UTF-8 now worded accurately); Windows reserved-name false-negative
fix (`con .txt`-style names now flagged `WINDOWS_RESERVED`);
single-file gzip vetting (header/trailer only; `.tar.gz`
still honestly unsupported); special-file/setuid/link-through
red-team checks; MCP server mode (`unpackvet mcp`, read-only
`check_archive` tool, same checks as the CLI; see
[docs/mcp.md](docs/mcp.md)); bilingual interface (`--lang zh|en`,
locale-following by default). Binary size: 638,568 bytes
(~624 KiB), measured on a local Linux x86_64 release build
(2026-12-28). Other platforms will differ.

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

With a Rust toolchain, install from [crates.io](https://crates.io/crates/unpackvet): `cargo install unpackvet`.

There is also a single-file offline drag-and-drop demo page
([demo/index.html](demo/index.html), also attached to the release;
Chinese by default, with an English toggle) that
checks a ZIP's central directory in your browser — files never leave
your device. The demo implements a simplified subset of the CLI rules.

## Usage

```sh
unpackvet check <file> [--json] [--max-ratio N] [--lang zh|en]
unpackvet mcp [--lang zh|en]   # MCP server (stdio, read-only check_archive)
```

| Option          | Meaning                                                                 |
| --------------- | ----------------------------------------------------------------------- |
| `--json`        | Emit machine-readable JSON (single line) instead of the human report.   |
| `--max-ratio N` | Flag entries/archives whose uncompressed:compressed ratio exceeds `N`. Default 100; only entries (or archives) with at least 10 MiB uncompressed are flagged. |
| `--lang zh\|en` | Interface language for help, the human report and errors. Explicit `--lang` wins (any position); without it the locale decides (`LC_ALL` > `LC_MESSAGES` > `LANG`; containing `zh` means Chinese, otherwise English). JSON field names always stay English; JSON values follow the language. |

### Exit codes

| Code | Meaning                                                                 |
| ---- | ----------------------------------------------------------------------- |
| `0`  | Checked: no `high` or `critical` findings (warnings may exist).         |
| `1`  | Blocked: at least one `high` or `critical` finding. Do not extract.     |
| `2`  | Usage or parse error: bad arguments, unreadable file, unsupported or corrupt archive. Nothing was verified — treat as "unknown", not "safe". |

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
  "version": "0.1.7",
  "file": "examples/evil.zip",
  "format": "zip",
  "entries": 5,
  "total_uncompressed": 261,
  "total_compressed": 215,
  "verdict": "block",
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

- `format`: `"zip"`, `"tar"`, `"gzip"` (single-file gzip), `"unsupported"` (recognised but
  unsupported format, exit `2`), or `"unknown"` (usage/parse error,
  exit `2`, with an extra `error` field).
- `verdict`: `"ok"` (no `warn` or worse), `"warn"` (only `warn`
  findings), or `"block"` (any `high`/`critical`). Note that
  `verdict: "block"` also appears with exit code `2` for unsupported
  formats and parse errors — always branch on the exit code first.
- `findings[].severity`: `"info" | "warn" | "high" | "critical"`
  (`info` is reserved in the contract; no current check emits it).
- `findings[].preview`: optional; for `ENCODING_LEGACY` it holds the
  filename decoded with the guessed legacy encoding
  (GBK/Big5/Shift_JIS/EUC-KR, named in `message`) — the same string
  as `entry`, which is already shown decoded. It is not a
  raw-vs-decoded pair, and the guess can be wrong for short
  kanji/hanzi-only names that look valid in several encodings.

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
| `BOMB_RATIO`               | high     | Uncompressed:compressed ratio exceeds `--max-ratio` (decompression-bomb signal). |
| `ENCRYPTED`                | high     | Entry is encrypted, so its contents cannot be verified before extraction.       |
| `DOUBLE_EXTENSION`         | high     | Name disguises its real type, e.g. `invoice.pdf.exe` or `photo.jpg.scr`.        |
| `CASE_COLLISION`           | high     | Two entries differ only by case (`Readme.md` vs `README.md`) — they collide on case-insensitive filesystems. |
| `UNSUPPORTED_FORMAT`       | high, exit `2` | `.tar.gz`/bzip2/xz/zstd/RAR/7z etc. — explicitly reported, never pretended checked. |
| `GZIP_INNER_UNKNOWN`       | warn   | Single-file gzip with no original name and unknown inner type; only the outer layer was checked — if the inner file is really a tar, its entries were not checked. |
| `LONG_PATH`                | warn     | Path over 260 chars or a segment over 255; Windows extraction may fail.          |
| `EXECUTABLE`               | warn     | Entry is an executable/script type (`.exe`, `.bat`, `.sh`, …) — worth a look, not proof of harm. |
| `NESTED_ARCHIVE`           | warn     | Entry is itself an archive; check it recursively before extracting it.          |
| `DUPLICATE_ENTRY`          | warn     | The same entry path appears more than once; later copies silently overwrite earlier ones. |
| `WINDOWS_RESERVED`         | warn     | Name is a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), contains Windows-illegal characters, or ends in a space/dot Windows will strip (a trailing space on the stem counts too, e.g. `con .txt`). |
| `BIDI_SPOOF`               | high     | Name contains bidirectional-text controls (U+202A–U+202E, U+2066–U+2069, e.g. RTLO) that can visually swap the displayed extension. Direction marks U+200E/U+200F are not flagged — they are normal in RTL-language filenames. |
| `CONTROL_CHARS`            | high     | Name contains control characters (e.g. ESC) — terminal-escape injection when listed, and an illegal/odd name after extraction. |
| `ENCODING_LEGACY`          | warn     | ZIP entry name is non-ASCII without the UTF-8 flag (or flagged UTF-8 but not valid UTF-8); unpackvet guesses GBK/Big5/Shift_JIS/EUC-KR heuristically, names the guess in the message, and shows the decoded result as `entry`/`preview`. A valid UTF-8 name that merely lacks the flag is also flagged, worded as such — a known false-positive shape. The guess can be wrong for short names valid in several encodings. |

## Limitations (read this before trusting a verdict)

- **gzip checking reads only header/trailer declared values.**
  Original name from FNAME, uncompressed size from trailer ISIZE
  (modulo 2^32; multi-member gzip reflects only the last member);
  never decompressed, CRC not verified. A renamed `.tar.gz` with
  neither the suffix nor an FNAME exposing `.tar` may be vetted as
  single-file gzip at the outer layer only — unknown inner type
  is flagged `GZIP_INNER_UNKNOWN` (warn).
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
- **Terminal injection is flagged, not sanitised:** names containing
  control characters trip `CONTROL_CHARS` (high), but entry names are
  still printed as-is in the human report. Prefer `--json` in scripts.
- **The demo page is a simplified subset** of the CLI rules (ZIP
  central directory only) and its severities may differ from the CLI.
  It is Chinese by default with an English toggle.

## Using unpackvet as an agent / CI gate

```sh
unpackvet check "$ARCHIVE" --json > unpackvet-report.json
case $? in
  0) echo "no high/critical findings; extraction may proceed" ;;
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

(`normal.zip`, `evil.zip`, `gbk.zip`, `bomb.zip`, `link.tar`, plus the
generator script).

## Roadmap

- Later, if there is demand: recursive checking of nested archives,
  configurable severity thresholds, and possibly more formats
  (compressed TAR, RAR, 7z are currently unsupported and reported
  as `UNSUPPORTED_FORMAT`, never pretended checked). The MCP
  server mode landed in v0.1.3 ([docs/mcp.md](docs/mcp.md)).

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
