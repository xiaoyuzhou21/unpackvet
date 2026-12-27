[简体中文](README.zh-CN.md) | English

# unpackvet

> Vet an archive **before** you extract it.

[![CI](https://img.shields.io/github/actions/workflow/status/xiaoyuzhou21/unpackvet/ci.yml?branch=main&label=CI)](https://github.com/xiaoyuzhou21/unpackvet/actions)
[![Release](https://img.shields.io/github/v/release/xiaoyuzhou21/unpackvet)](https://github.com/xiaoyuzhou21/unpackvet/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**~550 KiB · read-only · ZIP + uncompressed TAR · JSON + exit codes for agents/CI.** Install: grab a [release binary](https://github.com/xiaoyuzhou21/unpackvet/releases) (Linux/macOS/Windows), or `git clone https://github.com/xiaoyuzhou21/unpackvet && cd unpackvet && cargo build --release --locked`

`unpackvet` is a small, read-only pre-extraction checker for ZIP and
uncompressed TAR archives. It inspects archive metadata — entry names,
links, declared sizes and structure — and reports the things that tend
to bite *after* extraction: path traversal (Zip-Slip), escaping
symlinks/hardlinks, decompression-bomb ratios, nested archives,
double-extension disguises, case collisions, Windows reserved names,
and ZIP filenames without a UTF-8 flag that are probably legacy GBK
Chinese names, with a decoded preview.

It is built to be used as a gate: a human runs it before extracting a
download, and an AI agent or CI job runs it with `--json` and obeys the
exit code before any extraction step.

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
- ❌ **ZIP and uncompressed TAR only.** gzip/bzip2/xz/zstd-compressed
  TAR (`.tar.gz`, `.tgz`, …), RAR and 7z are **not** supported; they are
  reported as `UNSUPPORTED_FORMAT` with exit code `2`, never silently
  passed.
- ❌ **Not affiliated with WinRAR or 7-Zip**, or with any other archiver.

## Status

v0.1.1. Binary size: 563,048 bytes (~550 KiB), the v0.1.1 Linux
x86_64 release build, stripped (2026-12-27). Other platforms will
differ; we won't quote a number we haven't measured.

## Install

Download a binary (Linux x86_64, macOS arm64/x86_64, Windows x86_64) from the
[latest release](https://github.com/xiaoyuzhou21/unpackvet/releases),
or build from source (not yet published to crates.io):

```sh
git clone https://github.com/xiaoyuzhou21/unpackvet.git
cd unpackvet
cargo build --release --locked
./target/release/unpackvet check some-archive.zip
```

There is also a single-file offline Chinese demo page
([demo/index.html](demo/index.html), also attached to the release) that
checks a ZIP's central directory in your browser — files never leave
your device. The demo implements a simplified subset of the CLI rules.

## Usage

```sh
unpackvet check <file> [--json] [--max-ratio N]
```

| Option          | Meaning                                                                 |
| --------------- | ----------------------------------------------------------------------- |
| `--json`        | Emit machine-readable JSON (single line) instead of the human report.   |
| `--max-ratio N` | Flag entries/archives whose uncompressed:compressed ratio exceeds `N`. Default 100; only entries (or archives) with at least 10 MiB uncompressed are flagged. |

### Exit codes

| Code | Meaning                                                                 |
| ---- | ----------------------------------------------------------------------- |
| `0`  | Checked: no `high` or `critical` findings (warnings may exist).         |
| `1`  | Blocked: at least one `high` or `critical` finding. Do not extract.     |
| `2`  | Usage or parse error: bad arguments, unreadable file, unsupported or corrupt archive. Nothing was verified — treat as "unknown", not "safe". |

### Example (human output, real capture)

```text
$ unpackvet check examples/evil.zip
结论: 先别解压，这个包有危险项。
文件: examples/evil.zip（ZIP）
里面有 5 个条目，压缩后 215 B，解压后约 261 B。

发现 4 个问题:

1. [严重危险] 文件名里带 ../，解压时可能写到你选的文件夹外面去（Zip-Slip）
   文件: ../../evil.txt
   怎么办: 不要解压这个包；来源不可信就直接删掉

2. [危险] 和包里的「A.txt」只差大小写，在 Windows/macOS 上解压会互相覆盖
   文件: a.txt
   怎么办: 先别直接解压；让发送方改名，或在大小写敏感的文件系统里处理

3. [危险] 双扩展名伪装：看起来像 .pdf 文件，其实是可执行的 .exe 程序
   文件: 发票.pdf.exe
   怎么办: 不要双击打开；这多半是伪装成文档/图片的病毒

4. [注意] 包里还套着一个压缩包，里面的内容这次没检查到
   文件: inner.zip
   怎么办: 解压后对里面的包再跑一次 unpackvet check

（unpackvet 只读检查结构，没有解压、没有写任何文件；ok 不等于安全。）
$ echo $?
1
```

(The human report is currently Chinese; the JSON report's codes,
severities and exit codes are the language-neutral contract.)

### Example (JSON output, real capture, pretty-printed)

```sh
unpackvet check examples/evil.zip --json
```

```json
{
  "tool": "unpackvet",
  "version": "0.1.1",
  "file": "examples/evil.zip",
  "format": "zip",
  "entries": 5,
  "total_uncompressed": 261,
  "total_compressed": 215,
  "verdict": "block",
  "findings": [
    {"severity": "critical", "code": "PATH_TRAVERSAL", "entry": "../../evil.txt",
     "message": "文件名里带 ../，解压时可能写到你选的文件夹外面去（Zip-Slip）",
     "suggestion": "不要解压这个包；来源不可信就直接删掉"},
    {"severity": "high", "code": "CASE_COLLISION", "entry": "a.txt",
     "message": "和包里的「A.txt」只差大小写，在 Windows/macOS 上解压会互相覆盖",
     "suggestion": "先别直接解压；让发送方改名，或在大小写敏感的文件系统里处理"},
    {"severity": "high", "code": "DOUBLE_EXTENSION", "entry": "发票.pdf.exe",
     "message": "双扩展名伪装：看起来像 .pdf 文件，其实是可执行的 .exe 程序",
     "suggestion": "不要双击打开；这多半是伪装成文档/图片的病毒"},
    {"severity": "warn", "code": "NESTED_ARCHIVE", "entry": "inner.zip",
     "message": "包里还套着一个压缩包，里面的内容这次没检查到",
     "suggestion": "解压后对里面的包再跑一次 unpackvet check"}
  ]
}
```

Field notes:

- `format`: `"zip"`, `"tar"`, `"unsupported"` (recognised but
  unsupported format, exit `2`), or `"unknown"` (usage/parse error,
  exit `2`, with an extra `error` field).
- `verdict`: `"ok"` (no `warn` or worse), `"warn"` (only `warn`
  findings), or `"block"` (any `high`/`critical`). Note that
  `verdict: "block"` also appears with exit code `2` for unsupported
  formats and parse errors — always branch on the exit code first.
- `findings[].severity`: `"info" | "warn" | "high" | "critical"`
  (`info` is reserved in the contract; no current check emits it).
- `findings[].preview`: optional; for `ENCODING_LEGACY` it holds the
  filename decoded as GBK — the same string as `entry`, which is
  already shown decoded. It is not a raw-vs-decoded pair.

## Checks

| Code                       | Severity | What it catches                                                                 |
| -------------------------- | -------- | ------------------------------------------------------------------------------- |
| `PATH_TRAVERSAL`           | critical | Entry path contains `..` segments that escape the extraction directory (Zip-Slip). |
| `ABSOLUTE_PATH`            | high     | Entry path is absolute (`/etc/...`, `C:\...`, `\\share\...`).                   |
| `SYMLINK`                  | warn, **high** if the target is absolute or contains `..` | Symlink entry. In ZIP the target lives in the data region, which unpackvet does not read, so ZIP symlinks are always `warn` (target unseen, never blocking). |
| `HARDLINK`                 | warn, **high** if the target is absolute or contains `..` | Hardlink entry. |
| `BOMB_RATIO`               | high     | Uncompressed:compressed ratio exceeds `--max-ratio` (decompression-bomb signal). |
| `ENCRYPTED`                | high     | Entry is encrypted, so its contents cannot be verified before extraction.       |
| `DOUBLE_EXTENSION`         | high     | Name disguises its real type, e.g. `invoice.pdf.exe` or `photo.jpg.scr`.        |
| `CASE_COLLISION`           | high     | Two entries differ only by case (`Readme.md` vs `README.md`) — they collide on case-insensitive filesystems. |
| `UNSUPPORTED_FORMAT`       | high, exit `2` | gzip/bzip2/xz/zstd/RAR/7z etc. — explicitly reported, never pretended checked. |
| `LONG_PATH`                | warn     | Path over 260 chars or a segment over 255; Windows extraction may fail.          |
| `EXECUTABLE`               | warn     | Entry is an executable/script type (`.exe`, `.bat`, `.sh`, …) — worth a look, not proof of harm. |
| `NESTED_ARCHIVE`           | warn     | Entry is itself an archive; check it recursively before extracting it.          |
| `DUPLICATE_ENTRY`          | warn     | The same entry path appears more than once; later copies silently overwrite earlier ones. |
| `WINDOWS_RESERVED`         | warn     | Name is a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), contains Windows-illegal characters, or ends in a space/dot Windows will strip. |
| `BIDI_SPOOF`               | high     | Name contains bidirectional-text controls (U+202A–U+202E, U+2066–U+2069, e.g. RTLO) that can visually swap the displayed extension. Direction marks U+200E/U+200F are not flagged — they are normal in RTL-language filenames. |
| `CONTROL_CHARS`            | high     | Name contains control characters (e.g. ESC) — terminal-escape injection when listed, and an illegal/odd name after extraction. |
| `ENCODING_LEGACY`          | warn     | ZIP entry name is non-ASCII without the UTF-8 flag; unpackvet decodes it as GBK and shows the result as `entry`/`preview`. A correctly-encoded UTF-8 name that merely lacks the flag will also be flagged — that is a known false-positive shape. |

## Limitations (read this before trusting a verdict)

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

## Using unpackvet as an agent / CI gate

```sh
unpackvet check "$ARCHIVE" --json > unpackvet-report.json
case $? in
  0) echo "no high/critical findings; extraction may proceed" ;;
  1) echo "blocked by unpackvet; do not extract" >&2; exit 1 ;;
  2) echo "unpackvet could not verify this archive; stopping" >&2; exit 2 ;;
esac
```

For AI-agent usage rules, see [SKILL.md](SKILL.md). A draft MCP
interface (not yet implemented) is described in [docs/mcp.md](docs/mcp.md).

Sample archives live in [examples/](examples/)
(`normal.zip`, `evil.zip`, `gbk.zip`, `bomb.zip`, `link.tar`, plus the
generator script).

## Roadmap

- Later, if there is demand: recursive checking of nested archives,
  configurable severity thresholds, an MCP server mode
  (see [docs/mcp.md](docs/mcp.md)), and possibly more formats
  (compressed TAR, RAR, 7z are explicitly **not** in v0.1).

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

## License

MIT. See [LICENSE](LICENSE).
