---
name: unpackvet
description: Pre-extraction safety check for ZIP/TAR/.tar.gz/gzip archives. Use before extracting, unpacking, or running anything from an archive you did not create yourself — run `unpackvet check <file> --json` first and obey the exit code.
---

# unpackvet — check before you extract

`unpackvet` is a read-only pre-extraction checker for ZIP, TAR
(uncompressed and `.tar.gz`/`.tgz`, stream-decompressed in memory
only, never to disk) and single-file gzip archives. It reports structural risks (path traversal / Zip-Slip,
escaping symlinks and hardlinks, decompression-bomb ratios, nested
archives, double-extension disguises, case collisions, Windows reserved
names, filename-encoding mojibake with a decoded preview) as JSON plus
an exit code. It never extracts anything itself. The interface is
bilingual (`--lang zh|en`, locale-following by default); JSON field
names stay English and `message`/`suggestion` values follow the
language, so pass `--lang en` if you need English messages.

## The rule

**Before extracting any archive you did not create yourself, run:**

```sh
unpackvet check <file> --json
```

Then act on the exit code — do not eyeball the archive listing instead,
and do not extract first and check later.

| Exit code | Meaning | What you must do |
| --------- | ------- | ---------------- |
| `0` | No findings at or above `--fail-on` (default `high`; `verdict` is `"ok"` or `"warn"`). | Extraction may proceed. If `verdict` is `"warn"`, surface the warnings to the user (e.g. mojibake previews, nested archives, executables) before or alongside extracting. |
| `1` | At least one finding at or above `--fail-on` (default `high`/`critical`; `verdict` is `"block"`). | **Stop. Do not extract.** Report the blocking findings (`code`, `entry`, `message`, `suggestion`) to the user and wait for their decision. |
| `2` | Usage/parse error: unreadable, unsupported (e.g. RAR/7z, bzip2/xz/zstd-compressed TAR), or corrupt archive. `verdict` is `"block"` here too — branch on exit code first. | **Stop. Nothing was verified.** "unpackvet could not check it" is not "it is safe". Tell the user what failed and ask how to proceed; do not fall back to extracting unchecked. |

## Hard prohibitions

- **Never auto-extract a suspicious archive.** On exit `1` or `2`, do
  not extract "to see what's inside", do not extract into a sandbox
  directory as a workaround, and do not retry with a different tool to
  bypass the gate. Only the user's explicit instruction, after seeing
  the findings, overrides a block.
- **Never execute or open entries to inspect them.** unpackvet's report
  is the inspection. In particular, do not run executables/scripts
  flagged by `EXECUTABLE` or `DOUBLE_EXTENSION`.
- **Never treat `verdict: "ok"` as "malware-free".** unpackvet checks
  archive structure, not file contents. Say "no structural findings",
  not "safe".
- **Do not edit the archive to make findings go away** (renaming
  entries, stripping links) unless the user explicitly asks for that
  remediation.

## Reading the JSON

```json
{
  "tool": "unpackvet",
  "version": "0.2.0",
  "file": "downloads.zip",
  "format": "zip",
  "entries": 128,
  "total_uncompressed": 104857600,
  "total_compressed": 5242880,
  "verdict": "block",
  "status": "structural_findings_present",
  "coverage": {"structure": "checked", "contents": "not_checked",
               "crc": "not_checked", "nested_archives": "not_checked",
               "sizes": "declared_only"},
  "fail_on": "high",
  "policy": "default",
  "findings": [
    {
      "severity": "critical",
      "code": "PATH_TRAVERSAL",
      "entry": "../../etc/cron.d/evil",
      "message": "Entry path escapes the extraction directory.",
      "suggestion": "Do not extract; obtain the archive from a trusted source."
    }
  ]
}
```

- `findings[].severity`: `info | warn | high | critical` (`info` reserved, currently never emitted).
  At or above `fail_on` (default `high`) ⇒ exit `1` ⇒ block.
- `status`: `no_structural_findings` | `structural_findings_present`
  | `not_checked` (nothing was checked). Never paraphrase
  `no_structural_findings` as "safe".
- `coverage`: what was actually checked
  (`structure`/`contents`/`crc`/`nested_archives`/`sizes`; values
  such as `checked`, `not_checked`, `outer_only`, `declared_only`,
  `measured_stream`, `not_applicable`, `none`). File contents and
  nested-archive contents are always `not_checked` today; ZIP CRCs
  are `not_checked` and ZIP/TAR sizes are `declared_only`, while
  gzip/tar.gz CRCs are `checked` and sizes `measured_stream`.
  State these limits when reporting a pass.
- `findings[].code`: stable machine-readable code (see table below).
  Branch on `code`, not on `message` text.
- `findings[].preview`: optional decoded filename, mainly for
  `ENCODING_LEGACY`. When present, show the user both the raw entry
  name (`entry` is already shown decoded with the guessed legacy
  encoding — GBK/Big5/Shift_JIS/EUC-KR, named in `message` — and
  `preview` equals it; a UTF-8 name merely missing the flag also
  triggers this, worded as such; the guess can be wrong for short
  names) and let
  them choose the extraction encoding; do not silently rename.
  `findings[].encoding` (when present) gives the auditable basis:
  `raw_hex`, `guess` (may be `null`), `confidence` (heuristic
  score, not a probability), `alternatives`.
- `--max-ratio N` tightens/loosens the decompression-bomb threshold.
  Only change it when the user asks or the archive is a known
  legitimately-high-ratio artifact (e.g. sparse disk images) — and say
  so when you do.
- `--fail-on info|warn|high|critical` (default `high`) moves the
  block threshold. Only change it when the user asks; never loosen
  it to make a blocked archive pass.
- `--policy default|strict-ci|windows|linux|agent|release` bundles
  threshold, ratio ceiling and per-code severity adjustments
  (`agent` fails on warn and escalates nested/unknown-inner/
  encoding/executable warnings to high — the natural preset when
  you are the one about to extract). Explicit `--fail-on`/
  `--max-ratio` override the preset; the report echoes `policy`.
- `--sarif` emits SARIF 2.1.0 instead of JSON (same exit codes),
  for code-scanning consumers.

## Finding codes

| Code | Default severity | Agent action |
| ---- | ---------------- | ------------ |
| `PATH_TRAVERSAL` | critical | Block. Entry escapes the extraction directory (Zip-Slip). |
| `SYMLINK` | warn; high if target absolute or contains `..` | High: block. Warn: surface it — in ZIP the target is unseen (data region not read), so ZIP symlinks never block. |
| `HARDLINK` | warn; high if target absolute or contains `..` | High: block. Warn: surface it. |
| `LINK_THROUGH` | high | Block. Entry under a symlinked directory may write through the link. |
| `SPECIAL_FILE` | high | Block. Device/FIFO/socket node; never extract as root. |
| `SETUID` | high | Block. setuid/setgid bits may escalate privileges when run. |
| `ABSOLUTE_PATH` | high | Block. Entry would write to an absolute path. |
| `BOMB_RATIO` | high; critical past the 4 GiB gzip/tar.gz stream cap | Block. Possible decompression bomb. |
| `LONG_PATH` | warn | Warn; path too long for Windows extraction. |
| `UNSUPPORTED_FORMAT` | high, exit 2 | bzip2/xz/zstd-compressed TAR, RAR/7z etc. not supported; never treat as checked. |
| `GZIP_INNER_UNKNOWN` | warn | Single-file gzip, inner type unknown; whole stream verified and size measured, but only the outer layer was checked — re-check the inner file after decompressing. |
| `ENCRYPTED` | high | Block. Contents cannot be verified before extraction. |
| `DOUBLE_EXTENSION` | high | Block; likely type disguise (`invoice.pdf.exe`). |
| `EXECUTABLE` | warn | Warn; list the executables/scripts. Never run them. |
| `NESTED_ARCHIVE` | warn | Warn; run `unpackvet check` on the inner archive too before extracting it. |
| `CASE_COLLISION` | high | Block; entries collide on case-insensitive filesystems. |
| `DUPLICATE_ENTRY` | warn | Warn; later entries silently overwrite earlier ones. |
| `WINDOWS_RESERVED` | warn | Warn; extraction on Windows will fail or rename. |
| `ENCODING_LEGACY` | warn | Show `preview`; ask/confirm filename encoding for extraction. |
| `BIDI_SPOOF` | high | Block; displayed name/extension may be visually swapped (RTLO). |
| `CONTROL_CHARS` | high | Block; control characters in name (terminal injection). |

## MCP mode

MCP hosts can run `unpackvet mcp` (stdio) and call the read-only
`check_archive {path, max_ratio?, fail_on?, policy?}` tool instead of shelling out.
It returns the same JSON report: `verdict: "block"` is a normal
result (not a tool error) and means stop; `isError: true` means
unchecked (unsupported/corrupt/unreadable) and also means stop.
See [docs/mcp.md](docs/mcp.md).

## Nested archives

`NESTED_ARCHIVE` means the outer archive passed or warned, but the
inner one is unchecked. After extracting the outer archive (only on
exit `0`), run `unpackvet check <inner> --json` before extracting the
inner archive, recursively. A clean outer verdict says nothing about
inner contents.

## Scope limits to state honestly

- ZIP, TAR (uncompressed and `.tar.gz`/`.tgz`) and single-file gzip
  only. bzip2/xz/zstd-compressed TAR, RAR/7z (and anything else)
  returns exit `2` — report that as "unsupported, unchecked", never
  as a pass.
- unpackvet never extracts to disk (`.tar.gz`/gzip is
  stream-decompressed in memory only, per-member CRC/ISIZE verified,
  4 GiB stream cap), does not scan contents for malware, and is not
  affiliated with WinRAR or 7-Zip. Single-file gzip is outer-layer
  only; its inner contents are unchecked.
- ZIP checking reads only the central directory's declared values:
  local headers/data regions are not read and CRCs are not verified,
  so declared sizes/ratios can lie. Hard limits: 2 GiB file,
  1,000,000 entries, 64 KiB names; split ZIPs unsupported.
- If `unpackvet` is not installed, say so and ask before extracting
  unchecked; do not silently skip the gate. Build from source with
  `cargo build --release` if the user approves.
