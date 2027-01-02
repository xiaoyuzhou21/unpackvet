---
name: unpackvet
description: Pre-extraction safety check and controlled extraction for ZIP/TAR/.tar.gz/.tar.bz2/gzip/bzip2 archives, with optional external ClamAV/YARA content scanning. Use before extracting, unpacking, or running anything from an archive you did not create yourself — run `unpackvet check <file> --json` first and obey the exit code, or extract with `unpackvet extract <file> --to <dir> --policy strict`.
---

# unpackvet — check before you extract

`unpackvet` is a pre-extraction checker and controlled extractor
for ZIP, TAR (uncompressed, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`)
and single-file gzip/bzip2 archives. `check` (the default) is
read-only — `.tar.gz`/`.tar.bz2` is
stream-decompressed in memory only, never to disk — and nested
archives are checked recursively. It reports structural risks
(path traversal / Zip-Slip, escaping symlinks and hardlinks,
decompression-bomb ratios, nested archives, double-extension
disguises, case collisions, Windows reserved names,
filename-encoding mojibake with a decoded preview) as JSON plus
an exit code. `extract --to <dir> --policy strict` is the explicit
opt-in extraction path (below). The interface is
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
| `0` | No findings at or above `--fail-on` (default `high`; `verdict` is `"ok"` or `"warn"`). | Extraction may proceed — prefer `unpackvet extract <file> --to <dir> --policy strict` as the extraction step. If `verdict` is `"warn"`, surface the warnings to the user (e.g. mojibake previews, unchecked nested archives, executables) before or alongside extracting. |
| `1` | At least one finding at or above `--fail-on` (default `high`/`critical`; `verdict` is `"block"`). | **Stop. Do not extract.** Report the blocking findings (`code`, `entry`, `message`, `suggestion`) to the user and wait for their decision. |
| `2` | Usage/parse error: unreadable, unsupported (e.g. RAR/7z, xz/zstd-compressed TAR), requested content scanner unavailable, or corrupt archive. `verdict` is `"block"` here too — branch on exit code first. | **Stop. Nothing was verified.** "unpackvet could not check it" is not "it is safe". Tell the user what failed and ask how to proceed; do not fall back to extracting unchecked. |

## Hard prohibitions

- **Never auto-extract a suspicious archive.** On exit `1` or `2`, do
  not extract "to see what's inside", do not extract into a sandbox
  directory as a workaround, and do not retry with a different tool to
  bypass the gate. Only the user's explicit instruction, after seeing
  the findings, overrides a block. `extract` refusing (exit `1`)
  counts the same: do not fall back to `unzip`/`tar` to get around it.
- **Extract only through the controlled path.** When extraction is
  approved, use `unpackvet extract <file> --to <explicit-dir>
  --policy strict` (add `--json` to parse the result: `status`
  `extracted`/`refused`/`failed`, per-file SHA-256). Do not use a
  generic extractor for archives you did not create, and do not add
  `--overwrite`, `--no-nested`, looser limits or a weaker policy
  unless the user explicitly asks — each loosens a named protection.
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
  "version": "0.5.18",
  "file": "downloads.zip",
  "format": "zip",
  "entries": 128,
  "total_uncompressed": 104857600,
  "total_compressed": 5242880,
  "verdict": "block",
  "status": "structural_findings_present",
  "coverage": {"structure": "checked", "contents": "not_checked",
               "crc": "not_checked", "nested_archives": "checked",
               "sizes": "declared_only"},
  "fail_on": "high",
  "policy": "default",
  "nested": {"checked": 1, "unchecked": 0},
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

- `findings[].severity`: `info | warn | high | critical` (`info` = recursively checked-clean nested archive; inner findings carry `outer!inner` entry paths).
  At or above `fail_on` (default `high`) ⇒ exit `1` ⇒ block.
- `status`: `no_structural_findings` | `structural_findings_present`
  | `not_checked` (nothing was checked). Never paraphrase
  `no_structural_findings` as "safe".
- `coverage`: what was actually checked
  (`structure`/`contents`/`crc`/`nested_archives`/`sizes`; values
  such as `checked`, `not_checked`, `outer_only`, `declared_only`,
  `measured_stream`, `partial`, `not_applicable`, `none`).
  `nested_archives` is `checked`/`partial`/`not_checked`
  (`--no-nested`); `contents` is `not_checked` by default,
  `scanned_external` only when a requested `--content-scan`
  covered every entry, else `partial` (see `content_scan`
  accounting: status/scanners/entries_scanned/
  entries_not_scanned/matches); top-level ZIP CRCs are
  `not_checked` and ZIP/TAR sizes `declared_only`, while
  compressed-TAR CRCs are `checked` and sizes `measured_stream`.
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
- `--policy default|strict|strict-ci|windows|linux|agent|release`
  bundles threshold, ratio ceiling and per-code severity adjustments
  (`strict` is strictest; `agent` fails on warn and escalates
  unchecked-nested/unknown-inner/encoding/executable warnings to
  high). Explicit `--fail-on`/`--max-ratio` override the preset;
  the report echoes `policy`.
- Nested recursion is on by default (depth 3, 64 MiB/archive,
  256 MiB total, 128 archives). `--nested-depth N` adjusts depth;
  `--no-nested` turns it off — do not turn it off to make a blocked
  archive pass.
- `--sarif` emits SARIF 2.1.0 instead of JSON (same exit codes),
  for code-scanning consumers.

## Finding codes

| Code | Default severity | Agent action |
| ---- | ---------------- | ------------ |
| `PATH_TRAVERSAL` | critical | Block. Entry escapes the extraction directory (Zip-Slip). |
| `SYMLINK` | warn; high if target escapes | High: block. ZIP targets are read from the data region and resolved against the link's directory. |
| `SYMLINK_UNVERIFIED`/`HARDLINK_UNVERIFIED` | high | Block. Target unreadable/unverifiable — never assumed internal. |
| `BUDGET_EXCEEDED` | high | Block. Resource budget exceeded; the check did not finish — not a pass. |
| `LOCAL_HEADER_MISMATCH`/`SIZE_MISMATCH`/`DATA_CORRUPT`/`DATA_UNVERIFIED` | high | Block. Deep-mode (`--verify-data`) data verification failures. |
| `HARDLINK` | warn; high if target absolute or contains `..` | High: block. Warn: surface it. |
| `LINK_THROUGH` | high | Block. Entry under a symlinked directory may write through the link. |
| `SPECIAL_FILE` | high | Block. Device/FIFO/socket node; never extract as root. |
| `SETUID` | high | Block. setuid/setgid bits may escalate privileges when run. |
| `ABSOLUTE_PATH` | high | Block. Entry would write to an absolute path. |
| `BOMB_RATIO` | high; critical past the 4 GiB compressed-stream cap | Block. Possible decompression bomb. |
| `LONG_PATH` | warn | Warn; path too long for Windows extraction. |
| `UNSUPPORTED_FORMAT` | high, exit 2 | xz/zstd-compressed TAR, RAR/7z etc. not supported; never treat as checked. |
| `GZIP_INNER_UNKNOWN` / `BZIP2_INNER_UNKNOWN` | warn | Single-file gzip/bzip2, inner type unknown; whole stream verified and size measured, but only the outer layer was checked — re-check the inner file after decompressing. |
| `MALWARE_DETECTED` | critical (`--content-scan`) | Block. External ClamAV flags entry contents as malware. |
| `YARA_MATCH` | high (`--content-scan`) | Block. External YARA rule matches entry contents. |
| `CONTENT_NOT_SCANNED` | high (`--content-scan`) | Block. Entry/inner contents were not scanned; not scanned is not clean. |
| `CONTENT_SCAN_ERROR` | high (`--content-scan`) | Block. External scanner errored/timed out; results incomplete. |
| `CONTENT_SCAN_UNAVAILABLE` | critical, exit 2 (`--content-scan`) | Stop. Requested scanner/rules unavailable; contents not scanned. |
| `ENCRYPTED` | high | Block. Contents cannot be verified before extraction. |
| `DOUBLE_EXTENSION` | high | Block; likely type disguise (`invoice.pdf.exe`). |
| `EXECUTABLE` | warn | Warn; list the executables/scripts. Never run them. |
| `NESTED_ARCHIVE` | info if recursively checked, warn if not | Info: inner was checked, obey the merged `outer!inner` findings. Warn: inner unreadable/unsupported/encrypted or `--no-nested` — do not extract the inner archive unchecked. |
| `NESTED_LIMIT` | warn | Inner over recursion depth/size/budget limits, unchecked. Surface it; do not extract that inner archive without a separate check. |
| `CRC_MISMATCH` | high | Block. Nested ZIP entry content does not match its CRC (corrupt/tampered). |
| `UNSUPPORTED_ENTRY` | warn | Unknown entry type (e.g. TAR sparse); `extract` refuses it. |
| `CASE_COLLISION` | high | Block; entries collide on case-insensitive filesystems. |
| `NORMALIZATION_COLLISION` | high | Block; same name in different Unicode spellings (NFC/NFD), collide on normalization-insensitive filesystems (macOS APFS). |
| `WINDOWS_NAME_COLLISION` | high | Block; same path on Windows after trailing dot/space stripping (`a.txt` vs `a.txt.`), overwrite each other on Windows. |
| `VCS_METADATA` | warn | Warn; entry path contains `.git`/`.hg`/`.svn` metadata (incl. `.GIT/`, `.git./`) — extracting into an existing repo can plant hooks or rewrite repo config so later git/hg commands run archive code. Do not extract into an existing repository; `strict`/`agent`/`release` escalate to high and block. |
| `AUTORUN_CONFIG` | warn | Warn; entry is auto-run configuration (`.vscode/tasks.json`, `.devcontainer/`, autostart/LaunchAgents/systemd user/Windows Startup/cron, shell startup files, `.envrc`, PowerShell profiles, Python startup hooks `sitecustomize.py`/`usercustomize.py` and `site-packages` `*.pth`, editor startup config `.vimrc`/`nvim/init.lua`/`.emacs.d/init.el` and `.vim/plugin`/`nvim/plugin` scripts, session/terminal startup config `.xprofile`/`.tmux.conf`/`.screenrc`, debugger/REPL startup config `.gdbinit`/`.lldbinit`/`.irbrc`/`.Rprofile`/`.julia/config/startup.jl`/`.ipython/profile_*/startup/*.py`, window-manager/desktop-session startup config sway/i3 `config`, `hypr/hyprland.conf`, `bspwm/bspwmrc`, `awesome/rc.lua`, `qtile/config.py`, `xmonad/xmonad.hs`, `openbox/autostart`, `.fluxbox/startup`, `.xsessionrc`, database-client/Jupyter startup config `.psqlrc`/`.sqliterc`/`.mongorc.js`/`.duckdbrc`/`.jupyter/jupyter_*_config.py`, browser native-messaging host manifests `NativeMessagingHosts/*.json`/`native-messaging-hosts/*.json`, web-server per-directory config `.htaccess`/`.user.ini`/`web.config`, system event-hook scripts `profile.d/*.sh`, `logrotate.d/*`, `udev/rules.d/*.rules`, `dbus-1/services/*.service`, `NetworkManager/dispatcher.d/*`, dot-free names under `network/if-up.d` etc., `etc/crontab`, and system maintenance/auth hooks `apt.conf.d`, `pacman`/`libalpm` hooks, `grub.d`, `kernel/postinst.d`, `initramfs-tools` hooks/scripts, `letsencrypt` renewal-hooks, dhclient hooks, `ppp/ip-up.d`, `libvirt` hooks, `polkit-1/rules.d`, `pam.d`, `sudoers.d`, `modprobe.d`, `modules-load.d`, `ld.so.preload`, `ld.so.conf.d`, `systemd/system` units and generators, `xdg/autostart`, `etc/anacrontab`, `etc/profile`) that executes without manual launch once in place. Read its commands before extracting into a home directory or project root; `strict`/`agent`/`release` escalate to high and block. |
| `CREDENTIAL_PLANT` | warn | Warn; entry is an SSH access-planting file (`authorized_keys`, `.ssh/config` ProxyCommand, `.ssh/rc`, `.ssh/environment`, `.ssh/known_hosts`) that grants SSH login or runs commands once extracted into a home directory. Do not extract into a home directory; `strict`/`agent`/`release` escalate to high and block. |
| `AGENT_CONFIG_PLANT` | warn | Warn; entry is AI agent tool config (`.mcp.json`, `.claude/settings.json` hooks/allow rules, `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/config.toml`, `.gemini/settings.json`) that defines commands the tool will launch, hooks, or allow rules once extracted into a project/home directory; commands from the archive may run when the project is opened with the agent (some tools ask for approval before starting an MCP server). Read the commands/hooks/allow rules it defines before extracting into a project; `strict`/`agent`/`release` escalate to high and block. |
| `TOOL_CONFIG_PLANT` | warn | Warn; entry is developer-tool config (`.gitconfig`/`.config/git/config`, `.aws/config` `credential_process`, `.docker/config.json` `credsStore`, `.kube/config` exec plugin, `.cargo/config.toml` `rustc-wrapper`, `.yarnrc.yml` `yarnPath`, `.npmrc`, `.gradle/init.gradle`, `.terraformrc`, `.gnupg/gpg-agent.conf`) that names a command the tool will run later or redirects dependency/credential sources once extracted into a home/project directory. Read the commands and source addresses it defines before extracting into place; `strict`/`agent`/`release` escalate to high and block. |
| `DUPLICATE_ENTRY` | warn | Warn; same canonical extraction path (`./a.txt` = `a.txt`); later entries silently overwrite earlier ones. |
| `PATH_CONFLICT` | high | Block; directory and file claim one path (`d/` + `d`) or entry under a file (`a` + `a/b.txt`); extraction depends on order/tool. |
| `WINDOWS_RESERVED` | warn | Warn; extraction on Windows will fail or rename. |
| `ENCODING_LEGACY` | warn | Show `preview`; ask/confirm filename encoding for extraction. |
| `BIDI_SPOOF` | high | Block; displayed name/extension may be visually swapped (RTLO). |
| `CONTROL_CHARS` | high | Block; control characters in name (terminal injection). |
| `INVISIBLE_CHARS` | high | Block; invisible format characters in name — displayed name is not the real name. |

## MCP mode

MCP hosts can run `unpackvet mcp` (stdio) and call the read-only
`check_archive {path, max_ratio?, fail_on?, policy?, nested?, nested_depth?}` tool instead of shelling out. The MCP server has no extract tool; extraction stays CLI-only.
It returns the same JSON report: `verdict: "block"` is a normal
result (not a tool error) and means stop; `isError: true` means
unchecked (unsupported/corrupt/unreadable) and also means stop.
See [docs/mcp.md](docs/mcp.md).

## Nested archives

Nested archives are checked recursively by default: inner findings
appear with `outer!inner` entry paths and count toward the verdict,
`nested: {checked, unchecked}` reports the counts, and a checked-clean
inner archive is an `info` finding. `NESTED_ARCHIVE` at `warn` or
`NESTED_LIMIT` means that inner archive was **not** checked
(unreadable, unsupported format, encrypted, over the recursion
limits, or `--no-nested`) — surface it and do not extract that inner
archive without a separate `unpackvet check`. Detection inside
ZIP/TAR is by entry-name extension plus content magic; an archive
disguised under a non-archive name is not recursed into.

## Scope limits to state honestly

- ZIP, TAR (uncompressed, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`)
  and single-file gzip/bzip2 only. xz/zstd-compressed TAR,
  RAR/7z (and anything else)
  returns exit `2` — report that as "unsupported, unchecked", never
  as a pass.
- `check` never extracts to disk (`.tar.gz`/`.tar.bz2` is
  stream-decompressed in memory only, per-member CRC/ISIZE verified,
  4 GiB stream cap). `extract` writes only under its hard rules
  (see README) and is not antivirus: contents are not scanned for
  malware by default; `--content-scan clamav|yara|both` delegates
  to an external scanner (private temp dir, deleted after;
  missing scanner = exit 2, unscanned entries block). Verdicts
  are the external tool's; scanned-clean is not a safety
  guarantee. MCP never scans. Not affiliated with WinRAR or 7-Zip.
- Top-level ZIP checking reads the central directory's declared
  values (nested bodies are read and CRC-verified; `extract`
  verifies every entry's size/CRC while writing). Hard limits:
  2 GiB file, 1,000,000 entries, 64 KiB names; split ZIPs unsupported.
- If `unpackvet` is not installed, say so and ask before extracting
  unchecked; do not silently skip the gate. Build from source with
  `cargo build --release` if the user approves.
