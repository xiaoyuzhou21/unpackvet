**🌐 语言 / Language：[简体中文](README.zh-CN.md) · English** · 中文界面：`unpackvet --lang zh --help`（默认跟随 locale，中文 locale 自动中文）

# unpackvet

> Vet an archive **before** you extract it.
>
> 解压之前，先给压缩包做一次体检：只读检查 ZIP / TAR / `.tar.gz` / `.tar.bz2` 的路径穿越、链接逃逸、解压炸弹、双扩展名伪装与 GBK 中文乱码，嵌套包递归体检；确需解压时用受控的 `unpackvet extract --policy strict`。**ok ≠ 安全**。完整中文说明见 [README.zh-CN.md](README.zh-CN.md)。

[![CI](https://img.shields.io/github/actions/workflow/status/xiaoyuzhou21/unpackvet/ci.yml?branch=main&label=CI)](https://github.com/xiaoyuzhou21/unpackvet/actions)
[![Release](https://img.shields.io/github/v/release/xiaoyuzhou21/unpackvet)](https://github.com/xiaoyuzhou21/unpackvet/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![xiaoyuzhou21/unpackvet MCP server](https://glama.ai/mcp/servers/xiaoyuzhou21/unpackvet/badges/score.svg)](https://glama.ai/mcp/servers/xiaoyuzhou21/unpackvet)

**Small single binary · read-only check + controlled extract · ZIP + TAR + `.tar.gz`/`.tgz` + `.tar.bz2`/`.tbz2` + single-file gzip/bzip2 · optional ClamAV/YARA content-scan integration · JSON + exit codes for agents/CI.** Install: grab a [release binary](https://github.com/xiaoyuzhou21/unpackvet/releases) (Linux/macOS/Windows), or `git clone https://github.com/xiaoyuzhou21/unpackvet && cd unpackvet && cargo build --release --locked`

`unpackvet` is a small pre-extraction checker **and** controlled
extractor for ZIP, TAR (uncompressed, `.tar.gz`/`.tgz` and
`.tar.bz2`/`.tbz2`) and single-file gzip/bzip2 archives. `check`
(the default) is read-only: a `.tar.gz`/`.tar.bz2` is
stream-decompressed in memory only (never written to disk) and its
entries get the full TAR checks; nested archives are checked
recursively. Optionally (`--content-scan clamav|yara|both`) entry
contents can be handed to an external ClamAV/YARA scanner you
installed, with the result folded into the same report and gate —
unpackvet itself is still not antivirus (see below). It inspects entry names, links, sizes and
structure, and reports the things that tend to bite *after*
extraction: path traversal (Zip-Slip), escaping symlinks/hardlinks,
write-through-link entries, device/FIFO special files,
setuid/setgid bits, decompression-bomb ratios, nested archives,
double-extension disguises, case collisions, Windows reserved names,
and ZIP filenames without a UTF-8 flag that are probably legacy-encoded
(GBK/Big5/Shift_JIS/EUC-KR), with a decoded preview.

When you do extract, `unpackvet extract <archive> --to <dir>
--policy strict` vets the archive itself and extracts under hard
limits (no traversal, no link restoration, no device/setuid, entry/
size/depth caps, no overwrite by default, ZIP CRC verified, failure
cleanup) — see [Safe extraction](#safe-extraction-extract).

It is built to be used as a gate: a human runs it before extracting a
download, and an AI agent or CI job runs it with `--json` and obeys the
exit code before any extraction step — or lets `extract --policy
strict` be the extraction step.

## Desktop app (no command line, direct install)

Drag a ZIP/TAR/gzip/bzip2 archive in for a read-only pre-extraction check: path traversal, link escapes, zip bombs, double-extension disguises, legacy-encoding filename mojibake. The app never extracts and never modifies the file (controlled extraction is CLI-only: `unpackvet extract --policy strict`).

**[⬇️ Download the desktop app (v0.5.18, same Release as the CLI)](https://github.com/xiaoyuzhou21/unpackvet/releases/tag/v0.5.18)**: macOS `.dmg` / Windows `setup.exe` / Linux `.deb` (plus a portable AppImage) — double-click to install, no tar.gz unpacking. Unsigned build (no certificate bought): macOS right-click → Open on first launch; Windows SmartScreen → More info → Run anyway. Intel Mac not covered yet. See [app/README.md](app/README.md) (Chinese).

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

> Please install unpackvet for me: download the build for my OS from the latest Release at https://github.com/xiaoyuzhou21/unpackvet, verify its SHA256, put it on my PATH, run `unpackvet --version` to verify, then tell me how to use it (in one line: inspect an archive before extracting it: `unpackvet check <file.zip>`, extract safely with `unpackvet extract <file.zip> --to <dir> --policy strict`).

## What unpackvet is — and is not

unpackvet covers two slices of the archive workflow: the
**pre-extraction check** (`check`, the default, read-only) and
**controlled extraction** (`extract`, explicit opt-in). To be explicit:

- ✅ **`check` never extracts.** The check command (and the MCP
  server) never extracts to disk or modifies archive contents
  (`.tar.gz`/`.tar.bz2` is stream-decompressed in memory only), and
  by default writes nothing. The one documented exception: with
  `--content-scan` entry contents are written to a private temp
  directory (0700, generated names) for the external scanner and
  deleted afterwards. Extraction happens only through the explicit
  `extract` command, under the hard rules below — never as a side
  effect of checking.
- ❌ **Not antivirus.** By default it does not scan file contents
  for malware and makes no claim that an archive is "safe" — only
  that its structure did or did not trip the checks below.
  `--content-scan clamav|yara|both` delegates content scanning to
  an external scanner you installed; verdicts come from that tool,
  a missing scanner is reported `CONTENT_SCAN_UNAVAILABLE` (exit
  `2`, never pretend-clean), and unscanned entries block as
  `CONTENT_NOT_SCANNED`. **ok ≠ safe**, with or without a scan.
- ❌ **ZIP, TAR (uncompressed, `.tar.gz`/`.tgz` and
  `.tar.bz2`/`.tbz2`) and single-file gzip/bzip2 only** (check and
  extract). Compressed TAR is stream-decompressed in memory for
  the check (never to disk) with stream CRCs verified (gzip
  CRC32/ISIZE/FHCRC per member; bzip2 block CRC + combined CRC,
  hand-written zero-dependency decoder), and entries get the full
  TAR checks; trailing garbage or a glued-on second archive is
  refused (exit code `2`), concatenated gzip/bzip2 streams are
  decoded in sequence, and legacy randomised bzip2 blocks are
  refused explicitly. xz/zstd-compressed TAR, RAR and 7z are
  **not** supported; they are reported as `UNSUPPORTED_FORMAT`
  with exit code `2`, never silently passed. Single-file
  gzip/bzip2 is verified as a whole stream (CRC, measured
  decompressed size) and vetted at the outer layer; if the inner
  content is itself an archive it is checked recursively (below),
  otherwise inner contents are not checked.
- ❌ **Not affiliated with WinRAR or 7-Zip**, or with any other archiver.

## Status

v0.5.18 — **system maintenance/auth hooks join
`AUTORUN_CONFIG`** (the warn-level auto-run check now also
flags system maintenance/auth hooks (DPkg hooks in `apt.conf.d` and `Exec` in `pacman`/`libalpm` hooks run during package transactions; `grub.d` scripts are run by `grub-mkconfig`; `kernel/postinst.d` etc. run via run-parts at kernel install; `initramfs-tools` hooks/scripts run when generating/booting the initramfs; `letsencrypt` renewal-hooks run at certificate renewal; dhclient hooks are sourced and `ppp/ip-up.d` etc. run via run-parts; `libvirt` hooks run on VM events; `polkit-1/rules.d` JavaScript is executed by polkitd; `pam_exec.so` in `pam.d` runs at authentication; `sudoers.d` grants sudo rights; `install` directives in `modprobe.d` and `modules-load.d` load kernel modules; `ld.so.preload` injects a shared library into every dynamically linked program and `ld.so.conf.d` redirects the library search path; `systemd/system` units and generators run at boot/login; `xdg/autostart` entries run at desktop login; `etc/anacrontab` runs on schedule; `etc/profile` and other system shell startup files run in every login shell, mostly as root; `hooks/*.hook` without the `pacman.d`/`libalpm` layer, `rules.d/*.rules` without the `polkit-1` layer, `hooks/qemu` without the `libvirt` layer, dotted names in `kernel/postinst.d` and `sudoers.d`, non-`.conf` files in `modprobe.d`, and a bare `profile`/`anacrontab` are not flagged). Same contract as
the rest of `AUTORUN_CONFIG`: warn by default (a system
backup is legitimate), `strict`/`agent`/`release` escalate
to high and block, in `extract` too. Demo page mirrors the
check.)
v0.5.17 — **system event-hook scripts join
`AUTORUN_CONFIG`** (the warn-level auto-run check now also
flags `profile.d/*.sh` (sourced at login), `logrotate.d/*`
and `etc/logrotate.conf` (postrotate/prerotate at log
rotation), `udev/rules.d/*.rules` (`RUN+=` on device
events), `dbus-1/services/*.service` (`Exec=` on D-Bus
activation), `NetworkManager/dispatcher.d/*` (on network
changes), dot-free names under `network/if-up.d` etc.
(run-parts on interface up/down) and `etc/crontab` — mostly
executed as root once in place. Only the auto-loaded names
and locations count: non-`.sh` files in `profile.d`,
`rules.d/*.rules` without the `udev` layer,
`services/*.service` without the `dbus-1` layer,
`dispatcher.d/*` without the `NetworkManager` layer and
dotted names in `if-up.d` are not flagged. Same contract as
the rest of `AUTORUN_CONFIG`: warn by default (a system
backup is legitimate), `strict`/`agent`/`release` escalate
to high and block, in `extract` too. Demo page mirrors the
check.)
v0.5.16 — **web-server per-directory config joins
`AUTORUN_CONFIG`** (the warn-level auto-run check now also
flags `.htaccess` (Apache), `.user.ini` (PHP CGI/FPM) and
`web.config` (IIS): extracted into a site directory, the
server reads them automatically on the next request, and
they can map files to a CGI/PHP handler or handlers/modules,
or use `auto_prepend_file` to run code from the archive
before every request — whether they take effect depends on
the server's AllowOverride/feature-delegation settings. Only
those three exact auto-read names count: `.htpasswd` (a plain
credential store), `.htaccess.bak`/`web.config.bak` backups
and `nginx.conf` (never auto-loaded from a site directory)
are not flagged. Same contract as the rest of
`AUTORUN_CONFIG`: warn by default (a site backup is
legitimate), `strict`/`agent`/`release` escalate to high and
block, in `extract` too. Demo page mirrors the check.)
v0.5.15 — **browser native-messaging host manifests join
`AUTORUN_CONFIG`** (the warn-level auto-run check now also
flags `.json` manifests under `NativeMessagingHosts/` (Chrome/
Chromium/Brave/Edge) and `native-messaging-hosts/` (Firefox):
the manifest's `path` names a local program the browser
launches automatically when an extension connects, with no
manual launch. Only those browser-scanned directories count:
an extension's own `manifest.json` elsewhere and non-JSON
files in those directories are not flagged. On Windows the
manifest location comes from the registry and can be any
path, so it cannot be recognised by path and is not claimed
as covered. Same contract as the rest of `AUTORUN_CONFIG`:
warn by default (a home backup is legitimate),
`strict`/`agent`/`release` escalate to high and block, in
`extract` too. Demo page mirrors the check.)
v0.5.14 — **database-client/Jupyter startup config joins
`AUTORUN_CONFIG`** (the warn-level auto-run check now also
flags `.psqlrc` (`\!`), `.sqliterc`/`.duckdbrc` (`.shell`)
and `.mongorc.js`/`.mongoshrc.js` (JavaScript), which run
automatically when the client starts, and
`.jupyter/jupyter_*_config.py`, Python executed when the
Jupyter server starts. Only auto-loaded names and positions
count: a bare `jupyter_server_config.py` (not under
`.jupyter`), `jupyter_*_config.json` (plain settings) and
`.pgpass` (a plain credential store) are not flagged. Same
contract as the rest of `AUTORUN_CONFIG`: warn by default (a
dotfiles backup is legitimate), `strict`/`agent`/`release`
escalate to high and block, in `extract` too. Demo page
mirrors the check.)
v0.5.13 — **window-manager/desktop-session startup config
joins `AUTORUN_CONFIG`** (the warn-level auto-run check now
also flags sway/i3 `config` and `hypr/hyprland.conf`, which
can `exec`/`exec-once` commands at login; the startup scripts
`bspwm/bspwmrc`, `awesome/rc.lua`, `qtile/config.py`,
`xmonad/xmonad.hs` (and `.xmonad/xmonad.hs`),
`openbox/autostart`/`autostart.sh`, `.fluxbox/startup` and
`herbstluftwm/autostart`, which run automatically when the
window manager starts; and `.xsessionrc`, sourced at
graphical login. Only auto-loaded names and positions count:
a bare `config`, `i3status/config` (status-bar settings),
`hypr/hyprpaper.conf` (wallpaper settings),
`openbox/rc.xml` (key bindings, not run at login) and
`.fluxbox/init` (plain settings) are not flagged. Same
contract as the rest of `AUTORUN_CONFIG`: warn by default (a
dotfiles backup is legitimate), `strict`/`agent`/`release`
escalate to high and block, in `extract` too. Demo page
mirrors it.)
v0.5.12 — **debugger/REPL startup config joins
`AUTORUN_CONFIG`** (the warn-level auto-run check now also flags
`.gdbinit` / `.config/gdb/gdbinit` / `.lldbinit`, which run
shell/python when the debugger starts, and interpreter/REPL
startup scripts `.irbrc` / `.pryrc`, `.Rprofile`,
`.julia/config/startup.jl`, `.octaverc`, `MATLAB/startup.m`,
`.ipython/profile_*/startup/*.py` and `ipython_config.py`, and
`.radare2rc` / `.rizinrc`. Only auto-loaded names and positions
count: a bare `gdbinit` / `startup.jl`, `startup.jl` in the
`.julia` root, `.ipython/startup` without a `profile_*` layer,
and history files like `.Rhistory` / `.irb_history` are not
flagged. Same contract as the rest of `AUTORUN_CONFIG`: warn by
default (a dotfiles backup is legitimate),
`strict`/`agent`/`release` escalate to high and block, in
`extract` too. Demo page mirrors it.)
v0.5.11 — **session/terminal startup config joins
`AUTORUN_CONFIG`** (the warn-level auto-run check now also flags
`.xprofile` / `.xsession` / `.xinitrc`, which run arbitrary
commands at graphical login or `startx`; `.tmux.conf` and
`tmux/tmux.conf`, whose `run-shell` executes when tmux starts;
and `.screenrc`, whose `exec` runs when screen starts. The
shell startup list also gains `.bash_logout` / `.zlogout`,
`.kshrc`, `.cshrc` / `.tcshrc` and `.login` / `.logout`. A bare
`tmux.conf` / `screenrc` and `.Xresources` / `.Xdefaults`
(resource settings only) are not flagged. Same contract as the
rest of `AUTORUN_CONFIG`: warn by default (a dotfiles backup is
legitimate), `strict`/`agent`/`release` escalate to high and
block, in `extract` too. Demo page mirrors it.)
v0.5.10 — **editor startup config joins `AUTORUN_CONFIG`** (the
warn-level auto-run check now also flags editor startup scripts
that run arbitrary commands when the editor opens: `.vimrc` /
`_vimrc` / `.gvimrc`, `nvim/init.lua` / `init.vim`, `.emacs` /
`.spacemacs`, `.emacs.d/init.el`, `.config/emacs/init.el`,
`.atom/init.js`, and plugin scripts under `.vim/plugin/` and
`nvim/plugin/`. Only positions an editor auto-loads count: a bare
`vimrc`, a plugin repo's root `plugin/*.vim`,
`.config/nvim/lua/*` (needs an explicit `require` from init) and
editor `settings.json` files are not flagged. Same contract as
the rest of `AUTORUN_CONFIG`: warn by default (a dotfiles backup
is legitimate), `strict`/`agent`/`release` escalate to high and
block, in `extract` too. Demo page mirrors it.)
v0.5.9 — **Python startup hooks join `AUTORUN_CONFIG`** (the
warn-level auto-run check now also flags `sitecustomize.py` /
`usercustomize.py` — Python imports them automatically at every
interpreter startup when they land on `sys.path` or in the user
site directory — and `*.pth` files directly inside
`site-packages`/`dist-packages`, whose `import` lines the `site`
module executes at startup. A `.pth` anywhere else is inert and
not flagged, nor are lookalike names like `my_sitecustomize.py`.
Same contract as the rest of `AUTORUN_CONFIG`: warn by default
(a venv/home backup is legitimate), `strict`/`agent`/`release`
escalate to high and block, in `extract` too. Demo page mirrors
it.)
v0.5.8 — **developer-tool config-planting warning** (new
warn-level `TOOL_CONFIG_PLANT`: `.gitconfig`/`.config/git/config`,
`.aws/config` (`credential_process`), `.docker/config.json`
(`credsStore`), `.kube/config` (exec credential plugin),
`.cargo/config.toml` (`build.rustc-wrapper`), `.yarnrc.yml`
(`yarnPath`), `.npmrc`, `.gradle/init.gradle`, `.terraformrc` and
`.gnupg/gpg-agent.conf` name a command the tool will run later,
or redirect dependency/credential sources, once extracted into a
home/project directory — the next ordinary tool run may execute
a command from the archive. A dotfiles/project backup
legitimately carries these, so this warns by default instead of
hard-refusing, and the `strict`/`agent`/`release` presets
escalate it to high and block, in `extract` too. Plain
credential stores (`.aws/credentials`/`.git-credentials`/
`.netrc`) are not flagged. SARIF rule registered; demo page
mirrors it.)
v0.5.7 — **AI agent config-planting warning** (new warn-level
`AGENT_CONFIG_PLANT`: `.mcp.json`, `.claude/settings.json`
(hooks + permission allow rules), `.cursor/mcp.json`,
`.vscode/mcp.json`, `.codex/config.toml` (`mcp_servers`) and
`.gemini/settings.json` define commands the tool will launch,
hooks or allow rules once extracted into a project/home
directory, so commands from the archive may run when the
project is opened with the agent — some tools ask for approval
before starting an MCP server first. A project/dotfiles backup
legitimately carries these, so this warns by default instead of
hard-refusing, and the `strict`/`agent`/`release` presets
escalate it to high and block, in `extract` too. Plain
instruction text (`CLAUDE.md`/`AGENTS.md`/`.cursor/rules/*`) is
not flagged. SARIF rule registered; demo page mirrors it.)
v0.5.6 — **SSH access-planting warning** (new warn-level
`CREDENTIAL_PLANT`: `authorized_keys`, `.ssh/config`
(`ProxyCommand`), `.ssh/rc`, `.ssh/environment` and
`.ssh/known_hosts` grant SSH login or run commands once
extracted into a home directory. A home backup legitimately
carries `.ssh`, so this warns by default instead of
hard-refusing, and the `strict`/`agent`/`release` presets
escalate it to high and block, in `extract` too. Key files
themselves (`id_ed25519`, `id_rsa.pub`) are not flagged. SARIF
rule registered; demo page mirrors it.)
v0.5.5 — **auto-run configuration warning** (new warn-level
`AUTORUN_CONFIG`: entries that execute by themselves once
extracted into place — `.vscode/tasks.json` (a task can be set
to run when the folder is opened), `.devcontainer/` lifecycle
commands, `.config/autostart/*.desktop`, `LaunchAgents`/
`LaunchDaemons` plists, `systemd/user/` units, the Windows
Startup folder, `cron.d`-style jobs, shell startup files
(`.bashrc`/`.zshrc`/…), fish startup config, `.envrc` and
PowerShell profiles. A dotfiles/home backup legitimately
carries these, so this warns by default instead of
hard-refusing, and the `strict`/`agent`/`release` presets
escalate it to high and block, in `extract` too.
`.vscode/settings.json`/`launch.json`, `.github/workflows/*`
and `Makefile`/`package.json` are not flagged. SARIF rule
registered; demo page mirrors it.)
v0.5.4 — **version-control metadata warning** (new warn-level
`VCS_METADATA`: an entry path containing a `.git`/`.hg`/`.svn`
component — case variants like `.GIT/` and the Windows-stripped
`.git./` count too — can plant executable hooks (`.git/hooks/*`,
`[hooks]` in `.hg/hgrc`) or rewrite repo config
(`core.fsmonitor`/`hooksPath` in `.git/config`) when extracted
into an existing repository, so later git/hg commands may run
code from the archive. Normal source archives carry no `.git`,
so false positives are rare; a deliberate full-repo restore is
legitimate, so this warns by default instead of hard-refusing,
and the `strict`/`agent`/`release` presets escalate it to high
and block, in `extract` too. `.gitignore`, `.gitmodules` and
`.github/` are not flagged. SARIF rule registered; demo page
mirrors it.)
v0.5.3 — **Windows trailing-dot/space collisions blocked** (new
high `WINDOWS_NAME_COLLISION`: Windows strips trailing dots and
spaces from every path component, so `a.txt` + `a.txt.` — or
`a.txt `, `dir./x.txt` + `dir/x.txt` — are one path on Windows
and overwrite each other; previously the pair only drew a warn
for the trailing character and `extract` let it through, so on
Windows the second copy silently overwrote the first under
`--overwrite` or failed mid-extraction. `extract` now refuses
such pairs except under `--policy linux` (info there; on a
Windows host it still refuses, since Win32 strips regardless
of policy); a lone trailing dot/space stays warn-only, merging
directories are not flagged. `extract` also refuses a
directory/file pair differing only by case, matching `check`.)
v0.5.2 — **canonical-path collisions and file/directory conflicts**
(entries that land on the same extraction path once `./` and empty
segments are dropped — `./a.txt` + `a.txt`, `x/./y.txt` + `x/y.txt` —
now report `DUPLICATE_ENTRY` in `check` instead of a clean `ok` that
`extract` then refused; new high `PATH_CONFLICT` for a directory and
a file claiming one path `d/` + `d`, or an entry under a file
`a` + `a/b.txt`, where extraction depends on entry order and tool).
v0.5.1 — **Unicode normalization collisions blocked** (new high
`NORMALIZATION_COLLISION`: NFC vs NFD spellings of the same name
collide on macOS APFS/HFS+; `extract` refuses them except under
`--policy linux`, which reports them as info; hand-written NFD
keys from a Unicode 15.0 canonical-decomposition table, no new
dependency, compatibility forms not folded). Fixes issue #4.
v0.5.0 — **bzip2 support** (`.tar.bz2`/`.tbz2` and single-file
`.bz2` in check + extract + nested recursion; hand-written
zero-dependency decoder, block + combined CRC verified,
concatenated streams in sequence, trailing garbage refused) and
**optional external content scanning** (`--content-scan
clamav|yara|both` on check and extract: private temp dir,
deleted after; missing scanner/rules = `CONTENT_SCAN_UNAVAILABLE`
exit 2, unscanned entries = `CONTENT_NOT_SCANNED` blocking,
matches = `MALWARE_DETECTED`/`YARA_MATCH`; JSON `content_scan`
accounting and `coverage.contents: "scanned_external"|"partial"`;
unpackvet itself remains not antivirus).
v0.4.1 — **invisible-character names blocked** (new high
`INVISIBLE_CHARS`: zero-width space/BOM/soft hyphen/tag chars in a
name; ZWNJ/ZWJ joining and direction marks stay unflagged;
`extract` hard-refuses them) and the **Windows reserved-name list
completed** (`CONIN$`/`CONOUT$`, superscript `COM¹`–`COM³`/
`LPT¹`–`LPT³`).
v0.4.0 — **ZIP symlink targets really resolved** (escaping or
unverifiable targets are high and block by default),
**`check --verify-data` deep verification** (local/central header
agreement, actual size + CRC32 per entry, real bytes recorded in
`coverage`/`verify_data`), **resource budgets** (input/entries/
depth/links/findings/report/time/verify-output; breach =
`BUDGET_EXCEEDED`, never a silent ok), and a complete
**upload-sarif Code Scanning example**
([docs/examples/github-action-sarif.md](docs/examples/github-action-sarif.md)).
v0.3.0 — **controlled safe extraction** (`unpackvet extract
<archive> --to <dir> --policy strict`: vets itself first, hard
refusals for traversal/absolute paths/link restoration/device/
FIFO/setuid/encrypted/duplicate entries, entry/total/per-file/
depth limits, no overwrite by default, ZIP CRC32 verified,
same-handle SHA-256 before/after, failure cleanup), **recursive
nested-archive checking** on by default in `check` (depth 3,
64 MiB per archive, 256 MiB total, 128 archives; `--no-nested`
off; inner findings as `outer!inner` paths; JSON `nested`
counts; new codes `NESTED_LIMIT`/`CRC_MISMATCH`/
`UNSUPPORTED_ENTRY`), and a **`strict` policy preset** (warnings
block; tighter extract limits; executable bits stripped).
v0.2.0 added SARIF 2.1.0 output, policy presets and the GitHub
Action; v0.1.8 full `.tar.gz`/`.tgz` vetting. Legacy
filename-encoding guess (GBK/Big5/Shift_JIS/EUC-KR),
special-file/setuid/link-through checks, MCP server mode
(`unpackvet mcp`, read-only `check_archive` tool with optional
`nested`/`nested_depth`; see [docs/mcp.md](docs/mcp.md)) and the
bilingual interface (`--lang zh|en`, locale-following by default)
carry over.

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
unpackvet check <file> [--json|--sarif] [--policy PRESET] [--verify-data] [--content-scan clamav|yara|both] [--max-ratio N] [--fail-on LEVEL] [--no-nested] [--nested-depth N] [--lang zh|en]
unpackvet extract <file> --to <dir> [--policy strict] [--overwrite] [--json] [--content-scan clamav|yara|both] [--max-files N] [--max-total-size SIZE] [--max-file-size SIZE] [--max-depth N] [--no-nested] [--lang zh|en]
unpackvet mcp [--lang zh|en]   # MCP server (stdio, read-only check_archive)
```

| Option          | Meaning                                                                 |
| --------------- | ----------------------------------------------------------------------- |
| `--json`        | Emit machine-readable JSON (single line) instead of the human report.   |
| `--sarif`       | Emit SARIF 2.1.0 (rules = finding codes; levels error/warning/note) for GitHub code scanning and similar. `--format human\|json\|sarif` is equivalent. Exit codes unchanged; parse errors emit a failed-invocation SARIF log, never a pass shape. |
| `--policy PRESET` | Policy preset `default\|strict\|strict-ci\|windows\|linux\|agent\|release`: bundles the gate threshold, ratio ceiling and per-code severity adjustments (table below); for `extract` it also sets the default limits. Explicit `--fail-on`/`--max-ratio` override the preset. The report echoes `policy`. |
| `--max-ratio N` | Flag entries/archives whose uncompressed:compressed ratio exceeds `N`. Default follows the preset (100 for `default`); only entries (or archives) with at least 10 MiB uncompressed are flagged. |
| `--fail-on LEVEL` | Findings at or above this severity fail the gate (`verdict` `block`, exit `1`): `info\|warn\|high\|critical`, default follows the preset (`high` for `default`). |
| `--no-nested` | Turn off recursive nested-archive checking (inners reported as unchecked `NESTED_ARCHIVE` warnings, `coverage.nested_archives: "not_checked"`). |
| `--nested-depth N` | Nested recursion depth limit, 0–10 (default 3). Per-archive cap 64 MiB, total budget 256 MiB, at most 128 nested archives; over-limit inners are `NESTED_LIMIT` warnings and coverage becomes `partial`. |
| `--content-scan clamav\|yara\|both` | Optional external content scanning (off by default; check + extract). Entry contents (nested inners separately) go to a private temp dir (0700, generated names, deleted after) and are scanned by external `clamscan`/`yara`; results fold into findings, `content_scan` JSON accounting and `coverage.contents` (`scanned_external` only when every entry was scanned, else `partial`). Missing scanner/rules: `CONTENT_SCAN_UNAVAILABLE`, exit `2`. Encrypted/over-cap (256 MiB per entry, 512 MiB total)/inner-not-separately-scanned: `CONTENT_NOT_SCANNED` (high). Matches: `MALWARE_DETECTED` (critical) / `YARA_MATCH` (high). Extract refuses on any incomplete scan or match. MCP never scans. |
| `--yara-rules FILE` | YARA rules file (required for `--content-scan yara\|both`). |
| `--clamscan-path PATH` / `--yara-path PATH` | Scanner program location when not on `PATH` (defaults `clamscan` / `yara`). |
| `--scan-timeout SECS` | Per-scanner timeout (default 300); a timeout is `CONTENT_SCAN_ERROR`, never clean. |
| `--lang zh\|en` | Interface language for help, the human report and errors. Explicit `--lang` wins (any position); without it the locale decides (`LC_ALL` > `LC_MESSAGES` > `LANG`; containing `zh` means Chinese, otherwise English). JSON field names always stay English; JSON values follow the language. |

### Exit codes

| Code | Meaning                                                                 |
| ---- | ----------------------------------------------------------------------- |
| `0`  | Check: no findings at or above `--fail-on` (default `high`; warnings may exist). Extract: extracted. |
| `1`  | Check blocked: at least one finding at or above `--fail-on`. Extract refused: nothing was written. Do not extract. |
| `2`  | Usage or parse error: bad arguments, unreadable file, unsupported or corrupt archive. Nothing was verified — treat as "unknown", not "safe". Extract failed mid-write: this run's writes were cleaned up. |

### Policy presets

| Preset | `--fail-on` | `--max-ratio` | Severity adjustments |
| --- | --- | --- | --- |
| `default` | `high` | 100 | none |
| `strict` | `warn` | 50 | broad warn→high (nested/unknown-inner/encoding/executable/encrypted/duplicate/case/windows/long-path/unsupported-entry); extract: tightest limits, Windows-name refusal, executable bits stripped |
| `strict-ci` | `warn` | 50 | none (any warning blocks) |
| `windows` | `high` | 100 | `WINDOWS_RESERVED`/`LONG_PATH`/`CASE_COLLISION` warn→high |
| `linux` | `high` | 100 | `SYMLINK`/`HARDLINK` warn→high; `WINDOWS_RESERVED`/`LONG_PATH` warn→info; `CASE_COLLISION`/`NORMALIZATION_COLLISION`/`WINDOWS_NAME_COLLISION` →info |
| `agent` | `warn` | 50 | `NESTED_ARCHIVE`/`NESTED_LIMIT`/`GZIP_INNER_UNKNOWN`/`BZIP2_INNER_UNKNOWN`/`ENCODING_LEGACY`/`EXECUTABLE`/`ENCRYPTED`/`VCS_METADATA`/`AUTORUN_CONFIG` warn→high (a recursively checked-clean nested archive is `info` and does not block) |
| `release` | `warn` | 20 | `DUPLICATE_ENTRY`/`CASE_COLLISION`/`ENCODING_LEGACY`/`NESTED_ARCHIVE`/`NESTED_LIMIT`/`GZIP_INNER_UNKNOWN`/`BZIP2_INNER_UNKNOWN`/`VCS_METADATA`/`AUTORUN_CONFIG` warn→high |

### Safe extraction (`extract`)

```sh
unpackvet extract download.zip --to ./out --policy strict
unpackvet extract release.tar.gz --to ./out --policy strict --json
```

`extract` is explicit opt-in: `--to <dir>` is required (it never
defaults to the current directory), and `check` remains the
read-only default. Extract runs the full check itself (nested
recursion included; `--no-nested` extracts the outer archive only,
and under `strict` an unchecked nested archive then blocks), then
writes under hard rules that **no policy or `--fail-on` override
can waive**:

- **Same bytes checked and extracted.** The archive is read once
  through one file handle; the report carries its SHA-256, and
  after writing the handle is re-read and the hash compared.
  In-place tampering mid-extraction is detected and the extracted
  files are removed; a rename replacement cannot affect the open
  handle or the checked bytes. Honest limit: a local attacker
  racing the *destination* directory between our symlink checks
  and final placement is narrowed (create-new temp files,
  no-overwrite hard-link placement, symlinked parents refused)
  but not eliminated on every platform.
- **Refused before anything is written** (exit `1`, destination
  not even created): path traversal, absolute paths, symlink or
  hardlink restoration, device/FIFO/socket entries, setuid/setgid
  bits, encrypted entries, unknown entry types (e.g. TAR sparse),
  duplicate file paths, case-only collisions (except
  `--policy linux`), entries that would overwrite the archive
  itself, symlinked destination/targets/parents, and existing
  files without `--overwrite`.
- **Limits** (declared sizes pre-checked, actual bytes enforced
  while writing, so lying headers cannot exceed them):

  | Limit | `strict`/`agent` | `strict-ci`/`release` | `default`/`windows`/`linux` | Flag |
  | --- | --- | --- | --- | --- |
  | Entries | 10,000 | 50,000 | 100,000 | `--max-files N` |
  | Total uncompressed | 512 MiB | 1 GiB | 2 GiB | `--max-total-size SIZE` |
  | Per file | 256 MiB | 512 MiB | 1 GiB | `--max-file-size SIZE` |
  | Path depth | 16 | 24 | 32 | `--max-depth N` |

- **Verified placement.** ZIP entries are stored/deflate only,
  the local header must match the central directory (name, method,
  CRC/sizes), overlapping data ranges are refused, and every
  entry's CRC32 and actual size are verified. TAR/tar.gz/tar.bz2
  entries are re-validated against the checked entry list while
  streaming; gzip CRC/ISIZE and bzip2 block/combined CRCs are
  verified. Each file lands via a
  temp file in its target directory, placed only after
  verification (hard-link placement when not overwriting, so an
  existing file can never be silently replaced). Permissions are
  masked to `rwx` bits (setuid/setgid never applied; `strict`/
  `agent` also strip executable bits); timestamps and ownership
  are not restored.
- **Failure cleanup.** On any mid-write failure (exit `2`), files
  and directories this run created are removed. Files replaced
  under `--overwrite` cannot be restored — the report names them.
- `--json` reports `status` (`extracted`/`refused`/`failed`),
  `archive_sha256`, per-file `entries[]` with SHA-256, `findings`,
  `refusals`, `content_scan` accounting, and cleanup notes.
  Extract is **not antivirus**: contents are not scanned unless
  you pass `--content-scan clamav|yara|both`, in which case an
  incomplete scan or any match refuses extraction before anything
  is written (scan verdicts come from the external tool).

### GitHub Action

```yaml
- uses: xiaoyuzhou21/unpackvet@v0.5.18
  with:
    path: dist/release.tar.gz
    policy: strict-ci
    sarif-file: unpackvet.sarif   # optional, e.g. for upload-sarif
```

The action downloads the release binary for the runner platform,
verifies it against `SHA256SUMS.txt`, runs the gate, exposes
`verdict`/`exit-code` outputs, and fails the step on exit 1/2.
Note: `sarif-file` only writes SARIF onto the runner — **you must add
a `github/codeql-action/upload-sarif` step** for alerts to reach
GitHub Code Scanning. Full bilingual example (permissions and
`if: always()` included):
[docs/examples/github-action-sarif.md](docs/examples/github-action-sarif.md).

### Example (human output, real capture)

```text
$ unpackvet check examples/evil.zip --lang en
Verdict: BLOCK (critical) — do not extract yet; this archive has high/critical findings.
File: examples/evil.zip (ZIP)
5 entries, 215 B compressed, about 261 B extracted.
Nested archives checked recursively: 1 checked, 0 unchecked (see NESTED findings below).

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

4. [info] nested archive checked recursively (level 1, 1 inner entries, 0 finding(s) at warn or above; see entries with "!" paths)
   Entry: inner.zip
   Fix: handle inner findings by their own severity; prefer unpackvet extract for the inner archive too

(check vetted structure and nested archives read-only; tar.gz/tar.bz2 streams pass through memory only, nothing was extracted to disk or written. File contents are not scanned for malware; ok does not mean safe. For controlled extraction use unpackvet extract.)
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
  "version": "0.5.18",
  "file": "examples/evil.zip",
  "format": "zip",
  "entries": 5,
  "total_uncompressed": 261,
  "total_compressed": 215,
  "verdict": "block",
  "status": "structural_findings_present",
  "coverage": {"structure": "checked", "contents": "not_checked",
               "crc": "not_checked", "nested_archives": "checked",
               "sizes": "declared_only"},
  "fail_on": "high",
  "policy": "default",
  "nested": {"checked": 1, "unchecked": 0},
  "verify_data": null,
  "content_scan": {"requested": false, "status": "not_requested",
                   "scanners": [], "entries_scanned": 0,
                   "entries_not_scanned": 0, "matches": 0, "note": ""},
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
    {"severity": "info", "code": "NESTED_ARCHIVE", "entry": "inner.zip",
     "message": "nested archive checked recursively (level 1, 1 inner entries, 0 finding(s) at warn or above; see entries with \"!\" paths)",
     "suggestion": "handle inner findings by their own severity; prefer unpackvet extract for the inner archive too"}
  ]
}
```

Field notes:

- `format`: `"zip"`, `"tar"`, `"tar.gz"` (`.tar.gz`/`.tgz`),
  `"tar.bz2"` (`.tar.bz2`/`.tbz2`), `"gzip"` / `"bzip2"`
  (single-file), `"unsupported"` (recognised but unsupported
  format, exit `2`), or `"unknown"` (usage/parse error, exit `2`,
  with an extra `error` field).
- `verdict`: `"block"` (any finding at or above `fail_on`), `"warn"`
  (none at or above `fail_on`, but some `warn` or worse), or `"ok"`
  (otherwise). Note that `verdict: "block"` also appears with exit
  code `2` for unsupported formats and parse errors — always branch
  on the exit code first.
- `status`: `"no_structural_findings"` (no structural findings — not
  the same as safe), `"structural_findings_present"`,
  `"content_findings_present"` (only external-scan findings), or
  `"not_checked"` (unsupported format or usage/parse error; nothing
  was checked).
- `coverage`: what was actually checked, so `ok` cannot be misread
  as "safe": `structure`/`contents`/`crc`/`nested_archives`/`sizes`,
  with values such as `checked`, `not_checked`, `outer_only`
  (single-file gzip/bzip2 structure), `declared_only` (ZIP/TAR
  sizes are declared values), `measured_stream` (compressed-TAR
  sizes measured from the decompressed stream),
  `partial`/`measured_partial` (a proven bomb ratio or the 4 GiB
  cap stopped the stream early; `crc` is then `not_checked`),
  `not_applicable` (TAR has no CRC), `none` (not checked).
  `nested_archives` is `checked` when every nested archive was
  recursively vetted (or none was present), `partial` when some
  inner archive was over the recursion limits or unreadable,
  `not_checked` with `--no-nested`. `contents` is `not_checked`
  by default (no malware scanning), `scanned_external` only when
  a requested external scan covered every entry, and `partial`
  when some entries were not scanned or the scanner errored.
- `fail_on`: the gate threshold used for this report (`--fail-on`,
  default `"high"`). `policy`: the preset used (default
  `"default"`).
- `findings[].severity`: `"info" | "warn" | "high" | "critical"`
  (`info` is emitted for a recursively checked-clean nested
  archive; inner findings carry `outer!inner` entry paths).
- `nested`: `{"checked": N, "unchecked": M}` nested-archive
  recursion counts.
- `content_scan`: external-scan accounting, always present:
  `requested`, `status` (`not_requested`/`completed`/`partial`/
  `unavailable`/`error`/`not_scanned`), `scanners`,
  `entries_scanned`, `entries_not_scanned`, `matches`, and a
  human `note`. `completed` means every entry (nested inners
  separately) was handed to the external scanner — it is not a
  guarantee of safety.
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
| `SYMLINK` | warn, **high** if the target escapes | Symlink entry. ZIP targets are really read from the data region (stored/deflate, CRC-verified) and `..` is resolved against the link's directory: escaping targets (absolute/drive/above the root) are high and block by default; in-archive targets warn. |
| `SYMLINK_UNVERIFIED` / `HARDLINK_UNVERIFIED` | high | Link target unreadable/unverifiable (encrypted, unsupported method, corrupt, over limits, or empty TAR linkname): never assumed internal; treated as escaping and blocks by default. |
| `HARDLINK` | warn, **high** if the target escapes | Hardlink entry (target resolved from the archive root). |
| `LINK_THROUGH`             | high   | Entry sits under a symlinked directory; extraction may write through the link, outside the archive (order-independent). |
| `SPECIAL_FILE`             | high   | Special file: character/block device or FIFO (TAR typeflag or ZIP unix mode), plus socket in ZIP. Extraction may create device/pipe nodes. |
| `SETUID`                   | high   | Entry carries setuid/setgid bits; running it after extraction may escalate privileges. |
| `BOMB_RATIO`               | high; **critical** past the 4 GiB stream cap | Uncompressed:compressed ratio exceeds `--max-ratio` (decompression-bomb signal); a gzip/tar.gz decompressed stream past the 4 GiB safety cap is also reported here (only the part up to the cut-off was checked). |
| `ENCRYPTED`                | high     | Entry is encrypted, so its contents cannot be verified before extraction.       |
| `DOUBLE_EXTENSION`         | high     | Name disguises its real type, e.g. `invoice.pdf.exe` or `photo.jpg.scr`.        |
| `CASE_COLLISION`           | high     | Two entries differ only by case (`Readme.md` vs `README.md`) — they collide on case-insensitive filesystems. |
| `NORMALIZATION_COLLISION`  | high     | Two entries are the same name in different Unicode spellings (NFC vs NFD, e.g. `café.txt` with U+00E9 vs e + U+0301) — they collide on normalization-insensitive filesystems (macOS APFS/HFS+); `extract` refuses them (except `--policy linux`). Canonical decomposition table is Unicode 15.0; compatibility forms (ﬁ etc.) are not folded. |
| `WINDOWS_NAME_COLLISION`   | high     | Two entries are the same path on Windows once trailing dots/spaces are stripped from every component (`a.txt` vs `a.txt.`, `dir./x.txt` vs `dir/x.txt`) — they overwrite each other on Windows; `extract` refuses them (except `--policy linux`). A lone trailing dot/space is `WINDOWS_RESERVED` warn-only. |
| `VCS_METADATA`             | warn     | An entry path contains a version-control metadata component (`.git`/`.hg`/`.svn`, including `.GIT/` and `.git./` variants): extracting into an existing repository can plant executable hooks or rewrite repo config (e.g. `core.fsmonitor` in `.git/config`), so later git/hg commands may run code from the archive. Warn by default (a deliberate full-repo restore is legitimate); `strict`/`agent`/`release` escalate to high and block. `.gitignore`/`.gitmodules`/`.github/` are not flagged. |
| `AUTORUN_CONFIG`          | warn     | An entry is auto-run configuration that executes by itself once extracted into place: `.vscode/tasks.json` (folder-open tasks), `.devcontainer/` lifecycle commands, `.config/autostart/*.desktop`, `LaunchAgents`/`LaunchDaemons` plists, `systemd/user/` units, the Windows Startup folder, `cron.d`-style jobs, shell startup files (`.bashrc`/`.zshrc`/…), fish startup config, `.envrc`, PowerShell `*_profile.ps1`, Python startup hooks (`sitecustomize.py`/`usercustomize.py`, and `site-packages`/`dist-packages` `*.pth` files whose `import` lines run at interpreter startup; a `.pth` elsewhere is inert and not flagged), editor startup config (`.vimrc`/`_vimrc`, `nvim/init.lua`/`init.vim`, `.emacs`/`.emacs.d/init.el`, `.atom/init.js`, plugin scripts under `.vim/plugin/` and `nvim/plugin/`; a bare `vimrc`, a plugin repo's root `plugin/*.vim` and `.config/nvim/lua/*` are not flagged), session/terminal startup config (`.xprofile`/`.xsession`/`.xinitrc` at graphical login or `startx`, `.tmux.conf` and `tmux/tmux.conf` `run-shell`, `.screenrc` `exec`; a bare `tmux.conf`/`screenrc` and `.Xresources`/`.Xdefaults` are not flagged), debugger/REPL startup config (`.gdbinit`/`.config/gdb/gdbinit`/`.lldbinit` run when the debugger starts; `.irbrc`/`.pryrc`, `.Rprofile`, `.julia/config/startup.jl`, `.octaverc`, `MATLAB/startup.m` and `.ipython/profile_*/startup/*.py` / `ipython_config.py` run at interpreter/REPL startup; a bare `gdbinit`/`startup.jl` and `.ipython/startup` without a `profile_*` layer are not flagged), window-manager/desktop-session startup config (sway/i3 `config` and `hypr/hyprland.conf` can `exec`/`exec-once` at login; `bspwm/bspwmrc`, `awesome/rc.lua`, `qtile/config.py`, `xmonad/xmonad.hs`, `openbox/autostart`, `.fluxbox/startup` and `herbstluftwm/autostart` are startup scripts run at login, and `.xsessionrc` is sourced at graphical login; a bare `config`, `i3status/config`, `hypr/hyprpaper.conf`, `openbox/rc.xml` and `.fluxbox/init` are not flagged), database-client/Jupyter startup config (`\!` in `.psqlrc`, `.shell` in `.sqliterc`/`.duckdbrc` and the JavaScript in `.mongorc.js`/`.mongoshrc.js` run when the client starts; `.jupyter/jupyter_*_config.py` is Python executed when the Jupyter server starts; a bare `jupyter_server_config.py`, `jupyter_*_config.json` and `.pgpass` are not flagged), browser native-messaging host manifests (`.json` under `NativeMessagingHosts/`/`native-messaging-hosts/`; the manifest `path` names a local program the browser launches when an extension connects; an extension `manifest.json` elsewhere is not flagged), web-server per-directory config (`.htaccess`/`.user.ini`/`web.config`, read automatically by Apache/PHP/IIS on the next request once in a site directory; can map files to a CGI/PHP handler or handlers/modules or `auto_prepend_file` code from the archive, subject to AllowOverride/feature delegation; `.htpasswd`, `.htaccess.bak`/`web.config.bak` and `nginx.conf` are not flagged), system event-hook scripts (`profile.d/*.sh` sourced at login, `logrotate.d/*` and `etc/logrotate.conf` postrotate/prerotate at log rotation, `udev/rules.d/*.rules` `RUN+=` on device events, `dbus-1/services/*.service` `Exec=` on D-Bus activation, `NetworkManager/dispatcher.d/*` on network changes, dot-free names under `network/if-up.d` etc. via run-parts on interface up/down, mostly as root; non-`.sh` files in `profile.d`, `rules.d/*.rules` without the `udev` layer, `services/*.service` without the `dbus-1` layer, `dispatcher.d/*` without the `NetworkManager` layer and dotted names in `if-up.d` are not flagged), `etc/crontab`, and system maintenance/auth hooks (DPkg hooks in `apt.conf.d` and `Exec` in `pacman`/`libalpm` hooks run during package transactions; `grub.d` scripts are run by `grub-mkconfig`; `kernel/postinst.d` etc. run via run-parts at kernel install; `initramfs-tools` hooks/scripts run when generating/booting the initramfs; `letsencrypt` renewal-hooks run at certificate renewal; dhclient hooks are sourced and `ppp/ip-up.d` etc. run via run-parts; `libvirt` hooks run on VM events; `polkit-1/rules.d` JavaScript is executed by polkitd; `pam_exec.so` in `pam.d` runs at authentication; `sudoers.d` grants sudo rights; `install` directives in `modprobe.d` and `modules-load.d` load kernel modules; `ld.so.preload` injects a shared library into every dynamically linked program and `ld.so.conf.d` redirects the library search path; `systemd/system` units and generators run at boot/login; `xdg/autostart` entries run at desktop login; `etc/anacrontab` runs on schedule; `etc/profile` and other system shell startup files run in every login shell, mostly as root; `hooks/*.hook` without the `pacman.d`/`libalpm` layer, `rules.d/*.rules` without the `polkit-1` layer, `hooks/qemu` without the `libvirt` layer, dotted names in `kernel/postinst.d` and `sudoers.d`, non-`.conf` files in `modprobe.d`, and a bare `profile`/`anacrontab` are not flagged). Warn by default (a dotfiles/home backup is legitimate); `strict`/`agent`/`release` escalate to high and block. `.vscode/settings.json`/`launch.json`, `.github/workflows/*`, `Makefile`/`package.json` are not flagged. |
| `CREDENTIAL_PLANT`        | warn     | An entry is an SSH access-planting file: `authorized_keys`/`authorized_keys2` (in `~/.ssh` it lets the matching private-key holder log in), `.ssh/config` (`ProxyCommand` runs on every ssh), `.ssh/rc` (runs on SSH login), `.ssh/environment`, `.ssh/known_hosts` (can pin trust in an impersonating server). Warn by default (a home backup is legitimate); `strict`/`agent`/`release` escalate to high and block. Key files themselves (`id_ed25519`, `id_rsa.pub`) are not flagged. |
| `AGENT_CONFIG_PLANT`      | warn     | An entry is AI agent tool config that defines commands the tool will launch: `.mcp.json` (project-level MCP server definitions), `.claude/settings.json`/`settings.local.json` (hooks + permission allow rules), `.cursor/mcp.json`, `.vscode/mcp.json`, `.codex/config.toml` (`mcp_servers`), `.gemini/settings.json` (`mcpServers`/hooks). Extracted into a project/home directory, commands from the archive may run when the project is opened with the agent (some tools ask for approval before starting an MCP server). Warn by default (a project/dotfiles backup is legitimate); `strict`/`agent`/`release` escalate to high and block. Plain instruction text (`CLAUDE.md`/`AGENTS.md`/`.cursor/rules/*`) is not flagged. |
| `TOOL_CONFIG_PLANT`       | warn     | An entry is developer-tool config that names a command the tool will run later, or redirects dependency/credential sources: `.gitconfig`/`.config/git/config` (`core.fsmonitor`/`core.pager`/`core.sshCommand`/`credential.helper`/`!` aliases), `.aws/config` (`credential_process`), `.docker/config.json` (`credsStore`/`credHelpers`), `.kube/config` (exec credential plugin), `.cargo/config.toml` (`build.rustc-wrapper`/credential provider/source replacement), `.yarnrc.yml`/`.yarnrc` (`yarnPath`), `.npmrc` (`script-shell`/registry redirect), `.gradle/init.gradle(.kts)` (runs on every Gradle invocation), `.terraformrc` (`credentials_helper`), `.gnupg/gpg-agent.conf` (`pinentry-program`). Extracted into a home/project directory, the next run of that tool may execute a command from the archive. Warn by default (a dotfiles/project backup is legitimate); `strict`/`agent`/`release` escalate to high and block. Plain credential stores (`.aws/credentials`/`.git-credentials`/`.netrc`) are not flagged. |
| `UNSUPPORTED_FORMAT`       | high, exit `2` | xz/zstd-compressed TAR, RAR, 7z etc. — explicitly reported, never pretended checked. |
| `GZIP_INNER_UNKNOWN` / `BZIP2_INNER_UNKNOWN` | warn | Single-file gzip/bzip2 with unknown inner type: the whole stream was verified and its size measured, but only the outer layer was checked; inner contents were not checked. |
| `MALWARE_DETECTED` | critical (`--content-scan`) | External ClamAV flags the entry contents as malware (signature in message). |
| `YARA_MATCH` | high (`--content-scan`) | An external YARA rule matches the entry contents (rule name in message); a match is not automatically malware. |
| `CONTENT_NOT_SCANNED` | high (`--content-scan`) | Entry/inner contents were not scanned (encrypted, over scan caps, nested inner not separately scanned, unreadable). Not scanned ≠ clean; blocks. |
| `CONTENT_SCAN_ERROR` | high (`--content-scan`) | External scanner errored or timed out; results incomplete, coverage `partial`. |
| `CONTENT_SCAN_UNAVAILABLE` | critical, exit `2` (`--content-scan`) | Requested scanner or YARA rules unavailable; contents were not scanned — never reported clean. |
| `LONG_PATH`                | warn     | Path over 260 chars or a segment over 255; Windows extraction may fail.          |
| `EXECUTABLE`               | warn     | Entry is an executable/script type (`.exe`, `.bat`, `.sh`, …) — worth a look, not proof of harm. |
| `NESTED_ARCHIVE`           | info if recursively checked, warn if not | Entry is itself an archive. By default it is vetted recursively and inner findings merge as `outer!inner` paths; `info` means checked (see the merged findings), `warn` means unreadable/unsupported/encrypted or `--no-nested`. |
| `NESTED_LIMIT`             | warn     | Nested archive over the recursion depth (3) / per-archive (64 MiB) / total (256 MiB) / count (128) limits; not checked (recursion-bomb guard). |
| `CRC_MISMATCH`             | high     | A nested ZIP entry's CRC32 does not match its content (corrupt or tampered). In `extract`, any entry CRC mismatch aborts with cleanup. |
| `UNSUPPORTED_ENTRY`        | warn     | Unrecognised entry type (e.g. TAR sparse file / volume label); extractors handle these inconsistently, and `extract` refuses them. |
| `DUPLICATE_ENTRY`          | warn     | The same canonical extraction path appears more than once (`./a.txt` and `a.txt`, `x/./y.txt` and `x/y.txt` are one path); later copies silently overwrite earlier ones. Repeated directory entries do not warn. |
| `PATH_CONFLICT`            | high     | A directory and a file claim the same path (`d/` and `d`), or an entry sits under a file (`a` and `a/b.txt`): extraction depends on entry order and tool; blocks by default. Symlink ancestors report `LINK_THROUGH` only. |
| `WINDOWS_RESERVED`         | warn     | Name is a Windows reserved device name (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`, superscript `COM¹`–`COM³`/`LPT¹`–`LPT³`, `CONIN$`/`CONOUT$`), contains Windows-illegal characters, or ends in a space/dot Windows will strip (a trailing space on the stem counts too, e.g. `con .txt`). |
| `BIDI_SPOOF`               | high     | Name contains bidirectional-text controls (U+202A–U+202E, U+2066–U+2069, e.g. RTLO) that can visually swap the displayed extension. Direction marks U+200E/U+200F are not flagged — they are normal in RTL-language filenames. |
| `CONTROL_CHARS`            | high     | Name contains control characters (e.g. ESC) — terminal-escape injection when listed, and an illegal/odd name after extraction. |
| `INVISIBLE_CHARS`          | high     | Name contains invisible format characters (zero-width space U+200B, U+FEFF, soft hyphen, word joiner, deprecated tag/format chars) — the displayed name is not the real name and may disguise the type or impersonate another file. ZWNJ/ZWJ (real joining in Persian/Arabic names, emoji sequences) and direction marks are not flagged. `extract` hard-refuses these names. |
| `LOCAL_HEADER_MISMATCH` | high (`--verify-data`) | ZIP local header disagrees with the central directory (name/method/encryption/CRC/sizes); different tools may extract different contents (parser-differential smuggle). |
| `SIZE_MISMATCH` / `DATA_CORRUPT` / `DATA_UNVERIFIED` | high (`--verify-data`) | Actual decompressed size differs from declared / deflate stream corrupt or trailing bytes / method cannot be deep-verified. |
| `BUDGET_EXCEEDED` | high | Resource budget exceeded (input/entries/depth/links/findings/report size/time/verify output): the over-limit part was not fully checked; truncation/stop is stated and blocks — never a silent ok. |
| `ENCODING_LEGACY`          | warn     | ZIP entry name is non-ASCII without the UTF-8 flag (or flagged UTF-8 but not valid UTF-8); unpackvet guesses GBK/Big5/Shift_JIS/EUC-KR heuristically, names the guess in the message, and shows the decoded result as `entry`/`preview`. A valid UTF-8 name that merely lacks the flag is also flagged, worded as such — a known false-positive shape. The guess can be wrong for short names valid in several encodings. |

## Limitations (read this before trusting a verdict)

- **gzip/bzip2 compressed TAR: in-memory streaming decompression,
  for the check only.** Hand-written inflate/bzip2 decoders run in
  memory (never to disk, no files written by default), verifying
  stream CRCs (gzip CRC32/ISIZE/FHCRC per member; bzip2 block CRC
  + combined CRC); trailing garbage or a glued-on second archive
  (non-zero data after the TAR end-of-archive marker) is refused
  (exit `2`), concatenated streams decode in sequence, legacy
  randomised bzip2 blocks are refused, and the decompressed
  stream has a 4 GiB safety cap past which a `critical`
  `BOMB_RATIO` is reported. `.tar.gz`/`.tar.bz2` entries get the
  full TAR checks; a file named as compressed TAR whose inner
  content is not tar is a parse error (exit `2`). Single-file
  gzip/bzip2 uses the measured decompressed size; an inner
  archive is checked recursively, other inner contents are not
  checked, and an unknown inner type is flagged
  `GZIP_INNER_UNKNOWN`/`BZIP2_INNER_UNKNOWN` (warn). xz/zstd TAR,
  RAR and 7z remain unsupported (`UNSUPPORTED_FORMAT`, exit `2`),
  including as nested archives (reported unchecked, never
  passed).
- **ZIP checking reads the central directory by default;
  `--verify-data` verifies the bytes.** In default `check`, top-level
  ZIP entry sizes/ratios are the *declared* directory values and
  top-level CRCs are not verified (`coverage.crc: "not_checked"`,
  `verify_data: null`) — except nested-archive entries, whose bodies
  are read and CRC-verified for recursion, and symlink targets, which
  are read from the data region to judge escape (unreadable targets
  report `SYMLINK_UNVERIFIED`, high). With `--verify-data` (deep
  mode) every entry's local header is checked against the central
  directory and its data is actually decompressed (stored/deflate,
  streamed, never written or stored) to verify size and CRC32;
  TAR/compressed-TAR/single-file streams record real bytes
  read/decompressed. The report's
  `coverage` (`crc: "checked"/"partial"`,
  `sizes: "measured"/"measured_partial"`) and `verify_data`
  (verified/unverified counts, real bytes) state exactly what was
  checked; encrypted entries and unsupported methods count as
  unverified (high), never as verified. `extract` verifies every
  entry's actual size and
  CRC32 while writing and refuses local/central mismatches, so a
  crafted archive cannot extract different bytes than declared
  within the limits. Nested-archive detection inside ZIP/TAR is
  by entry-name extension plus content-magic confirmation; an
  archive disguised under a non-archive name is not recursed into
  (single-file gzip/bzip2 inners are sniffed by magic).
- **ok ≠ safe, extracted ≠ safe, scanned ≠ safe.** No structural
  findings says nothing about file contents, malware, or the
  sender's intent. `extract` guarantees structural/limit safety
  only; content scanning happens only via explicit
  `--content-scan` delegation to external ClamAV/YARA (whose
  databases/rules and verdicts are theirs — unpackvet does not
  update them, and a clean scan is not a safety guarantee; scan
  caps are 256 MiB per entry / 512 MiB total, over-cap entries
  block as not scanned). Timestamps/ownership are not restored;
  ZIP methods beyond stored/deflate and encrypted entries are not
  supported for extraction or scanning.
- **Hard limits:** archives over 2 GiB, over 1,000,000 entries, or
  with a filename/link target over 64 KiB are refused (exit `2`).
  Multi-disk (split) ZIPs are not supported.
- **Resource budget (check):** input size, entry count, path depth,
  link count, finding count, report size, wall-clock time and
  deep-verification output are all capped (defaults follow the
  `--policy` preset, strict tightest) and overridable via
  `--max-input-size`, `--max-entries`, `--max-depth`, `--max-links`,
  `--max-findings`, `--max-report-size`,
  `--time-limit`/`--time-limit-ms`, `--max-verify-output`. Any breach
  is a high `BUDGET_EXCEEDED` and blocks (truncation/stop is stated);
  an unfinished check is never reported as a pass.
- **Terminal injection is flagged and escaped in the human report:**
  names containing control characters trip `CONTROL_CHARS` (high),
  bidi controls trip `BIDI_SPOOF` (high) and invisible format
  characters trip `INVISIBLE_CHARS` (high); the human report
  escapes control/bidi/invisible characters as `\u{001B}` instead of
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

Or let unpackvet be the extraction step, under strict limits:

```sh
unpackvet extract "$ARCHIVE" --to ./out --policy strict --json
# 0 = extracted, 1 = refused (nothing written), 2 = failed (cleaned up)
```

For AI-agent usage rules, see [SKILL.md](SKILL.md). MCP hosts can
use `unpackvet mcp` directly (stdio, read-only `check_archive`;
both `block` and `isError` mean do not extract; extraction is
CLI-only) — configuration and semantics in [docs/mcp.md](docs/mcp.md).

Sample archives live in [examples/](examples/)

Pre-commit hook (vet archives before commit): [docs/pre-commit.md](docs/pre-commit.md). GitHub Actions / GitLab CI templates: [vetkit CI template pack](https://github.com/xiaoyuzhou21/vetkit/tree/main/examples/ci).

(`normal.zip`, `evil.zip`, `gbk.zip`, `bomb.zip`, `link.tar`,
`sample.txt.gz`, plus the generator script).

## Roadmap

- Later, if there is demand: more formats (xz/zstd-compressed
  TAR, RAR, 7z are currently unsupported and reported as
  `UNSUPPORTED_FORMAT`, never pretended checked). bzip2 and
  optional ClamAV/YARA content-scan integration landed in v0.5.0;
  recursive nested checking and controlled extraction in v0.3.0;
  the MCP server mode in v0.1.3 ([docs/mcp.md](docs/mcp.md));
  full `.tar.gz` vetting and `--fail-on` in v0.1.8.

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
| **unpackvet** (this repo) | Everyone who receives an archive | Pre-extraction archive check and controlled extraction for people and their agents. |

## Acknowledgements

unpackvet is a clean-room, from-scratch implementation. Projects in
the neighbouring space that we respect and reference as prior art (no
code copied): NanaZip, ouch, zipcheck, and the many archivers —
including WinRAR and 7-Zip.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Security reports:
[SECURITY.md](SECURITY.md).

## MCP Registry

- MCP Registry name: `mcp-name: io.github.xiaoyuzhou21/unpackvet`
- Run as an MCP server (stdio): `unpackvet mcp`

## License

MIT. See [LICENSE](LICENSE).
