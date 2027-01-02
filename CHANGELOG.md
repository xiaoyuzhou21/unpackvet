# Changelog

All notable changes to unpackvet will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
The JSON report schema, finding codes, and exit codes are part of the
public contract: breaking changes to any of them require a major
version bump and an explicit entry here.

## [Unreleased]

## [0.5.18] — 2027-01-02

### Added

- **`AUTORUN_CONFIG` now covers system maintenance/auth
  hooks**: `apt.conf.d` DPkg hooks and `pacman`/`libalpm`
  hook `Exec` (package transactions), `grub.d` scripts
  (run by `grub-mkconfig`), dot-free names under
  `kernel/postinst.d` and friends (run-parts at kernel
  install), `initramfs-tools` hooks/scripts (generating /
  booting the initramfs), `letsencrypt` renewal-hooks
  (certificate renewal), dhclient hooks (sourced),
  dot-free names under `ppp/ip-up.d` etc. (run-parts),
  `libvirt` hooks (VM events), `polkit-1/rules.d`
  JavaScript (executed by polkitd), `pam.d` (`pam_exec.so`
  at authentication), `sudoers.d` (grants sudo rights),
  `modprobe.d` `install` directives and `modules-load.d`
  (kernel modules), `ld.so.preload` (injects a shared
  library into every dynamically linked program),
  `ld.so.conf.d` (library search path), `systemd/system`
  units and `system-generators`/`user-generators`
  (boot/login), `xdg/autostart` desktop entries,
  `etc/anacrontab`, and `etc/profile` plus other system
  shell startup files — mostly as root once in place.
  Only the auto-loaded names and locations count:
  `hooks/*.hook` without the `pacman.d`/`libalpm` layer,
  `rules.d/*.rules` without the `polkit-1` layer,
  `hooks/qemu` without the `libvirt` layer, dotted names
  in `kernel/postinst.d` and `sudoers.d` (run-parts/sudo
  skip them), non-`.conf` files in `modprobe.d`, and a
  bare `profile`/`anacrontab` are not flagged. Same
  contract as the rest of `AUTORUN_CONFIG`: warn by
  default (a system backup is legitimate),
  `strict`/`agent`/`release` escalate to high and block,
  in `extract` too. Demo page mirrors the check.

## [0.5.17] — 2027-01-02

### Added

- **`AUTORUN_CONFIG` now covers system event-hook scripts**:
  `profile.d/*.sh` (sourced at login), `logrotate.d/*` and
  `etc/logrotate.conf` (postrotate/prerotate scripts at log
  rotation), `udev/rules.d/*.rules` (`RUN+=` on device
  events), `dbus-1/services/*.service` and
  `dbus-1/system-services/*.service` (`Exec=` on D-Bus
  activation), `NetworkManager/dispatcher.d/*` (on network
  changes), dot-free script names under `network/if-up.d`,
  `if-down.d`, `if-pre-up.d` and `if-post-down.d` (run-parts
  on interface up/down), and `etc/crontab` — mostly executed
  as root once extracted into place. Only the auto-loaded
  names and locations count: non-`.sh` files in `profile.d`,
  `rules.d/*.rules` without the `udev` layer,
  `services/*.service` without the `dbus-1` layer,
  `dispatcher.d/*` without the `NetworkManager` layer and
  dotted names in `if-up.d` (run-parts skips them) are not
  flagged. Same contract as the rest of `AUTORUN_CONFIG`:
  warn by default (a system backup is legitimate),
  `strict`/`agent`/`release` escalate to high and block, in
  `extract` too. Demo page mirrors the check.

## [0.5.16] — 2027-01-02

### Added

- **`AUTORUN_CONFIG` now covers web-server per-directory
  config**: `.htaccess` (Apache), `.user.ini` (PHP CGI/FPM)
  and `web.config` (IIS) are read automatically by the server
  on the next request once extracted into a site directory.
  They can map files to a CGI/PHP handler or handlers/modules,
  or use `auto_prepend_file` to run code from the archive
  before every request; whether they take effect depends on
  the server's AllowOverride/feature-delegation settings. Only
  those three exact auto-read names count: `.htpasswd` (a
  plain credential store), `.htaccess.bak`/`web.config.bak`
  backups and `nginx.conf` (never auto-loaded from a site
  directory) are not flagged. Same contract as the rest of
  `AUTORUN_CONFIG`: warn by default (a site backup is
  legitimate), `strict`/`agent`/`release` escalate to high
  and block, in `extract` too. Demo page mirrors the check.

## [0.5.15] — 2027-01-02

### Added

- **`AUTORUN_CONFIG` now covers browser native-messaging host
  manifests**: `.json` files under `NativeMessagingHosts/`
  (Chrome/Chromium/Brave/Edge) and `native-messaging-hosts/`
  (Firefox) name, in their `path` field, a local program the
  browser launches automatically when an extension connects.
  Only those browser-scanned directories count: an extension's
  own `manifest.json` elsewhere and non-JSON files in those
  directories are not flagged. On Windows the manifest
  location comes from the registry and can be any path, so it
  cannot be recognised by path and is not claimed as covered.
  Same contract as the rest of `AUTORUN_CONFIG`: warn by
  default (a home backup is legitimate),
  `strict`/`agent`/`release` escalate to high and block, in
  `extract` too. Demo page mirrors the check.

## [0.5.14] — 2027-01-02

### Added

- **`AUTORUN_CONFIG` now covers database-client/Jupyter startup
  config**: `\!` in `.psqlrc`, `.shell` in `.sqliterc` /
  `.duckdbrc` and the JavaScript in `.mongorc.js` /
  `.mongoshrc.js` run automatically when the client starts;
  `.jupyter/jupyter_*_config.py` is Python executed when the
  Jupyter server starts. Only auto-loaded names and positions
  count: a bare `jupyter_server_config.py` (not under
  `.jupyter`), `jupyter_*_config.json` (plain settings) and
  `.pgpass` (a plain credential store) are not flagged. Same
  contract as the rest of `AUTORUN_CONFIG`: warn by default (a
  dotfiles backup is legitimate), `strict`/`agent`/`release`
  escalate to high and block, in `extract` too. Demo page
  mirrors the check.

## [0.5.13] — 2027-01-01

### Added

- **`AUTORUN_CONFIG` now covers window-manager/desktop-session
  startup config**: sway/i3 `config` and `hypr/hyprland.conf`
  can `exec`/`exec-once` commands at login; `bspwm/bspwmrc`,
  `awesome/rc.lua`, `qtile/config.py`, `xmonad/xmonad.hs` (and
  `.xmonad/xmonad.hs`), `openbox/autostart`/`autostart.sh`,
  `.fluxbox/startup` and `herbstluftwm/autostart` are startup
  scripts that run automatically when the window manager
  starts; `.xsessionrc` is sourced at graphical login. Only
  auto-loaded names and positions count: a bare `config`,
  `i3status/config` (status-bar settings),
  `hypr/hyprpaper.conf` (wallpaper settings),
  `openbox/rc.xml` (key bindings, not run at login) and
  `.fluxbox/init` (plain settings) are not flagged. Same
  contract as the rest of `AUTORUN_CONFIG`: warn by default (a
  dotfiles backup is legitimate), `strict`/`agent`/`release`
  escalate to high and block, in `extract` too. Demo page
  mirrors the check.

## [0.5.12] — 2027-01-01

### Added

- **`AUTORUN_CONFIG` now covers debugger/REPL startup config**:
  `.gdbinit`, `.config/gdb/gdbinit` and `.lldbinit` run
  shell/python when the debugger starts; `.irbrc` / `.pryrc`,
  `.Rprofile`, `.julia/config/startup.jl`, `.octaverc`,
  `MATLAB/startup.m`, `.ipython/profile_*/startup/*.py` and
  `ipython_config.py`, and `.radare2rc` / `.rizinrc` run
  automatically at interpreter/REPL startup. Only auto-loaded
  names and positions count: a bare `gdbinit` / `startup.jl`,
  `startup.jl` in the `.julia` root, `.ipython/startup` without
  a `profile_*` layer, and history files (`.Rhistory`,
  `.irb_history`) are not flagged. Same contract as the rest of
  `AUTORUN_CONFIG`: warn by default (a dotfiles backup is
  legitimate), `strict`/`agent`/`release` escalate to high and
  block, in `extract` too. Demo page mirrors the check.

## [0.5.11] — 2027-01-01

### Added

- **`AUTORUN_CONFIG` now covers session/terminal startup
  config**: `.xprofile` / `.xsession` (sourced by the graphical
  session at login) and `.xinitrc` (run by `startx`) execute
  arbitrary commands at login; `.tmux.conf` and the XDG location
  `tmux/tmux.conf` can `run-shell` when tmux starts, and
  `.screenrc` can `exec` when screen starts. The shell startup
  list is also completed with `.bash_logout` / `.zlogout`,
  `.kshrc`, `.cshrc` / `.tcshrc` and `.login` / `.logout`. Only
  names that are auto-loaded count: a bare `tmux.conf` /
  `screenrc`, and `.Xresources` / `.Xdefaults` (resource
  settings, no command execution) are not flagged. Same
  contract as the rest of `AUTORUN_CONFIG`: warn by default (a
  dotfiles backup is legitimate), `strict`/`agent`/`release`
  escalate to high and block, in `extract` too. Demo page
  mirrors the check.

## [0.5.10] — 2027-01-01

### Added

- **`AUTORUN_CONFIG` now covers editor startup config**: editor
  startup scripts run arbitrary commands when the editor opens,
  so `.vimrc` / `_vimrc` / `.gvimrc` / `_gvimrc`, `nvim/init.lua`
  / `init.vim`, `.emacs` / `.spacemacs`, `.emacs.d/init.el` /
  `config.el`, `.doom.d/init.el` / `config.el`,
  `.config/emacs/init.el`, `.atom/init.js` / `init.coffee`, and
  plugin scripts under `.vim/plugin/` (`*.vim`) and
  `nvim/plugin/` (`*.vim`/`*.lua`) are flagged. Only positions an
  editor auto-loads count: a bare `vimrc`, a plugin repo's root
  `plugin/*.vim`, `.config/nvim/lua/*` (needs an explicit
  `require` from init), `.vim/colors/*` and editor
  `settings.json` files are not flagged. Matching is by
  normalised path components (case and Windows trailing-dot
  forms count). Same contract as the rest of `AUTORUN_CONFIG`:
  warn by default (a dotfiles backup is legitimate),
  `strict`/`agent`/`release` escalate to high and block, in
  `extract` too. Demo page mirrors the check.

## [0.5.9] — 2027-01-01

### Added

- **`AUTORUN_CONFIG` now covers Python startup hooks**:
  `sitecustomize.py` / `usercustomize.py` (Python imports them
  automatically at every interpreter startup when they land on
  `sys.path` or in the user site directory) and `*.pth` files
  directly inside `site-packages`/`dist-packages` (the `site`
  module executes their `import` lines at startup). Matching is
  by normalised path components (case and Windows trailing-dot
  forms count). A `.pth` anywhere else is inert and not
  flagged, nor are lookalike names (`my_sitecustomize.py`,
  `sitecustomize.txt`). Same contract as the rest of
  `AUTORUN_CONFIG`: warn by default (a venv/home backup is
  legitimate), `strict`/`agent`/`release` escalate to high and
  block, in `extract` too. Demo page mirrors the check.

## [0.5.8] — 2026-12-31

### Added

- **New `TOOL_CONFIG_PLANT` (warn)**: developer-tool config that
  names a command the tool will run later, or redirects
  dependency/credential sources, is flagged — `.gitconfig` /
  `.config/git/config` (`core.fsmonitor`, `core.pager`,
  `core.sshCommand`, `credential.helper`, `!` aliases),
  `.aws/config` (`credential_process`), `.docker/config.json`
  (`credsStore`/`credHelpers`), `.kube/config` (exec credential
  plugin), `.cargo/config.toml` / `.cargo/config`
  (`build.rustc-wrapper`, credential provider, source
  replacement), `.yarnrc.yml` / `.yarnrc` (`yarnPath`),
  `.npmrc` (`script-shell`, registry redirect),
  `.gradle/init.gradle` / `init.gradle.kts` (runs on every
  Gradle invocation), `.terraformrc` (`credentials_helper`) and
  `.gnupg/gpg-agent.conf` (`pinentry-program`). Extracted into
  a home or project directory, the next ordinary run of that
  tool may execute a command the archive brought. Matching is
  by normalised path components (case and Windows trailing-dot
  forms count). A dotfiles/project backup legitimately carries
  these, so this warns by default rather than hard-refusing;
  the `strict`, `agent` and `release` presets escalate it to
  high and block, in `extract` too (nothing written). Plain
  credential stores (`.aws/credentials`, `.git-credentials`,
  `.netrc`) and generic `config.json`/`config.toml` outside
  those directories are not flagged. SARIF rule registered;
  demo page mirrors the check.

## [0.5.7] — 2026-12-31

### Added

- **New `AGENT_CONFIG_PLANT` (warn)**: AI agent tool config that
  defines commands the tool will launch is flagged — `.mcp.json`
  (anywhere; project-level MCP server definitions),
  `.claude/settings.json` / `.claude/settings.local.json` (hooks
  and permission allow rules), `.cursor/mcp.json`,
  `.vscode/mcp.json`, `.codex/config.toml` (`mcp_servers`) and
  `.gemini/settings.json` (`mcpServers`/hooks). Extracted into a
  project or home directory, the tool loads it and commands from
  the archive may run when the project is opened with the agent
  (some tools ask for approval before starting an MCP server
  first, so this is "may run", not silent auto-execution).
  Matching is by normalised path components (case and Windows
  trailing-dot forms count). A project/dotfiles backup
  legitimately carries these, so this warns by default rather
  than hard-refusing; the `strict`, `agent` and `release`
  presets escalate it to high and block, in `extract` too
  (nothing written). Plain instruction text (`CLAUDE.md`,
  `AGENTS.md`, `.cursor/rules/*`) and generic
  `settings.json`/`config.toml` outside those directories are
  not flagged. SARIF rule registered; demo page mirrors the
  check.

## [0.5.6] — 2026-12-31

### Added

- **New `CREDENTIAL_PLANT` (warn)**: SSH files that grant access
  or run commands once extracted into a home directory are
  flagged — `authorized_keys`/`authorized_keys2` (anywhere; in
  `~/.ssh` it lets the matching private-key holder log in),
  `.ssh/config` (`ProxyCommand` runs on every ssh; hosts can be
  redirected), `.ssh/rc` (runs on SSH login), `.ssh/environment`
  and `.ssh/known_hosts` (can pin trust in an impersonating
  server). Matching is by normalised path components (case and
  Windows trailing-dot forms count). A home-directory backup
  legitimately carries `.ssh`, so this warns by default rather
  than hard-refusing; the `strict`, `agent` and `release`
  presets escalate it to high and block, in `extract` too
  (nothing written). Private/public key files themselves
  (`id_ed25519`, `id_rsa.pub`) and generic `config`/`rc` names
  outside `.ssh` are not flagged. SARIF rule registered; demo
  page mirrors the check.

## [0.5.5] — 2026-12-31

### Added

- **New `AUTORUN_CONFIG` (warn)**: entries that execute by
  themselves once extracted into place — no double-click or
  manual launch needed — are flagged: `.vscode/tasks.json`
  (a task can be set to `runOn: folderOpen`), `.devcontainer/`
  lifecycle commands, `.config/autostart/*.desktop`,
  `LaunchAgents`/`LaunchDaemons` `.plist` files, `systemd/user/`
  units, the Windows `Start Menu/Programs/Startup` folder,
  `cron.d`/`cron.daily`-style jobs, shell startup files
  (`.bashrc`/`.zshrc`/`.profile` etc.), fish startup config,
  `.envrc` (direnv) and PowerShell `*_profile.ps1` profiles.
  Matching is by normalised path components (case variants and
  Windows trailing-dot forms count). A dotfiles/home backup
  legitimately carries these, so this warns by default rather
  than hard-refusing; the `strict`, `agent` and `release`
  presets escalate it to high and block, in `extract` too
  (nothing written). `.vscode/settings.json`/`launch.json`,
  `.github/workflows/*` (needs a deliberate commit+push) and
  `Makefile`/`package.json` (explicit invocation) are not
  flagged. SARIF rule registered; demo page mirrors the check.

## [0.5.4] — 2026-12-30

### Added

- **New `VCS_METADATA` (warn)**: an entry path containing a
  `.git`, `.hg` or `.svn` component — including case variants
  (`.GIT/`, which lands in `.git` on case-insensitive
  filesystems) and Windows trailing-dot forms (`.git./`) — is
  flagged, because extracting it into an existing repository can
  plant executable hooks (`.git/hooks/*`, `[hooks]` in
  `.hg/hgrc`) or rewrite repo config (`core.fsmonitor` /
  `hooksPath` in `.git/config`), so later git/hg commands may
  run code from the archive. Normal source archives
  (`git archive`, GitHub source zips) carry no `.git`, and a
  deliberate full-repo restore is legitimate, so this warns by
  default rather than hard-refusing; the `strict`, `agent` and
  `release` presets escalate it to high and block, in `extract`
  too (nothing written). `.gitignore`, `.gitmodules` and
  `.github/` are not flagged. SARIF rule registered; demo page
  mirrors the check.

## [0.5.3] — 2026-12-30

### Fixed

- **New `WINDOWS_NAME_COLLISION` (high)**: Windows strips trailing
  dots and spaces from every path component, so `a.txt` + `a.txt.`
  (or `a.txt `, `dir./x.txt` + `dir/x.txt`, `A.txt.` + `a.txt`)
  are one path on Windows and overwrite each other. The pair used
  to draw only a `WINDOWS_RESERVED` warn for the trailing
  character, and `extract` let it through — on Windows the second
  copy silently overwrote the first under `--overwrite`, or
  extraction failed halfway without it. `check` now blocks the
  pair (SARIF rule registered, demo page mirrors it), `extract`
  refuses it, and `--policy linux` demotes it to info / allows it
  as distinct files, mirroring `CASE_COLLISION`. A lone trailing
  dot/space stays warn-only; two directories that merge on
  Windows (`a./` + `a/`) are not flagged. On a Windows host
  `extract` refuses the pair even under `--policy linux` (Win32
  strips regardless of policy, so distinct files cannot be
  honoured there); the same applies to the existing
  case/normalization allowances.
- **`extract` refuses a directory/file pair differing only by
  case** (`A/` + `a`): `check` already blocked it as
  `CASE_COLLISION` while `extract` let it through to collide on
  case-insensitive filesystems. `--policy linux` still allows it.

## [0.5.2] — 2026-12-30

### Fixed

- **`check` now sees canonical-path collisions extract already
  refused.** Collision keys are the canonical extraction path
  (`./` and empty segments dropped), so `./a.txt` + `a.txt`,
  `x/./y.txt` + `x/y.txt` and `a//b.txt` + `a/b.txt` report
  `DUPLICATE_ENTRY` (warn) instead of a clean `ok`, and
  `./Readme.txt` + `README.txt` still reports `CASE_COLLISION`.
  Repeated directory entries no longer warn (merging dirs is
  normal tar behaviour).
- **New `PATH_CONFLICT` (high)**: a directory and a file claiming
  the same path (`d/` + `d`, either order), or an entry sitting
  under a file (`a` + `a/b.txt`) — extraction outcome depends on
  entry order and tool, and `extract` already refused both while
  `check` said `ok`. Symlink ancestors stay `LINK_THROUGH` only.
  SARIF rule registered; demo page mirrors both checks.

## [0.5.1] — 2026-12-30

### Added

- **`NORMALIZATION_COLLISION` (high)**: two entries that are the
  same name in different Unicode spellings (NFC vs NFD, e.g.
  `café.txt` with U+00E9 vs e + U+0301) are now blocked in
  `check` and refused by `extract` — on normalization-insensitive
  filesystems (macOS APFS/HFS+) they are one file and silently
  overwrite each other. `--policy linux` demotes the finding to
  info and lets `extract` proceed, mirroring `CASE_COLLISION`.
  Keys are hand-written NFD (recursive canonical decomposition +
  canonical ordering, Hangul syllables algorithmic) from an
  embedded Unicode 15.0 table — no new dependency. Honest
  limits: compatibility forms (ﬁ, ①, …) are not folded
  (filesystems do not fold them either), and characters assigned
  after Unicode 15.0 pass through undecomposed. Fixes #4.

## [0.5.0] — 2026-12-29

### Added

- **bzip2 support: `.tar.bz2`/`.tbz2` and single-file `.bz2`** in
  `check`, `extract` and nested-archive recursion. Hand-written
  zero-dependency bzip2 decoder (same supply-chain reasoning as
  the inflate decoder): block CRC + combined stream CRC verified,
  concatenated streams decoded in sequence, trailing garbage and
  legacy randomised blocks refused, 4 GiB decompressed-stream cap
  and bomb-ratio early stop with honest partial coverage, exactly
  like tar.gz. New format values `tar.bz2`/`bzip2`, new warn code
  `BZIP2_INNER_UNKNOWN` (single-file bzip2, inner type unknown).
  xz/zstd-compressed TAR, RAR and 7z remain unsupported
  (`UNSUPPORTED_FORMAT`, exit 2).
- **Optional external content scanning: `--content-scan
  clamav|yara|both`** on `check` and `extract` (off by default;
  unpackvet itself is not antivirus). Entry contents (nested
  inners scanned separately) are written to a private temp
  directory (0700, generated names, deleted after scanning — the
  one documented exception to check's no-write rule) and handed
  to external `clamscan`/`yara` (`--yara-rules` required for
  YARA; `--clamscan-path`/`--yara-path`/`--scan-timeout`
  supported). Honest gate semantics: missing scanner or rules is
  `CONTENT_SCAN_UNAVAILABLE` (critical, exit 2, never
  pretend-clean); encrypted/over-cap (256 MiB per entry, 512 MiB
  total)/inner-not-separately-scanned entries are
  `CONTENT_NOT_SCANNED` (high, blocks); scanner errors/timeouts
  are `CONTENT_SCAN_ERROR` (high); matches are
  `MALWARE_DETECTED` (critical, ClamAV) / `YARA_MATCH` (high).
  JSON gains always-present `content_scan` accounting
  (requested/status/scanners/entries_scanned/
  entries_not_scanned/matches/note), `coverage.contents` becomes
  `scanned_external` only when every entry was scanned (else
  `partial`), `status` gains `content_findings_present`, SARIF
  gains the new rules, and `extract` refuses on any incomplete
  scan or match before writing anything. MCP never scans.
  Integration is tested with fake scanner scripts; real
  ClamAV/YARA were not available on the development machine, so
  real-scanner behaviour is not claimed as verified.
- GitHub Action gains `content-scan`/`yara-rules` inputs;
  pre-commit hook now matches `.bz2`/`.tbz2`; examples gain
  `normal.tar.bz2` and `sample.txt.bz2`.


## [0.4.1] — 2026-12-29

### Added

- **`INVISIBLE_CHARS` check (high).** Entry names containing
  invisible format characters — zero-width space (U+200B), BOM
  (U+FEFF), soft hyphen (U+00AD), word joiner and invisible
  operators (U+2060–U+2064), deprecated format controls
  (U+206A–U+206F), Mongolian vowel separator (U+180E) and
  deprecated tag characters (U+E0001, U+E0020–U+E007F) — now block
  at the default `--fail-on high`: the displayed name is not the
  real name and may disguise the type or impersonate another file.
  ZWNJ/ZWJ (real joining in Persian/Arabic names and emoji
  sequences), direction marks and variation selectors stay
  unflagged. `extract` hard-refuses these names, the human report
  escapes them as `\u{XXXX}`, and SARIF gains the matching rule.

### Fixed

- **Windows reserved-name list completed.** `CONIN$`/`CONOUT$`
  (console device names) and the superscript-digit forms
  `COM¹`–`COM³` / `LPT¹`–`LPT³` from Microsoft's naming guidance
  now trip `WINDOWS_RESERVED` (and strict-policy `extract`
  refusal) like `CON`/`COM1` already did. `COM0`/`LPT0` remain
  unflagged, as before.

## [0.4.0] — 2026-12-29

### Added

- **ZIP symlink targets are really resolved.** The target is read
  from the entry data region (stored/deflate, CRC-verified, capped)
  and `..` is resolved against the link's own directory: escaping
  targets (absolute, drive, above the archive root, including
  dip-out-and-back-in) are high `SYMLINK` and block at the default
  `--fail-on high`; in-archive targets warn. Targets that cannot be
  read or verified (encrypted, unsupported method, corrupt,
  oversize, aggregate cap, or an empty TAR linkname) are high
  `SYMLINK_UNVERIFIED` / `HARDLINK_UNVERIFIED` — never assumed
  internal. (Behaviour change: a ZIP symlink to `/etc/passwd`
  previously warned and passed; it now blocks.)
- **`unpackvet check --verify-data` deep verification.** Per ZIP
  entry: local header vs central directory agreement
  (`LOCAL_HEADER_MISMATCH`), actual decompressed size
  (`SIZE_MISMATCH`) and CRC32 (`CRC_MISMATCH`), streamed
  stored/deflate decompression with nothing written or stored;
  corrupt streams are `DATA_CORRUPT`, unsupported methods
  `DATA_UNVERIFIED`, encrypted entries count as unverified.
  TAR/tar.gz/gzip record real bytes read/decompressed. The report
  states exactly what was verified via `coverage`
  (`crc: checked|partial`, `sizes: measured|measured_partial`) and
  the new `verify_data` object (verified/unverified counts, real
  `bytes_read`/`decompressed_bytes`; `null` in default mode, which
  is unchanged).
- **Resource budgets for `check`.** Input size, entry count, path
  depth, link count, finding count, report size, wall-clock time
  and deep-verification output are capped (defaults follow the
  `--policy` preset, strict tightest; overridable via
  `--max-input-size`, `--max-entries`, `--max-depth`, `--max-links`,
  `--max-findings`, `--max-report-size`,
  `--time-limit`/`--time-limit-ms`, `--max-verify-output`). Any
  breach is a high `BUDGET_EXCEEDED` and blocks; truncation or
  early stop is stated, never a silent ok.
- **Complete upload-sarif example** (bilingual,
  `docs/examples/github-action-sarif.md` + copyable
  `docs/examples/code-scanning.yml`): the Action writing SARIF does
  not reach Code Scanning without the
  `github/codeql-action/upload-sarif` step, `security-events: write`
  permission and `if: always()` upload.

## [0.3.0] — 2026-12-29

### Added

- **Controlled safe extraction**: `unpackvet extract <archive>
  --to <dir> [--policy strict]` (explicit opt-in; `check` stays
  read-only and the default). Extract vets the archive itself
  (same rules as `check`, nested recursion included) and only then
  writes. The archive is read once through one handle; checking
  and extraction use the identical bytes, the SHA-256 is reported,
  and the handle is re-read after writing to verify the hash —
  in-place tampering mid-extraction is detected and extracted
  files are removed (a rename replacement cannot affect the open
  handle or the checked bytes; a local attacker racing the
  destination directory is narrowed, not eliminated — documented).
  Hard refusals no policy/`--fail-on` can waive: path traversal,
  absolute paths, symlink/hardlink restoration, device/FIFO/socket,
  setuid/setgid, encrypted entries, unknown entry types, duplicate
  paths. Limits on entry count / total bytes / per-file bytes /
  path depth (`--max-files`/`--max-total-size`/`--max-file-size`/
  `--max-depth`; preset defaults, `strict` tightest), declared
  sizes pre-checked and actual bytes enforced while writing.
  Existing files are not overwritten unless `--overwrite`;
  symlinked targets/parents are always refused. ZIP is
  stored/deflate only with per-entry CRC32/size verification and
  local/central header agreement; TAR/tar.gz entries are
  re-validated against the checked list while streaming. Files
  land via temp file + verified placement; on failure this run's
  writes are cleaned up (originals replaced under `--overwrite`
  cannot be restored and are named). Exit codes: 0 extracted,
  1 refused (nothing written), 2 failed (cleaned up). `--json`
  report with per-file SHA-256. Not antivirus: contents are not
  scanned for malware.
  受控安全解压 `extract --to <目录> [--policy strict]`：显式
  opt-in，先体检后解压，同一句柄同一份字节+SHA-256 前后校验，
  硬拒绝穿越/绝对路径/链接恢复/设备/FIFO/setuid/加密/重名，
  限条目数/总大小/单文件/深度，不覆盖（--overwrite 除外，
  符号链接永远拒绝），ZIP 逐条 CRC 校验，失败清理已写文件。
- **Recursive nested-archive checking** in `check` (and the
  `extract` gate), on by default: nested ZIP/TAR/tar.gz/gzip
  entries are vetted recursively (depth 3, 64 MiB per archive,
  256 MiB total, at most 128 archives; `--nested-depth N`,
  `--no-nested` to turn off). Inner findings merge with
  `outer!inner` entry paths; a checked-clean nested archive is an
  `info` `NESTED_ARCHIVE` finding (no longer blocks `agent`/
  `release`), an unreadable/unsupported inner stays `warn`, and
  over-limit inners are `NESTED_LIMIT` (warn). JSON gains
  `nested: {checked, unchecked}`; `coverage.nested_archives` is
  now `checked`/`partial`/`not_checked` honestly. New codes:
  `NESTED_LIMIT`, `CRC_MISMATCH` (nested ZIP entry CRC failure,
  high), `UNSUPPORTED_ENTRY` (unknown TAR entry types, warn).
  MCP `check_archive` gains optional `nested`/`nested_depth`.
  嵌套包默认递归体检（深度/单包/总量/个数限额防递归炸弹，
  --no-nested 可关），内层问题以「外层!内层」路径报告，
  coverage 如实 checked/partial/not_checked，MCP 同步参数。
- **`strict` policy preset**: warnings block, ratio ceiling 50,
  broad warn→high escalation; for `extract` also tighter limits
  (10k entries / 512 MiB total / 256 MiB per file / depth 16),
  Windows-name refusal and executable-bit stripping.
  新增 `strict` 策略预设（最严）。
- `linux` preset now demotes `CASE_COLLISION` to `info`
  (case-sensitive filesystem), and `extract --policy linux`
  allows case-differing entries.
  `linux` 预设将大小写冲突降为 info。

### Changed

- Positioning: unpackvet is now a preflight checker **and** a
  controlled extractor. The old "never extracts" line applies to
  `check` (still the default, still read-only) and to the MCP
  server (still no extract tool); extraction exists only as the
  explicit `extract` command above.
  定位更新：体检 + 受控解压；check 与 MCP 仍只读。

## [0.2.0] — 2026-12-29

### Added

- SARIF 2.1.0 output: `--sarif` (or `--format human|json|sarif`)
  emits a SARIF log whose rules are the archive-check/1 finding
  codes (levels error/warning/note), with stable partial
  fingerprints and verdict/status/coverage/policy in run
  properties — for GitHub code scanning and similar consumers.
  Exit codes are unchanged; the exit-2 class emits a
  failed-invocation SARIF log (`executionSuccessful: false`,
  `status: not_checked`), never a pass shape.
  SARIF 2.1.0 输出：`--sarif`，规则为 finding code，供 GitHub
  code scanning 等消费；退出码不变，解析错误输出失败 invocation。
- Policy presets `--policy default|strict-ci|windows|linux|agent|release`:
  each bundles a gate threshold (`--fail-on`), a ratio ceiling
  (`--max-ratio`) and per-code severity adjustments (e.g. `windows`
  escalates `WINDOWS_RESERVED`/`LONG_PATH`/`CASE_COLLISION` to
  high; `linux` escalates link warnings and demotes Windows-only
  warnings to info; `agent`/`release`/`strict-ci` fail on warn).
  Explicit `--fail-on`/`--max-ratio` override the preset. JSON
  reports gain a `policy` field; MCP `check_archive` gains the
  matching optional `policy` argument (input and output schema).
  策略预设 `--policy …`：打包门禁阈值/膨胀比/个别发现级别，
  显式参数优先；JSON 新增 `policy`，MCP 同步可选 `policy`。
- GitHub Action entry point (`action.yml`):
  `uses: xiaoyuzhou21/unpackvet@v0.2.0` with `path`, optional
  `policy`/`fail-on`/`max-ratio`/`sarif-file`/`version`/`lang`;
  downloads the runner-platform release binary, verifies it
  against `SHA256SUMS.txt`, exposes `verdict`/`exit-code` outputs
  and fails the step on exit 1/2.
  GitHub Action 入口：下载对应平台二进制并验 SHA256，跑门禁，
  退出码 1/2 时步骤失败。

## [0.1.8] — 2026-12-29

### Added

- Full `.tar.gz` / `.tgz` vetting: a hand-written streaming inflate
  decompresses in memory only (never to disk, no files written),
  each gzip member's CRC32/ISIZE/FHCRC is verified, and entries
  get the full TAR checks. Trailing garbage or a glued-on second
  archive (non-zero data after the TAR end-of-archive marker) is
  refused with exit 2; the decompressed stream has a 4 GiB safety
  cap, past which a `critical` `BOMB_RATIO` is reported (only the
  part up to the cut-off was checked). `format` is `"tar.gz"`.
  `.tar.gz`/`.tgz` 全量体检：手写 inflate 只在内存里流式解压
  （不落盘、不写文件），逐成员校验 CRC32/ISIZE/FHCRC，条目按
  TAR 全量检查；尾部垃圾/拼接第二归档拒绝（退出码 2），解压流
  4 GiB 安全上限、超限报 critical `BOMB_RATIO`。膨胀比在流中途
  已证超限（>10 MiB 且 >上限×压缩大小）时提前停止，`coverage`
  如实降级（`structure: partial`、`crc: not_checked`、
  `sizes: measured_partial`）；pax 待用数据有总量上限
  （1024 键 / 1 MiB），扩展头计入条目上限。A proven bomb ratio
  stops the stream early with honestly downgraded `coverage`;
  pending pax data is capped (1024 keys / 1 MiB) and extension
  headers count toward the entry cap.
- `--fail-on info|warn|high|critical` (default `high`): findings at
  or above the level make `verdict` `block` and exit 1. The MCP
  `check_archive` tool gains the matching optional `fail_on`
  argument. 新增 `--fail-on` 可配置门禁阈值（默认 high），
  MCP `check_archive` 同步可选 `fail_on` 参数。
- JSON report gains `status`
  (`no_structural_findings` / `structural_findings_present` /
  `not_checked`), `coverage`
  (`structure`/`contents`/`crc`/`nested_archives`/`sizes` — what
  was actually checked, e.g. `declared_only` vs `measured_stream`),
  and `fail_on`, so `ok` cannot be misread as "safe".
  `ENCODING_LEGACY` findings gain an auditable `encoding` field
  (`raw_hex`, `guess`, `confidence` — a heuristic score, not a
  probability — and `alternatives`). JSON 新增
  `status`/`coverage`/`fail_on`，`ENCODING_LEGACY` 另带
  `encoding` 审计字段（confidence 是启发式分数、非概率）。

### Changed

- Single-file gzip is now verified as a whole stream with a
  measured decompressed size, instead of trusting the trailer
  ISIZE declaration: a forged ISIZE is now a parse error
  (exit 2). It is still vetted at the outer layer only — inner
  contents are not checked — and `GZIP_INNER_UNKNOWN` wording now
  says so. A file named `.tar.gz` (or with FNAME `.tar`) whose
  inner content is not tar is a parse error (exit 2).
  单文件 gzip 改为整流校验 + 实测解压大小，不再拿 ISIZE 声明值
  当大小（伪造 ISIZE 现退出码 2）；仍只体检外层、内层不查，
  `GZIP_INNER_UNKNOWN` 措辞已更新；命名 `.tar.gz`/FNAME 为
  `.tar` 但内层非 tar 退出码 2。
- The human report escapes control / bidirectional-control
  characters (shown as `\u{001B}`) instead of printing them raw
  into the terminal; JSON still carries the raw value.
  人类报告转义控制/双向控制字符（显示为 `\u{001B}` 形式），
  不再原样吐进终端；JSON 仍给原值。

### Notes

- Still unsupported, reported as `UNSUPPORTED_FORMAT` with exit 2,
  never silently passed: RAR, 7z, and bzip2/xz/zstd-compressed
  TAR. ZIP checking still reads only central-directory declared
  values and does not verify CRCs. The demo page is still a
  simplified ZIP-only subset. ok ≠ safe. 46 tests total.
  RAR/7z、bzip2/xz/zstd 压缩 TAR 仍不支持（退出码 2）；ZIP 仍只
  查中央目录声明值、不验 CRC；演示页仍是简化版只查 ZIP。

## [0.1.7] — 2026-12-28

### Added

- `ENCODING_LEGACY` filename-encoding guess widened from GBK-only to
  GBK / Big5 / Shift_JIS / EUC-KR (issue #1): cross-decoding signals
  (halfwidth katakana, kana/hangul in the wrong candidate, byte
  structure priors) pick the most plausible legacy encoding, the
  finding names the guess, and `preview` shows that decoding —
  previously Big5/Shift_JIS/EUC-KR names got a wrong GBK preview.
  The guess is heuristic and can be wrong for short kanji/hanzi-only
  names valid in several encodings; ties keep the historical GBK
  preference. 2 new CLI tests (43 total).
  老式文件名编码推断扩到 GBK/Big5/Shift_JIS/EUC-KR，finding 报
  推测编码；此前非 GBK 老式名预览是错的。推测可能猜错，文档已明说。

### Fixed

- `ENCODING_LEGACY` wording: a valid UTF-8 name that merely lacks
  the flag is now reported as exactly that (not "probably GBK"),
  and a name flagged UTF-8 whose bytes are not valid UTF-8 no
  longer claims the flag is missing.
  合法 UTF-8 漏标、标了 UTF-8 却非法两种情况措辞改准。

## [0.1.6] — 2026-12-28

### Fixed

- `WINDOWS_RESERVED` false negative: a reserved stem carrying a
  trailing space (`con .txt`, `nul .log`, `com1 .txt`) passed with
  no finding, although Windows strips that space and treats the
  name as the reserved device. The stem is now space-trimmed
  before the reserved-name check. Edge cases pinned by test
  (issue #2): `COM0`/`LPT0`/`com10`/`console` stay clean, reserved
  names nested in or as a directory component are flagged,
  trailing space/dot names stay flagged. 1 new CLI test (41 total).
  Windows 保留名漏检修复：词干带尾空格的名字（如 `con .txt`）
  此前悄悄放行，现报 `WINDOWS_RESERVED`；边界用例已钉测试。

### Added

- Public spec registry `docs/archive-check-1.md`
  (**archive-check/1**): every finding code with severity, JSON
  report and exit-code contract, versioning promise (codes never
  reused/redefined), honest limits. README (zh/en) links it from
  the Checks section. Docs only; no behaviour change.
  公开规范注册表 archive-check/1，中英 README 加规范入口。
  仅文档，行为不变。

## [0.1.5] — 2026-12-28

### Added

- Single-file gzip vetting, header/trailer only, never
  decompressed: original name from FNAME (UTF-8 tried first,
  else ISO-8859-1), declared uncompressed size from trailer
  ISIZE. The usual name checks apply to the inner name
  (traversal, double-extension disguise, executables, nested
  archives, …) and `BOMB_RATIO` uses the declared ISIZE.
  `format` is `"gzip"`, `entries` is 1. New sample
  `examples/sample.txt.gz`.
- `GZIP_INNER_UNKNOWN` (`warn`): no FNAME and the inner type
  cannot be told from the file name — only the outer layer was
  checked; if the inner file is really a tar, its entries were
  not checked. Re-check the inner file after decompressing.

### Notes

- `.tar.gz` / `.tgz` (or an FNAME ending in `.tar`) stays
  `UNSUPPORTED_FORMAT`, exit 2: the tar entry list lives inside
  the compressed data and cannot be seen without decompressing.
  7z/RAR likewise remain unsupported — a safe read-only header
  parse was evaluated and not shipped rather than pretending.
- ISIZE is modulo 2^32 and multi-member gzip reflects only the
  last member; like ZIP central-directory values these are
  declared values and can lie. CRCs are not verified.
- 1 new CLI test (38 total).

## [0.1.4] — 2026-12-28

### Added

- Red-team gap fixes — three entry kinds that previously passed
  with no finding now block (`high`):
  - `SPECIAL_FILE`: character/block device and FIFO entries
    (TAR typeflags `3`/`4`/`6`, or ZIP unix-mode type bits;
    socket `0o140000` in ZIP too). Extraction may create
    device/pipe nodes on disk.
  - `SETUID`: setuid/setgid permission bits (TAR mode field or
    ZIP unix mode). Running such an entry after extraction may
    escalate to the owner's privileges. Legitimate system
    tarballs can trip this — that is deliberate for a download
    gate; the finding says so.
  - `LINK_THROUGH`: an entry located under a symlinked
    directory in the same archive, which extraction may write
    through the link to outside the archive. Judged
    order-independently; sibling names sharing a prefix
    (`link2/…` next to `link`) do not false-positive.
- 2 new CLI tests (37 total) covering all three in TAR and ZIP
  plus the no-false-positive cases.

## [0.1.3] — 2026-12-28

### Added

- MCP server mode: `unpackvet mcp [--lang zh|en]` (stdio,
  newline-delimited JSON-RPC 2.0) with one read-only tool,
  `check_archive {path, max_ratio?}`, returning the identical
  report as CLI `--json` (text content + `structuredContent`,
  declared `outputSchema`, read-only annotations). A `block`
  verdict is a normal result; unsupported/corrupt/unreadable
  (CLI exit 2) and bad arguments return `isError: true`.
  No extract/write/execute tool exists. Hardening: 1 MiB cap per
  protocol line (oversized line rejected, server survives),
  JSON-RPC id validation. `docs/mcp.md` rewritten from draft to
  implemented, Chinese first then English. 5 new MCP integration
  tests (35 total: 24 CLI + 5 MCP + 6 unit).
- Desktop app (Tauri, drag-and-drop, Chinese GUI) from the
  preceding commit ships with this version: installers
  (dmg/setup.exe/deb/AppImage, unsigned) are published as the
  separate `app-v0.1.3` release; the CLI release stays `latest`.

### Notes

- Binary size 624,448 bytes (~610 KiB), local Linux x86_64
  release build; the MCP/JSON modules account for the growth
  from v0.1.2. Still no new dependencies beyond `encoding_rs`.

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
