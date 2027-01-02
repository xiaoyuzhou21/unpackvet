# unpackvet archive-check/1 规范 / Archive Check Specification

> 状态 / Status：**archive-check/1**，对应 unpackvet v0.5.x（check 契约；`extract` 为 v0.3.0 新增的显式命令，不在本规范内）
> 现行契约，本页为公开注册表。finding 编号一经发布**永不复用、
> 永不改义**；JSON 字段只增不改名；破坏性变更升大版本
> （archive-check/2）并保留旧文。README 的检查项表与本页同步
> 维护，不一致时以本页 + 实现为准并欢迎提 issue。
>
> **archive-check/1**, the current unpackvet v0.5.x check contract (`extract`, added in v0.3.0, is a separate explicit command outside this spec).
> Finding codes are never reused or redefined; JSON fields are
> additive only; breaking changes bump the major version.

`unpackvet check` 在**解压之前**只读体检压缩包（ZIP / TAR
（未压缩、`.tar.gz`/`.tgz`、`.tar.bz2`/`.tbz2`）/ 单文件
gzip/bzip2）：看条目名、链接、大小与结构，嵌套包默认递归体检，
不解压落盘、默认不写入、不修改被检查文件（压缩 TAR 只在内存里
流式解压过一遍，校验流 CRC）。它不是杀毒软件，默认不扫描内容
恶意性；可选 `--content-scan clamav|yara|both` 把内容交给外部
扫描器（私有临时目录、扫完删除；扫描器缺失退出码 2、没扫到的
条目阻断，见注册表）——
**ok ≠ 安全**，只表示结构没触发下列检查。受控解压是显式命令
`unpackvet extract --to <目录> --policy strict`，不在本规范内。

`unpackvet check` vets an archive **before** extraction, read-only
(ZIP / TAR, uncompressed, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2` /
single-file gzip/bzip2),
with recursive nested-archive checking by default: entry names,
links, sizes, structure. It never extracts to disk or modifies
the file (compressed TAR is stream-decompressed in memory only,
stream CRCs verified), and it is not antivirus by default
(optional `--content-scan` delegates to external ClamAV/YARA) —
**ok ≠ safe**. Controlled extraction is the explicit
`unpackvet extract --to <dir> --policy strict` command, outside
this spec.

```sh
unpackvet check suspicious.zip            # 人类可读 / human report
unpackvet check suspicious.zip --json     # 机读 / machine-readable
unpackvet check suspicious.zip --max-ratio 50
unpackvet check suspicious.tar.gz --fail-on warn   # 更严门禁 / stricter gate
```

## finding 注册表 / Finding registry

严重级 severity：`info`（递归查过且干净的嵌套包）· `warn` ·
`high` · `critical`。退出码由是否达到门禁阈值 `--fail-on`
（默认 `high`，随 `--policy` 预设变化）决定（见下）。

| 编号 Code | 严重级 | 检查内容 Check |
|---|---|---|
| `PATH_TRAVERSAL` | critical | 条目路径含 `..` 段、会逃出解压目录（Zip-Slip）/ entry path escapes the extraction dir |
| `ABSOLUTE_PATH` | high | 条目路径为绝对路径（`/etc/...`、`C:\...`、`\\share\...`）/ absolute entry path |
| `LINK_THROUGH` | high | 条目位于符号链接目录之下，解压可能顺链接写到包外（与条目顺序无关）/ entry under a symlinked dir |
| `SPECIAL_FILE` | high | 字符/块设备、FIFO（TAR typeflag 或 ZIP unix 模式；ZIP 含 socket）/ device, FIFO or socket entry |
| `SETUID` | high | 条目带 setuid/setgid 权限位 / setuid/setgid bits |
| `BOMB_RATIO` | high；解压流超 4 GiB 上限时 critical | 未压缩:压缩比例超过 `--max-ratio`（默认 100，且未压缩 ≥ 10 MiB 才报）；压缩流超 4 GiB 安全上限 / decompression-bomb ratio; compressed stream past the 4 GiB cap |
| `ENCRYPTED` | high | 条目已加密，解压前无法验证内容 / encrypted entry, contents unverifiable |
| `DOUBLE_EXTENSION` | high | 文件名伪装真实类型，如 `invoice.pdf.exe` / disguised double extension |
| `CASE_COLLISION` | high | 两条目仅大小写不同，大小写不敏感文件系统上会冲突 / case-only name collision |
| `NORMALIZATION_COLLISION` | high | 两条目是同一名字的 NFC/NFD 不同写法，规范化不敏感文件系统（APFS/HFS+）上会冲突；extract 拒绝（linux 策略除外）/ NFC vs NFD same-name collision |
| `WINDOWS_NAME_COLLISION` | high | 两条目剥掉每段尾点/空格后在 Windows 上同路径（a.txt 与 a.txt.），互相覆盖；extract 拒绝（linux 策略除外）/ same Windows path after trailing dot/space stripping |
| `VCS_METADATA` | warn | 条目路径含版本控制元数据段（.git/.hg/.svn，含 .GIT/ 与 .git./ 变体），解压进已有仓库可埋 hooks/改仓库配置；默认警告，strict/agent/release 升 high 阻断 / version-control metadata component; warn by default, high under strict/agent/release |
| `AUTORUN_CONFIG` | warn | 条目是自动执行配置（.vscode/tasks.json、.devcontainer/、autostart/LaunchAgents/systemd user/Windows 启动文件夹/cron、shell 启动文件、.envrc、PowerShell profile、Python 启动钩子 sitecustomize.py/usercustomize.py 与 site-packages *.pth、编辑器启动配置 .vimrc/nvim init/emacs init 与 .vim/plugin、nvim/plugin 插件脚本、会话/终端启动配置 .xprofile/.tmux.conf/.screenrc、调试器/REPL 启动配置 .gdbinit/.lldbinit/.irbrc/.Rprofile/.julia/config/startup.jl/.ipython/profile_*/startup/*.py、窗口管理器/桌面会话启动配置 sway/i3 config、hypr/hyprland.conf、bspwm/bspwmrc、awesome/rc.lua、qtile/config.py、xmonad/xmonad.hs、openbox/autostart、.fluxbox/startup、.xsessionrc、数据库客户端/Jupyter 启动配置 .psqlrc/.sqliterc/.mongorc.js/.duckdbrc/.jupyter/jupyter_*_config.py、浏览器 native messaging host 清单 NativeMessagingHosts/native-messaging-hosts 里的 .json、Web 服务器目录级配置 .htaccess/.user.ini/web.config、系统事件钩子脚本 profile.d/*.sh、logrotate.d/*、udev/rules.d/*.rules、dbus-1/services/*.service、NetworkManager/dispatcher.d/*、network/if-up.d 等、etc/crontab、系统维护与认证钩子 apt.conf.d、pacman/libalpm hooks、grub.d、kernel/postinst.d、initramfs-tools hooks/scripts、letsencrypt renewal-hooks、dhclient hooks、ppp/ip-up.d、libvirt hooks、polkit-1/rules.d、pam.d、sudoers.d、modprobe.d、modules-load.d、ld.so.preload、ld.so.conf.d、systemd/system 单元与 generators、xdg/autostart、etc/anacrontab、etc/profile），落到对应位置后无需手动运行就自己执行；默认警告，strict/agent/release 升 high 阻断 / auto-run configuration entry; warn by default, high under strict/agent/release |
| `CREDENTIAL_PLANT` | warn | 条目是 SSH 访问植入文件（authorized_keys、.ssh/config 的 ProxyCommand、.ssh/rc、.ssh/environment、.ssh/known_hosts），解压进家目录可给别人开 SSH 登录门或执行命令；默认警告，strict/agent/release 升 high 阻断 / SSH access-planting entry; warn by default, high under strict/agent/release |
| `AGENT_CONFIG_PLANT` | warn | 条目是 AI Agent 工具配置（.mcp.json、.claude/settings.json 的 hooks/放行规则、.cursor/mcp.json、.vscode/mcp.json、.codex/config.toml、.gemini/settings.json），可定义工具会启动的命令/hooks/放行规则，解压进项目/家目录后包里命令可能在用 Agent 打开项目时运行（有些工具启动 MCP 前先问批准）；默认警告，strict/agent/release 升 high 阻断 / AI agent tool config-planting entry; warn by default, high under strict/agent/release |
| `TOOL_CONFIG_PLANT` | warn | 条目是开发者工具配置（.gitconfig/.config/git/config、.aws/config 的 credential_process、.docker/config.json 的 credsStore、.kube/config 的 exec 插件、.cargo/config.toml 的 rustc-wrapper、.yarnrc.yml 的 yarnPath、.npmrc、.gradle/init.gradle、.terraformrc、.gnupg/gpg-agent.conf），可定义工具之后会执行的命令或改道依赖/凭据来源，解压进家目录/项目后下一次跑对应工具可能执行包里命令；默认警告，strict/agent/release 升 high 阻断 / developer-tool config-planting entry; warn by default, high under strict/agent/release |
| `BIDI_SPOOF` | high | 文件名含双向文本控制符（U+202A–U+202E、U+2066–U+2069），可视觉调换扩展名；U+200E/U+200F 不报 / bidi control chars in name |
| `CONTROL_CHARS` | high | 文件名含控制字符（如 ESC），终端列出可注入转义序列 / control chars in name |
| `INVISIBLE_CHARS` | high | 文件名含不可见格式字符（U+200B/U+FEFF/U+00AD/U+2060–U+2064/U+206A–U+206F/U+180E/标签字符），显示名≠真名；U+200C/U+200D 连接与方向标记不报；extract 硬拒绝 / invisible format chars in name; ZWNJ/ZWJ and direction marks not flagged |
| `UNSUPPORTED_FORMAT` | high，退出码 2 | xz/zstd 压缩 TAR、RAR、7z 等明确报告，不假装检查过 / unsupported format, reported not passed |
| `SYMLINK` | warn；目标逃逸包外时 high | 符号链接条目（ZIP 目标真读数据区解析、按链接目录解析 `..`）/ symlink entry, ZIP target read from data region |
| `SYMLINK_UNVERIFIED` / `HARDLINK_UNVERIFIED` | high | 链接目标读不出/无法验证，不假定指向包内 / link target unverifiable, treated as escaping |
| `HARDLINK` | warn；目标逃逸包外时 high | 硬链接条目 / hardlink entry |
| `GZIP_INNER_UNKNOWN` / `BZIP2_INNER_UNKNOWN` | warn | 单文件 gzip/bzip2 内层不明：整流已校验、大小已实测，只体检了外层，内层内容未查 / single-file inner type unknown; stream verified and size measured, outer layer only |
| `MALWARE_DETECTED` | critical（`--content-scan`） | 外部 ClamAV 判定条目内容为恶意软件 / external ClamAV flags entry contents as malware |
| `YARA_MATCH` | high（`--content-scan`） | 外部 YARA 规则命中条目内容 / external YARA rule matches entry contents |
| `CONTENT_NOT_SCANNED` | high（`--content-scan`） | 条目/内层内容没扫描到，未扫描≠干净，阻断 / contents not scanned; not clean, blocks |
| `CONTENT_SCAN_ERROR` | high（`--content-scan`） | 外部扫描器出错/超时，结果不完整 / external scanner error or timeout, incomplete |
| `CONTENT_SCAN_UNAVAILABLE` | critical，退出码 2（`--content-scan`） | 要求的扫描器/规则不可用，内容未扫描 / requested scanner or rules unavailable, not scanned |
| `LONG_PATH` | warn | 路径 > 260 字符或单段 > 255，Windows 解压可能失败 / over-long path |
| `EXECUTABLE` | warn | 可执行/脚本类型（`.exe`、`.bat`、`.sh` 等），值得看一眼、不等于有害 / executable entry |
| `NESTED_ARCHIVE` | 已递归查 info；未查 warn | 条目本身是压缩包，默认递归体检、内层发现以「外层!内层」路径合并；warn 表示读不了/不支持/加密或 `--no-nested` / nested archive, checked recursively by default (info) or unchecked (warn) |
| `NESTED_LIMIT` | warn | 嵌套包超递归限额（深度 3 / 单包 64 MiB / 总量 256 MiB / 128 个）未查，防递归炸弹 / nested archive over recursion limits, unchecked |
| `CRC_MISMATCH` | high | ZIP 条目 CRC32 与内容对不上（嵌套递归或 `--verify-data` 深度校验）/ ZIP entry CRC32 mismatch |
| `LOCAL_HEADER_MISMATCH` | high | `--verify-data`：ZIP 本地头与中央目录不一致 / local vs central header mismatch (deep mode) |
| `SIZE_MISMATCH` / `DATA_CORRUPT` / `DATA_UNVERIFIED` | high | `--verify-data`：实际大小≠声明 / 数据流损坏 / 方法不支持深度校验 / deep-mode size, corruption, unverifiable method |
| `BUDGET_EXCEEDED` | high | 资源预算超限（输入/条目/深度/链接/发现/报告/时间/校验输出），超限部分未查完、阻断 / resource budget exceeded, blocked |
| `UNSUPPORTED_ENTRY` | warn | 不认识的条目类型（如 TAR 稀疏文件）/ unrecognised entry type |
| `DUPLICATE_ENTRY` | warn | 同一规范化提取路径（./ 与空段不算不同文件）出现多次，后者静默覆盖前者；重复目录条目不报 / duplicate canonical extraction path |
| `PATH_CONFLICT` | high | 文件与目录同路径（d/ 与 d），或条目位于文件之下（a 与 a/b.txt），解压结果取决于顺序与工具；符号链接祖先只报 LINK_THROUGH / file/directory path conflict |
| `WINDOWS_RESERVED` | warn | Windows 保留设备名（CON/PRN/AUX/NUL/CONIN$/CONOUT$/COM1–9/LPT1–9/上标 COM¹–³、LPT¹–³）、非法字符、或以空格/点结尾 / Windows-reserved or illegal name |
| `ENCODING_LEGACY` | warn | ZIP 条目名非 ASCII 且未标 UTF-8（或标了却非法），启发式推测 GBK/Big5/Shift_JIS/EUC-KR 并在消息里报推测编码，解码展示，另带 `encoding` 审计字段（`raw_hex`/`guess`/`confidence`/`alternatives`，confidence 是启发式分数非概率）；合法 UTF-8 漏标也会报并明说（已知误报形态），短名推测可能猜错 / legacy-encoded name, guessed-encoding preview with auditable `encoding` field |

## JSON 报告与退出码 / JSON report & exit codes

`--json` 输出单行 JSON：`format`
（`zip`/`tar`/`tar.gz`/`tar.bz2`/`gzip`/`bzip2`/`unsupported`/
`unknown`）、结论 `verdict`、`status`
（`no_structural_findings`/`structural_findings_present`/
`content_findings_present`/`not_checked`）、`coverage`
（`structure`/`contents`/`crc`/`nested_archives`/`sizes`，实际
查了什么，取值如 `checked`/`not_checked`/`outer_only`/
`declared_only`/`measured_stream`/`partial`/`not_applicable`/`none`；
`nested_archives` 为 `checked`/`partial`/`not_checked`）、
`fail_on`（本次门禁阈值）、`policy`（策略预设）、
`nested`（`checked`/`unchecked` 计数）、`content_scan`
（外部扫描账目：requested/status/scanners/entries_scanned/
entries_not_scanned/matches/note；`coverage.contents` 全部扫到
才 `scanned_external`，否则 `partial`/`not_checked`）、
`verify_data`（默认 `null`；
`--verify-data` 深度模式为已验/未验条目数与实际读取/解压字节）、
条目统计与 `findings[]`（每条含
`code`、`severity`、`entry` 与本地化说明；`ENCODING_LEGACY`
另带推测编码解码的 `preview` 与 `encoding` 审计字段）。JSON
字段名恒英文，值随 `--lang zh|en`。完整字段以 README 的
JSON 示例（真实捕获）为准，字段只增不改名，消费方须容忍
未知字段与未知 finding 编号。

`--json` prints one-line JSON: `format`, `verdict`, `status`,
`coverage` (what was actually checked), `fail_on`, entry stats and
`findings[]` (`code`, `severity`, `entry`, localized message;
`preview` and `encoding` for `ENCODING_LEGACY`). Field names stay
English; consumers must tolerate unknown fields and codes.

| 退出码 Exit | 含义 Meaning |
|---|---|
| `0` | 通过或只有警告：无达到 `--fail-on`（默认 high）的发现 / pass or warnings only (nothing at or above `--fail-on`, default high) |
| `1` | 未通过（拦截）：至少一项发现达到 `--fail-on`（默认 high/critical），**不要解压** / blocked — do not extract |
| `2` | 用法/解析错误：参数错误、文件不可读、格式不支持或包损坏；什么都没验证过，应视为「未知」而非「安全」/ usage or parse error — unknown, not safe |

MCP 工具 `check_archive`（可选 `fail_on`/`policy`/`nested`/
`nested_depth` 参数，与 CLI 相同）与 CLI 共用同一套检查、编号
与结论（见 [mcp.md](mcp.md)），MCP 只是传输层，且没有解压工具。

## 诚实边界 / Honest limits

- 只看结构，不查文件内容恶意性（加密条目内容看不到；嵌套包默认
  递归查结构，超限/读不了的如实报未查，见上表与 `coverage`）。
  默认顶层 ZIP 只查中央目录声明值、不验 CRC（嵌套体与符号链接目标
  读出并验 CRC）；`--verify-data` 深度模式逐条验本地头一致性、
  实际大小与 CRC，`coverage`/`verify_data` 明示。TAR 大小默认是
  声明值（深度模式实测）；压缩 TAR 大小是实测解压流、CRC 已校验。ZIP/TAR 内嵌套包靠扩展名+魔数识别，
  伪装成非压缩包名字的内层包不递归。
- `.tar.gz`/`.tar.bz2` 全量体检（内存流式解压、不落盘；尾部
  垃圾/拼接第二归档拒绝，退出码 2；解压流 4 GiB 上限；bzip2
  块 CRC+组合 CRC 全校验、拼接多流按序解、旧式随机化块拒绝）。
  xz/zstd 压缩 TAR、RAR、7z 明确报 `UNSUPPORTED_FORMAT`，绝不
  悄悄放行。命名为压缩 TAR 但内层非 tar，报解析错误（退出码 2）。
- 内容扫描只通过显式 `--content-scan` 交给外部 ClamAV/YARA：
  条目字节只进私有临时目录（0700、生成名、扫完删除），扫描
  上限单条目 256 MiB/总量 512 MiB；扫描器缺失退出码 2、没扫到
  的条目 high 阻断、命中按注册表级别阻断。扫描结论来自外部
  工具，扫干净不保证安全。MCP 永不扫描。
- 人类报告转义控制/双向控制字符（`\u{001B}` 形式），JSON 给原值。
- ok 只表示「没触发 archive-check/1 的检查」，不构成安全背书；
  来源不可信的包，即使 ok 也应先在隔离环境处理。

Structure only by default, contents not scanned for malware
unless `--content-scan` delegates to external ClamAV/YARA
(missing scanner = exit 2, unscanned entries block; nested
archives are recursively structure-checked by default; see
`coverage`); `.tar.gz`/`.tar.bz2` are fully vetted in memory,
xz/zstd TAR/RAR/7z is reported, never silently passed; ok —
scanned or not — is not a safety endorsement.

## 规范套件 / The vet spec suite

| 规范 Spec | 管什么 Scope | 链接 |
|---|---|---|
| pipefit skill-lint/1 | 技能包 lint 规则与分数徽章 | https://github.com/xiaoyuzhou21/pipefit/blob/main/docs/skill-lint-rules.md |
| unpackvet archive-check/1（本页） | 解压前体检 finding 编号与退出码 | 本页 |
| ctxscrub/1 | 上下文条目 provenance schema 与写入闸门 | https://github.com/xiaoyuzhou21/ctxscrub/blob/main/docs/ctxscrub-1.md |
| receipt/1 + taint/1 | 确定性回执账本与来源授权 | https://github.com/xiaoyuzhou21/receiptvet/blob/main/docs/receipt-1.md |
| vetkit manifest/1 | 统一入口工具清单与路由契约 | https://github.com/xiaoyuzhou21/vetkit/blob/main/docs/vetkit-manifest-1.md |
| 套件总览 Suite index | 全部规范的版本与状态 | https://github.com/xiaoyuzhou21/vetkit/blob/main/docs/specs.md |
