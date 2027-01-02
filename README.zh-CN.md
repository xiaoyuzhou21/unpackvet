**🌐 语言 / Language：简体中文 · [English](README.md)** · 英文界面：`unpackvet --lang en --help`（默认跟随 locale）

# unpackvet

> 解压之前，先给压缩包做一次体检；确需解压，用受控的 `unpackvet extract --policy strict`。

[![CI](https://img.shields.io/github/actions/workflow/status/xiaoyuzhou21/unpackvet/ci.yml?branch=main&label=CI)](https://github.com/xiaoyuzhou21/unpackvet/actions)
[![Release](https://img.shields.io/github/v/release/xiaoyuzhou21/unpackvet)](https://github.com/xiaoyuzhou21/unpackvet/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![xiaoyuzhou21/unpackvet MCP server](https://glama.ai/mcp/servers/xiaoyuzhou21/unpackvet/badges/score.svg)](https://glama.ai/mcp/servers/xiaoyuzhou21/unpackvet)

**小巧单二进制 · 只读体检 + 受控解压 · ZIP + TAR + `.tar.gz`/`.tgz` + `.tar.bz2`/`.tbz2` + 单文件 gzip/bzip2 · 可选 ClamAV/YARA 内容扫描联动 · JSON + 退出码供 agent/CI 做门禁。** 安装：下载 [Release 二进制](https://github.com/xiaoyuzhou21/unpackvet/releases)（Linux/macOS/Windows），或 `git clone https://github.com/xiaoyuzhou21/unpackvet && cd unpackvet && cargo build --release --locked`

`unpackvet` 是一个小巧的解压前检查 + 受控解压工具，面向 ZIP、TAR
（未压缩、`.tar.gz`/`.tgz`、`.tar.bz2`/`.tbz2`）和单文件
gzip/bzip2。`check`（默认）只读：`.tar.gz`/`.tar.bz2` 只在内存里
流式解压体检（不落盘、默认不写文件），条目按 TAR 全量检查，嵌套包
递归体检。可选地（`--content-scan clamav|yara|both`）把条目内容交给
你已安装的外部 ClamAV/YARA 扫描器、结果并入同一份报告与门禁——
unpackvet 本身仍不是杀毒软件（见下）。它检查条目名、链接、大小与结构——提前报出
那些通常在解压之后才爆雷的问题：路径穿越（Zip-Slip）、
指向包外的符号链接/硬链接、链接目录写穿、设备/FIFO 特殊文件、
setuid/setgid、解压炸弹比例、嵌套压缩包、双扩展名伪装、
大小写冲突、Windows 保留名，以及 ZIP 里没标 UTF-8、很可能是老式
编码（GBK/Big5/Shift_JIS/EUC-KR）的文件名（并给出推断解码的预览名）。

确需解压时，`unpackvet extract <包> --to <目录> --policy strict`
会自己先体检、再在硬限额下解压（拒绝穿越/链接恢复/设备/setuid，
限条目数/大小/深度，默认不覆盖，ZIP 逐条验 CRC，失败清理），
见下文「受控安全解压」。

它为「当门禁」而设计：人可以在解压下载文件前先跑一遍；AI agent 或
CI 任务可以用 `--json` 运行，并根据退出码决定是否允许进入解压步骤，
或直接让 `extract --policy strict` 当解压步骤。

## 桌面 App（不用命令行，直接安装）

把 ZIP / TAR / tar.gz / tar.bz2 压缩包拖进窗口，解压前先体检：路径穿越、链接逃逸、解压炸弹、双扩展名伪装、老式编码文件名乱码。App 只读、永不解压落盘、不改原文件（受控解压仅 CLI：`unpackvet extract --policy strict`）。

**[⬇️ 下载桌面 App（v0.5.18，与命令行版同一 Release）](https://github.com/xiaoyuzhou21/unpackvet/releases/tag/v0.5.18)**：macOS `.dmg` / Windows `setup.exe` / Linux `.deb`（另有免安装 AppImage），双击安装即可，不用解压 tar.gz。未签名（没买证书）：macOS 首次右键点 App → 打开；Windows 点「更多信息 → 仍要运行」。Intel Mac 暂未覆盖。说明见 [app/README.md](app/README.md)。

## 安装（一键 / 让 AI 装 / 手动）

macOS / Linux 一行搞定（自动识别系统、校验 SHA256、装到 `~/.local/bin`，不用 sudo）：

```sh
curl -fsSL https://raw.githubusercontent.com/xiaoyuzhou21/unpackvet/main/install.sh | sh
```

Windows PowerShell：

```powershell
irm https://raw.githubusercontent.com/xiaoyuzhou21/unpackvet/main/install.ps1 | iex
```

> 不放心 `curl | sh` 很正常：脚本很短，先打开 [install.sh](install.sh) 看完再跑，或者到 [Releases](https://github.com/xiaoyuzhou21/unpackvet/releases) 手动下载对应系统的包并核对 `SHA256SUMS.txt`。装好后运行 `unpackvet --version` 验证。

**让 AI 帮你装**——把这一句话复制给你的 AI agent：

> 请帮我安装 unpackvet：从 https://github.com/xiaoyuzhou21/unpackvet 的最新 Release 下载适合我系统的版本，校验 SHA256，装到 PATH 并运行 `unpackvet --version` 验证，装好告诉我怎么用（一句话：解压前先体检：`unpackvet check <文件.zip>`，安全解压：`unpackvet extract <文件.zip> --to <目录> --policy strict`）。

## unpackvet 是什么——以及不是什么

unpackvet 覆盖压缩包工作流的两个切片：**解压前检查**（`check`，
默认、只读）与**受控解压**（`extract`，显式 opt-in）。说清楚：

- ✅ **`check` 永不解压。** 检查命令（与 MCP 服务器）永远不把内容
  解压落盘、不修改压缩包（`.tar.gz`/`.tar.bz2` 只在内存里流式
  解压过一遍做体检），默认不写任何文件。唯一明说的例外：加
  `--content-scan` 时条目内容会写进私有临时目录（0700、生成名）
  交给外部扫描器、扫完删除。解压只通过显式的 `extract` 命令、
  在下述硬规则下发生，绝不是体检的副作用。
- ❌ **不是杀毒软件。** 默认不扫描文件内容查恶意软件，也不声称
  某个包「安全」——只报告其结构是否触发了下述检查。
  `--content-scan clamav|yara|both` 是把内容扫描交给外部扫描器：
  结论来自那个工具；扫描器缺失报 `CONTENT_SCAN_UNAVAILABLE`
  （退出码 `2`，绝不假装干净），没扫到的条目报
  `CONTENT_NOT_SCANNED` 并阻断。**ok ≠ 安全**，扫没扫都一样。
- ❌ **只支持 ZIP、TAR（未压缩、`.tar.gz`/`.tgz`、
  `.tar.bz2`/`.tbz2`）和单文件 gzip/bzip2**（check 与 extract
  均可）。压缩 TAR 在内存里流式解压体检（不落盘），校验流 CRC
  （gzip 逐成员 CRC32/ISIZE/FHCRC；bzip2 块 CRC+组合 CRC，手写
  零依赖解压器），条目按 TAR 全量检查；尾部垃圾或拼接的第二
  归档会被拒绝（退出码 `2`），拼接的 gzip/bzip2 多流按序解，
  旧式随机化 bzip2 块明确拒绝。xz/zstd 压缩的 TAR、RAR、7z 都
  **不支持**，会以 `UNSUPPORTED_FORMAT` 明确报告、退出码 `2`，
  绝不悄悄放行。单文件 gzip/bzip2 整流校验（CRC、实测解压
  大小）后体检外层；内层若是压缩包则递归体检，否则内层内容
  不检查。
- ❌ **与 WinRAR、7-Zip 无任何关联**，也与其他解压软件无关联。

## 状态

v0.5.18——**系统维护与认证钩子并入 `AUTORUN_CONFIG`**
（warn 级自动执行检查新增：系统维护与认证钩子（`apt.conf.d` 的 DPkg 钩子、`pacman`/`libalpm` hooks 的 `Exec` 在包事务时执行，`grub.d` 脚本被 `grub-mkconfig` 执行，`kernel/postinst.d` 等在内核安装时经 run-parts 执行，`initramfs-tools` 的 hooks/scripts 在生成/启动 initramfs 时执行，`letsencrypt` renewal-hooks 在证书续期时执行，dhclient hooks 被 source、`ppp/ip-up.d` 等经 run-parts 执行，`libvirt` hooks 在虚拟机事件时执行，`polkit-1/rules.d` 的 JS 被 polkitd 执行，`pam.d` 的 `pam_exec.so` 在认证时执行，`sudoers.d` 授予 sudo 权限，`modprobe.d` 的 `install` 指令与 `modules-load.d` 加载内核模块，`ld.so.preload` 把共享库注入每个动态链接程序、`ld.so.conf.d` 改道库搜索路径，`systemd/system` 单元与 generators 在开机/登录时运行，`xdg/autostart` 桌面自启动，`etc/anacrontab` 定时执行，`etc/profile` 等系统 shell 启动文件在每个登录 shell 执行，多以 root 身份；没有 `pacman.d`/`libalpm` 层的 `hooks/*.hook`、没有 `polkit-1` 层的 `rules.d/*.rules`、没有 `libvirt` 层的 `hooks/qemu`、`kernel/postinst.d` 与 `sudoers.d` 里带点的名字、`modprobe.d` 非 `.conf`、裸 `profile`/`anacrontab` 不报）。口径与
`AUTORUN_CONFIG` 其余项一致：默认警告（系统备份是正当
用途），`strict`/`agent`/`release` 策略升为 high 阻断，
`extract` 同口径。演示页同步。）
v0.5.17——**系统事件钩子脚本并入 `AUTORUN_CONFIG`**
（warn 级自动执行检查新增：`profile.d/*.sh`（登录时被
source）、`logrotate.d/*` 与 `etc/logrotate.conf`
（postrotate/prerotate 在日志轮转时执行）、
`udev/rules.d/*.rules`（`RUN+=` 在设备事件时执行）、
`dbus-1/services/*.service`（`Exec=` 在 D-Bus 激活时
启动）、`NetworkManager/dispatcher.d/*`（网络变化时
执行）、`network/if-up.d` 等目录里名字不含点的脚本
（网卡 up/down 时经 run-parts 执行）、`etc/crontab`，
落位后多以 root 身份自动执行。只认会被自动加载的名字
与位置：`profile.d` 里的非 `.sh`、没有 `udev` 层的
`rules.d/*.rules`、没有 `dbus-1` 层的
`services/*.service`、没有 `NetworkManager` 层的
`dispatcher.d/*`、`if-up.d` 里带点的名字不报。口径与
`AUTORUN_CONFIG` 其余项一致：默认警告（系统备份是正当
用途），`strict`/`agent`/`release` 策略升为 high 阻断，
`extract` 同口径。演示页同步。）
v0.5.16——**Web 服务器目录级配置并入 `AUTORUN_CONFIG`**
（warn 级自动执行检查新增：`.htaccess`（Apache）、
`.user.ini`（PHP CGI/FPM）、`web.config`（IIS）。解压进
站点目录后服务器下一次请求就自动读取，可把文件映射到
CGI/PHP 处理器或 handlers/modules，或用
`auto_prepend_file` 让每个请求先执行包里带来的代码；
实际生效取决于服务器的 AllowOverride/功能委派设置。
只认这三个会被服务器自动读取的精确名字：`.htpasswd`
（纯凭据存储）、`.htaccess.bak`/`web.config.bak` 备份、
`nginx.conf`（不会从站点目录自动加载）不报。口径与
`AUTORUN_CONFIG` 其余项一致：默认警告（站点备份是正当
用途），`strict`/`agent`/`release` 策略升为 high 阻断，
`extract` 同口径。演示页同步。）
v0.5.15——**浏览器 native messaging host 清单并入
`AUTORUN_CONFIG`**（warn 级自动执行检查新增：
`NativeMessagingHosts/`（Chrome/Chromium/Brave/Edge）与
`native-messaging-hosts/`（Firefox）目录里的 `.json` 清单，
清单的 `path` 指定一个本机程序，浏览器扩展一连接就自动
启动它，无需手动运行。只认这两个会被浏览器扫描的目录：
别处扩展自己的 `manifest.json`、目录里的非 JSON 文件
不报。Windows 上清单位置由注册表指向、任意路径都可能，
靠路径认不出来，不假装覆盖。口径与 `AUTORUN_CONFIG`
其余项一致：默认警告（家目录备份是正当用途），
`strict`/`agent`/`release` 策略升为 high 阻断，
`extract` 同口径。演示页同步。）
v0.5.14——**数据库客户端/Jupyter 启动配置并入
`AUTORUN_CONFIG`**（warn 级自动执行检查新增：客户端启动时
自动执行的 `.psqlrc`（`\!`）、`.sqliterc`/`.duckdbrc`
（`.shell`）、`.mongorc.js`/`.mongoshrc.js`（JS），以及
Jupyter 服务启动时执行的 Python
`.jupyter/jupyter_*_config.py`。只认会被自动加载的名字与
位置：裸 `jupyter_server_config.py`（不在 `.jupyter` 里）、
`jupyter_*_config.json`（纯设置）、`.pgpass`（纯凭据存储）
不报。口径与 `AUTORUN_CONFIG` 其余项一致：默认警告
（dotfiles 备份是正当用途），`strict`/`agent`/`release`
策略升为 high 阻断，`extract` 同口径。演示页同步。）
v0.5.13——**窗口管理器/桌面会话启动配置并入
`AUTORUN_CONFIG`**（warn 级自动执行检查新增：登录时可
`exec`/`exec-once` 执行命令的 sway/i3 `config` 与
`hypr/hyprland.conf`；窗口管理器启动时自动执行的启动脚本
`bspwm/bspwmrc`、`awesome/rc.lua`、`qtile/config.py`、
`xmonad/xmonad.hs`（及 `.xmonad/xmonad.hs`）、
`openbox/autostart`/`autostart.sh`、`.fluxbox/startup`、
`herbstluftwm/autostart`；以及图形登录时被 source 执行的
`.xsessionrc`。只认会被自动加载的名字与位置：裸 `config`、
`i3status/config`（状态栏设置）、`hypr/hyprpaper.conf`
（壁纸设置）、`openbox/rc.xml`（按键绑定、登录时不执行）、
`.fluxbox/init`（纯设置）不报。口径与 `AUTORUN_CONFIG`
其余项一致：默认警告（dotfiles 备份是正当用途），
`strict`/`agent`/`release` 策略升为 high 阻断，`extract`
同口径。演示页同步。）
v0.5.12——**调试器/REPL 启动配置并入 `AUTORUN_CONFIG`**（warn 级
自动执行检查新增：打开调试器就执行 shell/python 的
`.gdbinit`/`.config/gdb/gdbinit`/`.lldbinit`，以及解释器/REPL
启动时自动执行的 `.irbrc`/`.pryrc`、`.Rprofile`、
`.julia/config/startup.jl`、`.octaverc`、`MATLAB/startup.m`、
`.ipython/profile_*/startup/*.py` 与 `ipython_config.py`、
`.radare2rc`/`.rizinrc`。只认会被自动加载的名字与位置：裸
`gdbinit`/`startup.jl`、`.julia` 根目录的 `startup.jl`、没有
`profile_*` 层的 `.ipython/startup`、`.Rhistory`/`.irb_history`
等历史记录不报。口径与 `AUTORUN_CONFIG` 其余项一致：默认警告
（dotfiles 备份是正当用途），`strict`/`agent`/`release` 策略
升为 high 阻断，`extract` 同口径。演示页同步。）
v0.5.11——**会话/终端启动配置并入 `AUTORUN_CONFIG`**（warn 级
自动执行检查新增：图形登录或 `startx` 时执行任意命令的
`.xprofile`/`.xsession`/`.xinitrc`；tmux 启动时 `run-shell`
会执行的 `.tmux.conf` 与 `tmux/tmux.conf`；screen 启动时
`exec` 会执行的 `.screenrc`。shell 启动文件清单同时补齐
`.bash_logout`/`.zlogout`、`.kshrc`、`.cshrc`/`.tcshrc`、
`.login`/`.logout`。裸 `tmux.conf`/`screenrc`、
`.Xresources`/`.Xdefaults`（只是资源设置、不执行命令）不报。
口径与 `AUTORUN_CONFIG` 其余项一致：默认警告（dotfiles 备份
是正当用途），`strict`/`agent`/`release` 策略升为 high
阻断，`extract` 同口径。演示页同步。）
v0.5.10——**编辑器启动配置并入 `AUTORUN_CONFIG`**（warn 级自动
执行检查新增：打开编辑器就执行任意命令的启动脚本——
`.vimrc`/`_vimrc`/`.gvimrc`、`nvim/init.lua`/`init.vim`、
`.emacs`/`.spacemacs`、`.emacs.d/init.el`、
`.config/emacs/init.el`、`.atom/init.js`，以及
`.vim/plugin/`、`nvim/plugin/` 里的插件脚本。只认编辑器会
自动加载的位置：裸 `vimrc`、插件仓库根目录的
`plugin/*.vim`、`.config/nvim/lua/*`（要 init 主动
`require`）、编辑器 `settings.json` 等纯设置不报。口径与
`AUTORUN_CONFIG` 其余项一致：默认警告（dotfiles 备份是正当
用途），`strict`/`agent`/`release` 策略升为 high 阻断，
`extract` 同口径。演示页同步。）
v0.5.9——**Python 启动钩子并入 `AUTORUN_CONFIG`**（warn 级自动
执行检查新增：`sitecustomize.py`/`usercustomize.py`——落在
`sys.path` 或用户 site 目录时，Python 每次启动自动导入执行；
以及直接位于 `site-packages`/`dist-packages` 里的 `*.pth`
文件，其中 `import` 开头的行会在解释器启动时被 `site` 模块
执行。别处的 `.pth` 不生效、不报，`my_sitecustomize.py` 这类
近似名也不报。口径与 `AUTORUN_CONFIG` 其余项一致：默认警告
（venv/家目录备份是正当用途），`strict`/`agent`/`release`
策略升为 high 阻断，`extract` 同口径。演示页同步。）
v0.5.8——**开发者工具配置植入警告**（新增 warn 级
`TOOL_CONFIG_PLANT`：`.gitconfig`/`.config/git/config`、
`.aws/config`（`credential_process`）、`.docker/config.json`
（`credsStore`）、`.kube/config`（exec 凭据插件）、
`.cargo/config.toml`（`build.rustc-wrapper`）、`.yarnrc.yml`
（`yarnPath`）、`.npmrc`、`.gradle/init.gradle`、
`.terraformrc`、`.gnupg/gpg-agent.conf` 解压进家目录/项目后，
下一次跑对应工具可能执行其中定义的命令，或把依赖/凭据来源
改道。dotfiles/项目备份带这些是正当用途，所以默认只警告、
不硬拒，`strict`/`agent`/`release` 策略升为 high 阻断，
`extract` 同口径。纯凭据存储（`.aws/credentials`/
`.git-credentials`/`.netrc`）不报。SARIF 规则已注册，演示页
同步。）
v0.5.7——**AI Agent 配置植入警告**（新增 warn 级
`AGENT_CONFIG_PLANT`：`.mcp.json`、`.claude/settings.json`
（hooks + permissions 放行规则）、`.cursor/mcp.json`、
`.vscode/mcp.json`、`.codex/config.toml`（`mcp_servers`）、
`.gemini/settings.json` 解压进项目/家目录后会被对应工具加载，
其中可定义工具会启动的命令、hooks 或放行规则，包里带来的命令
可能在你用 Agent 打开项目时运行——有些工具启动 MCP 前会先问
你批准。项目/dotfiles 备份带这些是正当用途，所以默认只警告、
不硬拒，`strict`/`agent`/`release` 策略升为 high 阻断，
`extract` 同口径。纯指令文本（`CLAUDE.md`/`AGENTS.md`/
`.cursor/rules/*`）不报。SARIF 规则已注册，演示页同步。）
v0.5.6——**SSH 访问植入警告**（新增 warn 级 `CREDENTIAL_PLANT`：
`authorized_keys`、`.ssh/config`（`ProxyCommand`）、`.ssh/rc`、
`.ssh/environment`、`.ssh/known_hosts` 解压进家目录后能给别人开
SSH 登录门或在 ssh/登录时执行命令。家目录备份带 `.ssh` 是正当
用途，所以默认只警告、不硬拒，`strict`/`agent`/`release` 策略
升为 high 阻断，`extract` 同口径。私钥/公钥文件本身
（`id_ed25519`、`id_rsa.pub`）不报。SARIF 规则已注册，演示页
同步。）
v0.5.5——**自动执行配置警告**（新增 warn 级 `AUTORUN_CONFIG`：
不用手动运行、落到对的位置就自己执行的条目会被标出——
`.vscode/tasks.json`（任务可设为打开文件夹时自动运行）、
`.devcontainer/` 生命周期命令、`.config/autostart/*.desktop`、
`LaunchAgents`/`LaunchDaemons` 的 plist、`systemd/user/` 单元、
Windows 启动文件夹、`cron.d` 类定时任务、shell 启动文件
（`.bashrc`/`.zshrc` 等）、fish 启动配置、`.envrc`、PowerShell
profile。dotfiles/家目录备份带这些是正当用途，所以默认只警告、
不硬拒，`strict`/`agent`/`release` 策略升为 high 阻断，
`extract` 同口径。`.vscode/settings.json`/`launch.json`、
`.github/workflows/*`、`Makefile`/`package.json` 不报。SARIF
规则已注册，演示页同步。）
v0.5.4——**版本控制元数据警告**（新增 warn 级 `VCS_METADATA`：
条目路径含 `.git`/`.hg`/`.svn` 段——大小写变体 `.GIT/` 与
Windows 剥尾点后的 `.git./` 同样命中——解压进已有仓库可能埋入
可执行 hooks（`.git/hooks/*`、`.hg/hgrc` 的 `[hooks]`）或改写
仓库配置（`.git/config` 的 `core.fsmonitor`/`hooksPath`），之后
跑 git/hg 命令就可能执行包里带来的代码。正常源码包不含 `.git`，
误报面小；整仓备份恢复是正当用途，所以默认只警告、不硬拒，
`strict`/`agent`/`release` 策略升为 high 阻断，`extract` 同口径。
`.gitignore`/`.gitmodules`/`.github/` 不报。SARIF 规则已注册，
演示页同步。）
v0.5.3——**Windows 尾点/空格同路径碰撞阻断**（新增 high 级
`WINDOWS_NAME_COLLISION`：Windows 会剥掉每段路径结尾的点和空格，
`a.txt` 与 `a.txt.`（或 `a.txt `、`dir./x.txt` 与 `dir/x.txt`）
在 Windows 上是同一路径、互相覆盖；此前成对出现也只给尾字符
一条 warn，`extract` 还放行，在 Windows 上带 `--overwrite` 会
静默覆盖、不带会中途失败。现在 `extract` 拒绝这类配对
（`--policy linux` 除外，降为提示；Windows 主机上仍拒绝，
Win32 不管策略照样剥）；单个尾点/空格仍只 warn，
目录合并互不误报。`extract` 同时拒绝只差大小写的目录/文件
配对，与 `check` 口径一致。）
v0.5.2——**规范化路径碰撞与文件/目录结构冲突**（`./a.txt` 与
`a.txt`、`x/./y.txt` 与 `x/y.txt` 这类规范化后同路径的条目，
`check` 现在报 `DUPLICATE_ENTRY`，不再报 ok 而 `extract` 拒绝；
新增 high 级 `PATH_CONFLICT`：目录与文件同路径 `d/`+`d`、条目位于
文件之下 `a`+`a/b.txt`，解压结果取决于顺序与工具，默认阻断）。
v0.5.1——**Unicode 规范化同名碰撞阻断**（新增 high 级
`NORMALIZATION_COLLISION`：NFC 与 NFD 两种写法的同名文件在
macOS APFS/HFS+ 上互相覆盖；`extract` 拒绝解压，`--policy
linux` 下降为提示；手写 NFD 键、Unicode 15.0 正规分解表、
零新依赖，兼容形式不折叠）。修复 issue #4。
v0.5.0——**bzip2 支持**（`.tar.bz2`/`.tbz2` 与单文件 `.bz2`，
check + extract + 嵌套递归全通；手写零依赖解压器，块 CRC+组合
CRC 全校验，拼接多流按序解、尾部垃圾拒绝）与**可选外部内容
扫描**（check/extract 均支持 `--content-scan clamav|yara|both`：
私有临时目录、扫完删除；扫描器/规则缺失报
`CONTENT_SCAN_UNAVAILABLE` 退出码 2，没扫到的条目报
`CONTENT_NOT_SCANNED` 阻断，命中报 `MALWARE_DETECTED`/
`YARA_MATCH`；JSON 新增 `content_scan` 账目，
`coverage.contents` 为 `scanned_external`/`partial`；unpackvet
本身仍不是杀毒软件）。
v0.4.1——**不可见字符文件名阻断**（新增 high 级 `INVISIBLE_CHARS`：
零宽空格/BOM/软连字符/标签字符藏进文件名；ZWNJ/ZWJ 连接与方向标记
不误报；`extract` 硬拒绝），**Windows 保留名补全**（`CONIN$`/
`CONOUT$`、上标 `COM¹`–`COM³`/`LPT¹`–`LPT³`）。
v0.4.0——**ZIP 符号链接目标真解析**（逃逸或无法验证均为高级别、
默认阻断）、**`check --verify-data` 深度校验**（本地头/中央目录
一致性、逐条实际大小+CRC32，真实字节记入 `coverage`/`verify_data`）、
**资源预算**（输入/条目/深度/链接/发现/报告/时间/校验输出，超限报
`BUDGET_EXCEEDED` 绝不假 ok）、**upload-sarif 进 Code Scanning
完整示例**（[docs/examples/github-action-sarif.md](docs/examples/github-action-sarif.md)）。
v0.3.0——**受控安全解压**（`unpackvet extract <包> --to <目录>
--policy strict`：自己先体检，硬拒绝穿越/绝对路径/链接恢复/设备/
FIFO/setuid/加密/重名，限条目数/总大小/单文件/深度，默认不覆盖，
ZIP 逐条验 CRC32，同一句柄 SHA-256 前后校验，失败清理）、
**嵌套包默认递归体检**（深度 3、单包 64 MiB、总量 256 MiB、
最多 128 个，`--no-nested` 关闭，内层问题以「外层!内层」路径
报告，JSON 新增 `nested` 计数，新编号 `NESTED_LIMIT`/
`CRC_MISMATCH`/`UNSUPPORTED_ENTRY`）、**`strict` 策略预设**
（警告即拦截，extract 限额更紧且剥可执行位）。
v0.2.0 落地 SARIF 2.1.0 输出、策略预设与 GitHub Action；
v0.1.8 落地 `.tar.gz`/`.tgz` 全量体检。老式文件名编码推断
（GBK/Big5/Shift_JIS/EUC-KR）、特殊文件/setuid/链接写穿检查、
MCP 服务器模式（`unpackvet mcp`，只读工具 `check_archive`，
可选 `nested`/`nested_depth`，见 [docs/mcp.md](docs/mcp.md)）、
界面双语（`--lang zh|en`，默认跟随 locale）延续。

## 安装

从 [Release 页](https://github.com/xiaoyuzhou21/unpackvet/releases)
下载对应平台二进制（Linux x86_64、macOS arm64/x86_64、Windows x86_64），或从源码构建：

```sh
git clone https://github.com/xiaoyuzhou21/unpackvet.git
cd unpackvet
cargo build --release --locked
./target/release/unpackvet check some-archive.zip
```

有 Rust 工具链也可以从 [crates.io](https://crates.io/crates/unpackvet) 装：`cargo install unpackvet`（crates.io 版本可能落后于最新 Release，要最新版请用上面的 Release 二进制或源码构建）。

另有单文件离线拖放演示页（[demo/index.html](demo/index.html)，Release
里也附带；中文默认，可切换 English），在浏览器里检查 ZIP 的中央
目录，文件不离开你的设备。演示页是 CLI 规则的简化版。

## 用法

```sh
unpackvet check <文件> [--json|--sarif] [--policy 预设] [--verify-data] [--content-scan clamav|yara|both] [--max-ratio N] [--fail-on 级别] [--no-nested] [--nested-depth N] [--lang zh|en]
unpackvet extract <文件> --to <目录> [--policy strict] [--overwrite] [--json] [--content-scan clamav|yara|both] [--max-files N] [--max-total-size 大小] [--max-file-size 大小] [--max-depth N] [--no-nested] [--lang zh|en]
unpackvet mcp [--lang zh|en]   # MCP 服务器（stdio，只读 check_archive）
```

| 选项            | 含义                                                                 |
| --------------- | -------------------------------------------------------------------- |
| `--json`        | 输出机器可读的 JSON（单行），而非人类可读报告。                      |
| `--sarif`       | 输出 SARIF 2.1.0（仅 check；规则=finding code，级别 error/warning/note），供 GitHub code scanning 等消费。`--format human\|json\|sarif` 等价。退出码不变；解析错误输出失败 invocation 的 SARIF，绝不伪装通过。 |
| `--policy 预设` | 策略预设 `default\|strict\|strict-ci\|windows\|linux\|agent\|release`：打包门禁阈值、膨胀比上限与个别发现级别调整（见下表）；对 `extract` 还决定默认限额。显式 `--fail-on`/`--max-ratio` 覆盖预设。报告回显 `policy`。 |
| `--max-ratio N` | 当条目/整包的未压缩:压缩比例超过 `N` 时报告。默认随预设（default 为 100）；仅当条目（或整包）未压缩大小至少 10 MiB 时才报，避免小文件误报。 |
| `--fail-on 级别` | 发现达到该级别即未通过（`verdict` 为 `block`、退出码 `1`）：`info\|warn\|high\|critical`，默认随预设（default 为 `high`）。 |
| `--no-nested` | 关闭嵌套包递归体检（内层报未查 `NESTED_ARCHIVE` 警告，`coverage.nested_archives: "not_checked"`）。 |
| `--nested-depth N` | 嵌套递归深度上限 0–10（默认 3）。单包上限 64 MiB、总量预算 256 MiB、最多 128 个嵌套包；超限内层报 `NESTED_LIMIT` 警告，coverage 变 `partial`。 |
| `--content-scan clamav\|yara\|both` | 可选外部内容扫描（默认关；check + extract 均可）。条目内容（嵌套内层单独）写进私有临时目录（0700、生成名、扫完删除）交给外部 `clamscan`/`yara`；结果并入发现、JSON `content_scan` 账目与 `coverage.contents`（全部条目都扫到才 `scanned_external`，否则 `partial`）。扫描器/规则缺失：`CONTENT_SCAN_UNAVAILABLE`、退出码 `2`。加密/超限（单条目 256 MiB、总量 512 MiB）/内层未单独扫描：`CONTENT_NOT_SCANNED`（high）。命中：`MALWARE_DETECTED`（critical）/`YARA_MATCH`（high）。extract 扫描未完成或有命中一律拒绝。MCP 永不扫描。 |
| `--yara-rules 文件` | YARA 规则文件（`--content-scan yara\|both` 必填）。 |
| `--clamscan-path 路径` / `--yara-path 路径` | 扫描器程序位置（不在 PATH 时用；默认 `clamscan` / `yara`）。 |
| `--scan-timeout 秒` | 单个扫描器超时（默认 300）；超时报 `CONTENT_SCAN_ERROR`，绝不算干净。 |
| `--lang zh\|en` | 界面语言（help/体检报告/错误）。显式 `--lang` 优先（任意位置）；未指定跟随 locale（`LC_ALL` > `LC_MESSAGES` > `LANG`，首个非空值含 `zh` 为中文，否则英文）。JSON 字段名始终英文，值随语言。 |

### 退出码

| 退出码 | 含义                                                                 |
| ------ | -------------------------------------------------------------------- |
| `0`    | check 通过或只有警告：无达到 `--fail-on`（默认 `high`）的发现。extract 已解压。 |
| `1`    | check 未通过（拦截）：至少一项发现达到 `--fail-on`。extract 拒绝解压：没写任何文件。不要解压。 |
| `2`    | 用法或解析错误：参数错误、文件不可读、格式不支持或压缩包损坏。什么都没验证过——应视为「未知」，而非「安全」。extract 中途失败：本次写入已清理。 |

### 策略预设

| 预设 | `--fail-on` | `--max-ratio` | 级别调整 |
| --- | --- | --- | --- |
| `default` | `high` | 100 | 无 |
| `strict` | `warn` | 50 | 大范围警告→高（嵌套/内层不明/编码/可执行/加密/重名/大小写/Windows 名/超长路径/未知条目）；extract 限额最紧、拒绝 Windows 名、剥可执行位 |
| `strict-ci` | `warn` | 50 | 无（任何警告即拦截） |
| `windows` | `high` | 100 | `WINDOWS_RESERVED`/`LONG_PATH`/`CASE_COLLISION` 警告→高 |
| `linux` | `high` | 100 | `SYMLINK`/`HARDLINK` 警告→高；`WINDOWS_RESERVED`/`LONG_PATH` 警告→提示；`CASE_COLLISION`/`NORMALIZATION_COLLISION`/`WINDOWS_NAME_COLLISION`→提示 |
| `agent` | `warn` | 50 | `NESTED_ARCHIVE`/`NESTED_LIMIT`/`GZIP_INNER_UNKNOWN`/`BZIP2_INNER_UNKNOWN`/`ENCODING_LEGACY`/`EXECUTABLE`/`ENCRYPTED`/`VCS_METADATA`/`AUTORUN_CONFIG` 警告→高（递归查过且干净的嵌套包是 `info`，不拦截） |
| `release` | `warn` | 20 | `DUPLICATE_ENTRY`/`CASE_COLLISION`/`ENCODING_LEGACY`/`NESTED_ARCHIVE`/`NESTED_LIMIT`/`GZIP_INNER_UNKNOWN`/`BZIP2_INNER_UNKNOWN`/`VCS_METADATA`/`AUTORUN_CONFIG` 警告→高 |

### 受控安全解压（`extract`）

```sh
unpackvet extract 下载的包.zip --to ./out --policy strict
unpackvet extract release.tar.gz --to ./out --policy strict --json
```

`extract` 是显式 opt-in：`--to <目录>` 必须显式指定（绝不默认
当前目录），`check` 仍是只读默认。extract 自己先跑全量体检
（嵌套递归包括在内；`--no-nested` 只解外层，此时 `strict` 下
未查的嵌套包会拦截），再在硬规则下写入——**任何策略或
`--fail-on` 覆盖都不能放行**：

- **体检与解压同一份字节。** 压缩包经同一文件句柄单次读入，
  报告给出 SHA-256，写入后复读句柄校验哈希。解压期间原地篡改
  会被发现并删除已解文件；改名替换影响不到已打开的句柄与已
  体检字节。诚实限制：本地攻击者抢跑*目标目录*（在符号链接
  检查与最终落位之间动手）只能收窄（create-new 临时文件、
  不覆盖时硬链接落位、拒绝符号链接父目录），不能在所有平台
  完全消除。
- **写任何文件之前就拒绝**（退出码 `1`，目标目录都不创建）：
  路径穿越、绝对路径、符号/硬链接恢复、设备/FIFO/socket、
  setuid/setgid、加密条目、未知条目类型（如 TAR 稀疏文件）、
  包内重名、仅大小写不同的冲突（`--policy linux` 除外）、
  会覆盖压缩包本身的条目、符号链接目标目录/目标/父目录、
  以及未指定 `--overwrite` 时的已有文件。
- **限额**（声明值预检、实际字节写入时强制，撒谎的头部超不过）：

  | 限额 | `strict`/`agent` | `strict-ci`/`release` | `default`/`windows`/`linux` | 参数 |
  | --- | --- | --- | --- | --- |
  | 条目数 | 10,000 | 50,000 | 100,000 | `--max-files N` |
  | 解压总大小 | 512 MiB | 1 GiB | 2 GiB | `--max-total-size 大小` |
  | 单文件 | 256 MiB | 512 MiB | 1 GiB | `--max-file-size 大小` |
  | 路径深度 | 16 | 24 | 32 | `--max-depth N` |

- **校验后落位。** ZIP 只支持 stored/deflate，本地头必须与中央
  目录一致（名字/方法/CRC/大小），数据区重叠拒绝，逐条校验
  CRC32 与实际大小；TAR/tar.gz/tar.bz2 流式解压时逐条与体检
  清单对账；gzip 校验 CRC/ISIZE、bzip2 校验块 CRC+组合 CRC。每个文件先写目标目录里的临时文件，
  校验通过才落位（不覆盖时硬链接落位，已有文件绝不被静默
  替换）。权限只保留 rwx 位（setuid/setgid 永不应用；
  `strict`/`agent` 还剥可执行位）；不恢复时间戳与属主。
- **失败清理。** 中途失败（退出码 `2`）会删除本次创建的文件与
  目录。`--overwrite` 已替换的原文件无法恢复，报告会点名。
- `--json` 报告 `status`（`extracted`/`refused`/`failed`）、
  `archive_sha256`、逐文件 `entries[]`（含 SHA-256）、
  `findings`、`refusals`、`content_scan` 账目与清理说明。
  extract **不是杀毒软件**：不加 `--content-scan clamav|yara|both`
  就不扫描内容；加了则扫描未完成或有命中都在写任何文件之前
  拒绝解压（扫描结论来自外部工具）。

### GitHub Action

```yaml
- uses: xiaoyuzhou21/unpackvet@v0.5.18
  with:
    path: dist/release.tar.gz
    policy: strict-ci
    sarif-file: unpackvet.sarif   # 可选，如供 upload-sarif
```

Action 按 runner 平台下载 Release 二进制、用 `SHA256SUMS.txt` 校验、
跑门禁、输出 `verdict`/`exit-code`，退出码 1/2 时让步骤失败。
注意：`sarif-file` 只是把 SARIF 写到 runner 上，**必须再加
`github/codeql-action/upload-sarif` 步骤**才会进 GitHub Code Scanning；
完整示例（中英，含权限与 `if: always()` 要点）见
[docs/examples/github-action-sarif.md](docs/examples/github-action-sarif.md)。

### 示例（人类可读输出，真实捕获）

```text
$ unpackvet check examples/evil.zip
结论: 未通过（严重）——先别解压，这个包有高/严重项。
文件: examples/evil.zip（ZIP）
里面有 5 个条目，压缩后 215 B，解压后约 261 B。
嵌套包递归体检: 已查 1 个，未查 0 个（未查的见下面 NESTED 提示）。

体检报告: 发现 4 个问题:

1. [严重] 文件名里带 ../，解压时可能写到你选的文件夹外面去（Zip-Slip）
   文件: ../../evil.txt
   修复建议: 不要解压这个包；来源不可信就直接删掉

2. [高] 和包里的「A.txt」只差大小写，在 Windows/macOS 上解压会互相覆盖
   文件: a.txt
   修复建议: 先别直接解压；让发送方改名，或在大小写敏感的文件系统里处理

3. [高] 双扩展名伪装：看起来像 .pdf 文件，其实是可执行的 .exe 程序
   文件: 发票.pdf.exe
   修复建议: 不要双击打开；这多半是伪装成文档/图片的病毒

4. [提示] 嵌套包已递归体检（第 1 层，内层 1 个条目，0 个警告以上问题，详见带「!」路径的条目）
   文件: inner.zip
   修复建议: 内层问题按其自身级别处理；解压内层时仍建议用 unpackvet extract

（check 只读检查结构与嵌套包，tar.gz/tar.bz2 只在内存里流式过一遍、不解压落盘、没写任何文件；文件内容不查恶意软件，ok 不等于安全。受控解压用 unpackvet extract。）
$ echo $?
1
```

### 示例（JSON 输出，真实捕获，美化排版）

```sh
unpackvet check examples/evil.zip --json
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
     "message": "文件名里带 ../，解压时可能写到你选的文件夹外面去（Zip-Slip）",
     "suggestion": "不要解压这个包；来源不可信就直接删掉"},
    {"severity": "high", "code": "CASE_COLLISION", "entry": "a.txt",
     "message": "和包里的「A.txt」只差大小写，在 Windows/macOS 上解压会互相覆盖",
     "suggestion": "先别直接解压；让发送方改名，或在大小写敏感的文件系统里处理"},
    {"severity": "high", "code": "DOUBLE_EXTENSION", "entry": "发票.pdf.exe",
     "message": "双扩展名伪装：看起来像 .pdf 文件，其实是可执行的 .exe 程序",
     "suggestion": "不要双击打开；这多半是伪装成文档/图片的病毒"},
    {"severity": "info", "code": "NESTED_ARCHIVE", "entry": "inner.zip",
     "message": "嵌套包已递归体检（第 1 层，内层 1 个条目，0 个警告以上问题，详见带「!」路径的条目）",
     "suggestion": "内层问题按其自身级别处理；解压内层时仍建议用 unpackvet extract"}
  ]
}
```

字段说明：

- `format`：`"zip"`、`"tar"`、`"tar.gz"`（`.tar.gz`/`.tgz`）、
  `"tar.bz2"`（`.tar.bz2`/`.tbz2`）、`"gzip"`/`"bzip2"`（单文件）、
  `"unsupported"`（认得出但不支持的格式，退出码 `2`）或
  `"unknown"`（用法/解析错误，退出码 `2`，另带 `error` 字段）。
- `verdict`：`"block"`（存在达到 `fail_on` 的发现）、`"warn"`
  （无达到 `fail_on` 的发现、但有 `warn` 及以上发现）或 `"ok"`
  （其余情况）。注意不支持格式与解析错误时 `verdict` 也是
  `"block"`、退出码为 `2`——请先按退出码分支。
- `status`：`"no_structural_findings"`（无结构发现——不等于安全）、
  `"structural_findings_present"`（有结构发现）、
  `"content_findings_present"`（只有外部扫描发现）或
  `"not_checked"`（没查成：不支持格式或用法/解析错误）。
- `coverage`：实际查了什么，防止把 `ok` 误读成「安全」。
  `structure`/`contents`/`crc`/`nested_archives`/`sizes` 五项，
  取值如 `checked`、`not_checked`、`outer_only`（单文件
  gzip/bzip2 的结构）、`declared_only`（ZIP/TAR 的大小是声明值）、
  `measured_stream`（压缩 TAR 的大小是实测解压流）、
  `partial`/`measured_partial`（膨胀比已证超限或触 4 GiB 上限提前
  停止，此时 `crc` 为 `not_checked`）、
  `not_applicable`（TAR 无 CRC）、`none`（没查成）。
  `nested_archives` 在全部嵌套包都递归查过（或没有嵌套包）时为
  `checked`，部分内层超限/读不了时为 `partial`，`--no-nested`
  时为 `not_checked`。`contents` 默认 `not_checked`（不查恶意
  软件），请求外部扫描且全部条目都扫到才 `scanned_external`，
  有条目没扫到或扫描器出错为 `partial`。
- `fail_on`：本次门禁阈值（`--fail-on`，默认 `"high"`）。
  `policy`：本次策略预设（默认 `"default"`）。
- `nested`：`{"checked": N, "unchecked": M}` 嵌套递归计数。
- `content_scan`：外部扫描账目，恒存在：`requested`、`status`
  （`not_requested`/`completed`/`partial`/`unavailable`/`error`/
  `not_scanned`）、`scanners`、`entries_scanned`、
  `entries_not_scanned`、`matches` 与人类可读 `note`。
  `completed` 只表示每个条目（嵌套内层单独）都交给了外部
  扫描器，不保证安全。
- `findings[].severity`：`"info" | "warn" | "high" | "critical"`
  （递归查过且干净的嵌套包报 `info`；内层发现的 `entry` 带
  「外层!内层」路径）。
- `findings[].preview`：可选；`ENCODING_LEGACY` 时为按推测的老式编码
  （GBK/Big5/Shift_JIS/EUC-KR，推测结果写在 `message` 里）解码的
  文件名，与已解码展示的 `entry` 相同，不是「乱码原文与预览对照」。
  短的纯汉字名在几种编码里都可能成立，推测可能猜错。
- `findings[].encoding`：可选，`ENCODING_LEGACY` 时给出可审计的
  推断依据：`raw_hex`（原名字节）、`guess`（推测编码，可为
  `null`）、`confidence`（启发式分数，**不是概率**）、
  `alternatives`（其他候选编码）。

## 检查项

finding 编号、严重级、JSON 报告与退出码是公开的版本化规范——
**archive-check/1**（编号永不复用、永不改义）：
[docs/archive-check-1.md](docs/archive-check-1.md)。
同属 [vet 规范套件](https://github.com/xiaoyuzhou21/vetkit/blob/main/docs/specs.md)。

| Code                       | 严重级 | 检查内容                                                                 |
| -------------------------- | ------ | ------------------------------------------------------------------------ |
| `PATH_TRAVERSAL`           | critical | 条目路径含 `..` 段、会逃出解压目录（Zip-Slip）。                      |
| `ABSOLUTE_PATH`            | high   | 条目路径为绝对路径（`/etc/...`、`C:\...`、`\\share\...`）。             |
| `SYMLINK`                  | warn，目标逃逸包外时 **high** | 符号链接条目。ZIP 目标会真读数据区解析（stored/deflate、CRC 校验），按链接所在目录解析 `..`：逃逸（绝对路径/盘符/跳出包根）为 high 并默认阻断，指向包内为 warn。 |
| `SYMLINK_UNVERIFIED` / `HARDLINK_UNVERIFIED` | high | 链接目标读不出/无法验证（加密、不支持的压缩方法、数据损坏、超限，或 TAR 链接名为空）：不假定指向包内，按逃逸处理并默认阻断。 |
| `HARDLINK`                 | warn，目标逃逸包外时 **high** | 硬链接条目（目标按包根解析）。                                     |
| `LINK_THROUGH`             | high   | 条目位于符号链接目录之下，解压时可能顺着链接写到包外（与条目顺序无关地判定）。 |
| `SPECIAL_FILE`             | high   | 特殊文件：字符/块设备、FIFO（TAR typeflag 或 ZIP unix 模式声明），ZIP 还含 socket。解压可能创建设备/管道节点。 |
| `SETUID`                   | high   | 条目带 setuid/setgid 权限位，解压后运行可能提权。 |
| `BOMB_RATIO`               | high，解压流超 4 GiB 上限时 **critical** | 未压缩:压缩比例超过 `--max-ratio`（解压炸弹信号）；gzip/tar.gz 解压流超过 4 GiB 安全上限也报此项（只查到截断处，未查部分不等于没问题）。 |
| `ENCRYPTED`                | high   | 条目已加密，解压前无法验证其内容。                                       |
| `DOUBLE_EXTENSION`         | high   | 文件名伪装真实类型，如 `invoice.pdf.exe`、`photo.jpg.scr`。              |
| `CASE_COLLISION`           | high   | 两个条目仅大小写不同（`Readme.md` 与 `README.md`），在大小写不敏感的文件系统上会冲突。 |
| `NORMALIZATION_COLLISION`  | high   | 两个条目是同一名字的不同 Unicode 写法（NFC 与 NFD，如 `café.txt` 的 U+00E9 与 e+U+0301），在规范化不敏感的文件系统（macOS APFS/HFS+）上会冲突；`extract` 拒绝解压（`--policy linux` 除外）。正规分解表为 Unicode 15.0，兼容形式（ﬁ 等）不折叠。 |
| `WINDOWS_NAME_COLLISION`   | high   | 两个条目在 Windows 上剥掉每段结尾的点/空格后是同一路径（`a.txt` 与 `a.txt.`、`dir./x.txt` 与 `dir/x.txt`），解压会互相覆盖；`extract` 拒绝解压（`--policy linux` 除外）。单个尾点/空格只报 `WINDOWS_RESERVED` warn。 |
| `VCS_METADATA`             | warn   | 条目路径含版本控制元数据段（`.git`/`.hg`/`.svn`，含 `.GIT/`、`.git./` 变体）：解压进已有仓库可能埋入可执行 hooks 或改写仓库配置（如 `.git/config` 的 `core.fsmonitor`），之后跑 git/hg 命令可能执行包里代码。默认警告（整仓备份恢复是正当用途），`strict`/`agent`/`release` 策略升 high 阻断；`.gitignore`/`.gitmodules`/`.github/` 不报。 |
| `AUTORUN_CONFIG`          | warn   | 条目是自动执行配置，解压到对应位置后无需手动运行就自己执行：`.vscode/tasks.json`（打开文件夹自动跑的任务）、`.devcontainer/` 生命周期命令、`.config/autostart/*.desktop`、`LaunchAgents`/`LaunchDaemons` plist、`systemd/user/` 单元、Windows 启动文件夹、`cron.d` 类定时任务、shell 启动文件（`.bashrc`/`.zshrc` 等）、fish 启动配置、`.envrc`、PowerShell `*_profile.ps1`、Python 启动钩子（`sitecustomize.py`/`usercustomize.py`，以及 `site-packages`/`dist-packages` 里的 `*.pth`——其中 `import` 开头的行会在解释器启动时执行；别处的 `.pth` 不生效、不报）、编辑器启动配置（`.vimrc`/`_vimrc`、`nvim/init.lua`/`init.vim`、`.emacs`/`.emacs.d/init.el`、`.atom/init.js`、`.vim/plugin/` 与 `nvim/plugin/` 里的插件脚本；裸 `vimrc`、插件仓库根目录 `plugin/*.vim`、`.config/nvim/lua/*` 不报）、会话/终端启动配置（图形登录或 `startx` 执行的 `.xprofile`/`.xsession`/`.xinitrc`、`.tmux.conf` 与 `tmux/tmux.conf` 的 `run-shell`、`.screenrc` 的 `exec`；裸 `tmux.conf`/`screenrc`、`.Xresources`/`.Xdefaults` 不报）、调试器/REPL 启动配置（`.gdbinit`/`.config/gdb/gdbinit`/`.lldbinit` 打开调试器就执行，`.irbrc`/`.pryrc`、`.Rprofile`、`.julia/config/startup.jl`、`.octaverc`、`MATLAB/startup.m`、`.ipython/profile_*/startup/*.py` 与 `ipython_config.py` 在解释器/REPL 启动时执行；裸 `gdbinit`/`startup.jl`、没有 `profile_*` 层的 `.ipython/startup` 不报）、窗口管理器/桌面会话启动配置（sway/i3 `config` 与 `hypr/hyprland.conf` 登录时 `exec`/`exec-once` 执行命令；`bspwm/bspwmrc`、`awesome/rc.lua`、`qtile/config.py`、`xmonad/xmonad.hs`、`openbox/autostart`、`.fluxbox/startup`、`herbstluftwm/autostart` 是登录时自动执行的启动脚本，`.xsessionrc` 图形登录时被 source 执行；裸 `config`、`i3status/config`、`hypr/hyprpaper.conf`、`openbox/rc.xml`、`.fluxbox/init` 不报）、数据库客户端/Jupyter 启动配置（`.psqlrc` 的 `\!`、`.sqliterc`/`.duckdbrc` 的 `.shell`、`.mongorc.js`/`.mongoshrc.js` 的 JS 在客户端启动时执行，`.jupyter/jupyter_*_config.py` 是 Jupyter 服务启动时执行的 Python；裸 `jupyter_server_config.py`、`jupyter_*_config.json`、`.pgpass` 不报）、浏览器 native messaging host 清单（`NativeMessagingHosts/`/`native-messaging-hosts/` 里的 `.json`，清单 `path` 指定扩展连接时浏览器自动启动的本机程序；别处扩展自己的 `manifest.json` 不报）、Web 服务器目录级配置（`.htaccess`/`.user.ini`/`web.config`，落进站点目录后 Apache/PHP/IIS 下一次请求自动读取，可映射 CGI/PHP 处理器或 handlers/modules、或用 `auto_prepend_file` 执行包里代码，生效取决于 AllowOverride/功能委派；`.htpasswd`、`.htaccess.bak`/`web.config.bak`、`nginx.conf` 不报）、系统事件钩子脚本（`profile.d/*.sh` 登录时被 source，`logrotate.d/*` 与 `etc/logrotate.conf` 的 postrotate/prerotate 在日志轮转时执行，`udev/rules.d/*.rules` 的 `RUN+=` 在设备事件时执行，`dbus-1/services/*.service` 的 `Exec=` 在 D-Bus 激活时启动，`NetworkManager/dispatcher.d/*` 在网络变化时执行，`network/if-up.d` 等目录里名字不含点的脚本在网卡 up/down 时经 run-parts 执行，多以 root 身份；`profile.d` 里的非 `.sh`、没有 `udev` 层的 `rules.d/*.rules`、没有 `dbus-1` 层的 `services/*.service`、没有 `NetworkManager` 层的 `dispatcher.d/*`、`if-up.d` 里带点的名字不报）、`etc/crontab`、系统维护与认证钩子（`apt.conf.d` 的 DPkg 钩子、`pacman`/`libalpm` hooks 的 `Exec` 在包事务时执行，`grub.d` 脚本被 `grub-mkconfig` 执行，`kernel/postinst.d` 等在内核安装时经 run-parts 执行，`initramfs-tools` 的 hooks/scripts 在生成/启动 initramfs 时执行，`letsencrypt` renewal-hooks 在证书续期时执行，dhclient hooks 被 source、`ppp/ip-up.d` 等经 run-parts 执行，`libvirt` hooks 在虚拟机事件时执行，`polkit-1/rules.d` 的 JS 被 polkitd 执行，`pam.d` 的 `pam_exec.so` 在认证时执行，`sudoers.d` 授予 sudo 权限，`modprobe.d` 的 `install` 指令与 `modules-load.d` 加载内核模块，`ld.so.preload` 把共享库注入每个动态链接程序、`ld.so.conf.d` 改道库搜索路径，`systemd/system` 单元与 generators 在开机/登录时运行，`xdg/autostart` 桌面自启动，`etc/anacrontab` 定时执行，`etc/profile` 等系统 shell 启动文件在每个登录 shell 执行，多以 root 身份；没有 `pacman.d`/`libalpm` 层的 `hooks/*.hook`、没有 `polkit-1` 层的 `rules.d/*.rules`、没有 `libvirt` 层的 `hooks/qemu`、`kernel/postinst.d` 与 `sudoers.d` 里带点的名字、`modprobe.d` 非 `.conf`、裸 `profile`/`anacrontab` 不报）。默认警告（dotfiles/家目录备份是正当用途），`strict`/`agent`/`release` 策略升 high 阻断；`.vscode/settings.json`/`launch.json`、`.github/workflows/*`、`Makefile`/`package.json` 不报。 |
| `CREDENTIAL_PLANT`        | warn   | 条目是 SSH 访问植入文件：`authorized_keys`/`authorized_keys2`（落进 `~/.ssh` 就允许持有对应私钥的人登录）、`.ssh/config`（`ProxyCommand` 每次 ssh 时执行命令）、`.ssh/rc`（SSH 登录时执行）、`.ssh/environment`、`.ssh/known_hosts`（可让本机信任冒充的服务器）。默认警告（家目录备份是正当用途），`strict`/`agent`/`release` 策略升 high 阻断；私钥/公钥文件本身（`id_ed25519`、`id_rsa.pub`）不报。 |
| `AGENT_CONFIG_PLANT`      | warn   | 条目是 AI Agent 工具配置，可定义工具会启动的命令：`.mcp.json`（项目级 MCP server 定义）、`.claude/settings.json`/`settings.local.json`（hooks + permissions 放行规则）、`.cursor/mcp.json`、`.vscode/mcp.json`、`.codex/config.toml`（`mcp_servers`）、`.gemini/settings.json`（`mcpServers`/hooks）。解压进项目/家目录后，包里带来的命令可能在你用 Agent 打开项目时运行（有些工具启动 MCP 前会先问你批准）。默认警告（项目/dotfiles 备份是正当用途），`strict`/`agent`/`release` 策略升 high 阻断；纯指令文本（`CLAUDE.md`/`AGENTS.md`/`.cursor/rules/*`）不报。 |
| `TOOL_CONFIG_PLANT`       | warn   | 条目是开发者工具配置，可定义工具之后会执行的命令或改道依赖/凭据来源：`.gitconfig`/`.config/git/config`（`core.fsmonitor`/`core.pager`/`core.sshCommand`/`credential.helper`/`!` 别名）、`.aws/config`（`credential_process`）、`.docker/config.json`（`credsStore`/`credHelpers`）、`.kube/config`（exec 凭据插件）、`.cargo/config.toml`（`build.rustc-wrapper`/credential-provider/来源替换）、`.yarnrc.yml`/`.yarnrc`（`yarnPath`）、`.npmrc`（`script-shell`/registry 改道）、`.gradle/init.gradle(.kts)`（每次跑 Gradle 都执行）、`.terraformrc`（`credentials_helper`）、`.gnupg/gpg-agent.conf`（`pinentry-program`）。解压进家目录/项目后，下一次跑对应工具可能执行包里带来的命令。默认警告（dotfiles/项目备份是正当用途），`strict`/`agent`/`release` 策略升 high 阻断；纯凭据存储（`.aws/credentials`/`.git-credentials`/`.netrc`）不报。 |
| `UNSUPPORTED_FORMAT`       | high，退出码 `2` | xz/zstd 压缩 TAR、RAR、7z 等明确报告，不假装检查过。          |
| `GZIP_INNER_UNKNOWN` / `BZIP2_INNER_UNKNOWN` | warn | 单文件 gzip/bzip2 内层类型不明：整流已校验、大小已实测，但只体检了外层，内层内容未检查。 |
| `MALWARE_DETECTED` | critical（`--content-scan`） | 外部 ClamAV 判定条目内容为恶意软件（签名在消息里）。 |
| `YARA_MATCH` | high（`--content-scan`） | 外部 YARA 规则命中条目内容（规则名在消息里）；命中不自动等于恶意。 |
| `CONTENT_NOT_SCANNED` | high（`--content-scan`） | 条目/内层内容没扫描到（加密、超扫描上限、嵌套内层未单独扫描、读不出）。未扫描 ≠ 干净，阻断。 |
| `CONTENT_SCAN_ERROR` | high（`--content-scan`） | 外部扫描器出错或超时，结果不完整，coverage 为 `partial`。 |
| `CONTENT_SCAN_UNAVAILABLE` | critical，退出码 `2`（`--content-scan`） | 要求的扫描器或 YARA 规则不可用，内容没有扫描，绝不报干净。 |
| `LONG_PATH`                | warn   | 路径超过 260 字符或单段超过 255，Windows 解压可能失败。                  |
| `EXECUTABLE`               | warn   | 条目为可执行/脚本类型（`.exe`、`.bat`、`.sh` 等）——值得看一眼，不等于有害。 |
| `NESTED_ARCHIVE`           | 已递归查为 info，未查为 warn | 条目本身是压缩包。默认递归体检，内层发现以「外层!内层」路径合并；`info` 表示已查（看合并的发现），`warn` 表示读不了/不支持/加密或 `--no-nested`。 |
| `NESTED_LIMIT`             | warn   | 嵌套包超过递归深度（3）/单包（64 MiB）/总量（256 MiB）/个数（128）限额，未检查（防递归炸弹）。 |
| `CRC_MISMATCH`             | high   | 嵌套 ZIP 条目 CRC32 与内容对不上（损坏或被篡改）。`extract` 时任何条目 CRC 对不上都会中止并清理。 |
| `UNSUPPORTED_ENTRY`        | warn   | 不认识的条目类型（如 TAR 稀疏文件/卷标）；各解压工具处理不一致，`extract` 拒绝这类条目。 |
| `DUPLICATE_ENTRY`          | warn   | 同一规范化提取路径出现多次（`./a.txt` 与 `a.txt`、`x/./y.txt` 与 `x/y.txt` 算同一路径），后者会静默覆盖前者；重复目录条目不报。 |
| `PATH_CONFLICT`            | high   | 文件与目录同路径（`d/` 与 `d`），或条目位于文件之下（`a` 与 `a/b.txt`）：解压结果取决于条目顺序与工具，默认阻断。符号链接祖先只报 `LINK_THROUGH`。 |
| `WINDOWS_RESERVED`         | warn   | 文件名是 Windows 保留设备名（`CON`、`PRN`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9`、上标 `COM¹`–`COM³`/`LPT¹`–`LPT³`、`CONIN$`/`CONOUT$`）、含 Windows 非法字符，或以 Windows 会剥掉的空格/点结尾（词干尾空格也算，如 `con .txt`）。 |
| `BIDI_SPOOF`               | high   | 文件名含双向文本控制符（U+202A–U+202E、U+2066–U+2069，如 RTLO），能把显示的扩展名视觉调换。方向标记 U+200E/U+200F 不报——在 RTL 语言文件名里是正常用法。 |
| `CONTROL_CHARS`            | high   | 文件名含控制字符（如 ESC）——在终端列出时可注入转义序列，解压后也是非法/怪异名字。 |
| `INVISIBLE_CHARS`          | high   | 文件名含不可见格式字符（零宽空格 U+200B、U+FEFF、软连字符、词连接符、已废弃标签/格式字符）——显示的名字不是真名，可能伪装类型或冒充同名文件。ZWNJ/ZWJ（波斯语/阿拉伯语姓名、emoji 序列的真实连接）与方向标记不报。`extract` 硬拒绝这类名字。 |
| `LOCAL_HEADER_MISMATCH`    | high（`--verify-data`） | ZIP 本地头与中央目录不一致（名字/方法/加密标志/CRC/大小），不同工具可能解出不同内容（解析差异走私）。 |
| `SIZE_MISMATCH` / `DATA_CORRUPT` / `DATA_UNVERIFIED` | high（`--verify-data`） | 实际解压大小与声明不一致 / deflate 流损坏或有尾随字节 / 压缩方法不支持深度校验。 |
| `BUDGET_EXCEEDED`          | high   | 资源预算超限（输入/条目/深度/链接/发现数/报告大小/时间/深度校验输出）：超限部分没查完，截断或停止并阻断，绝不假 ok。 |
| `ENCODING_LEGACY`          | warn   | ZIP 条目名非 ASCII 且没标 UTF-8（或标了 UTF-8 却不是合法 UTF-8）；unpackvet 启发式推测 GBK/Big5/Shift_JIS/EUC-KR，消息里报推测编码，解码结果以 `entry`/`preview` 展示。合法 UTF-8 名只是漏标也会被报、但会明说——这是已知误报形态。短名在几种编码里都成立时推测可能猜错。 |

## 限制（相信结论前先读）

- **gzip/bzip2 压缩 TAR：内存流式解压，只为体检。** 手写
  inflate/bzip2 解压器只在内存里过一遍（不落盘、默认不写文件），
  校验流 CRC（gzip 逐成员 CRC32/ISIZE/FHCRC；bzip2 块 CRC+组合
  CRC）；尾部垃圾或拼接的第二归档（TAR EOF 后有非零数据）拒绝
  （退出码 `2`），拼接多流按序解，旧式随机化 bzip2 块明确拒绝，
  解压流有 4 GiB 安全上限、超限报 `critical` 级 `BOMB_RATIO`。
  `.tar.gz`/`.tar.bz2` 条目按 TAR 全量检查；命名为压缩 TAR 但
  内层不是 tar，报解析错误（退出码 `2`）。单文件 gzip/bzip2 用
  实测解压大小；内层若是压缩包会递归体检，其他内层内容不检查，
  内层类型不明时报 `GZIP_INNER_UNKNOWN`/`BZIP2_INNER_UNKNOWN`
  （warn）。xz/zstd 压缩 TAR、RAR、7z 仍不支持
  （`UNSUPPORTED_FORMAT`，退出码 `2`），作为嵌套包时同样报未查、
  绝不放行。
- **ZIP 默认体检看中央目录声明值；`--verify-data` 验实际字节。**
  默认 `check` 时顶层 ZIP 条目大小/比例是目录声明值、顶层 CRC 不验
  （`coverage.crc: "not_checked"`，`verify_data: null`）——嵌套包条目
  除外，其内容会被读出并验 CRC 供递归；符号链接目标也会真读数据区
  解析逃逸（读不出报 `SYMLINK_UNVERIFIED` high）。加 `--verify-data`
  进入深度模式：逐条核对本地头/中央目录一致性、实际解压大小与
  CRC32（stored/deflate 流式解压、不落盘、不存内容），TAR/压缩
  TAR/单文件流记录真实读取/解压字节；报告 `coverage`（`crc: "checked"/"partial"`、
  `sizes: "measured"/"measured_partial"`）与 `verify_data`
  （已验/未验条目数、实际读取与解压字节）明示验了什么。加密条目与
  不支持的压缩方法在深度模式下记为未验（high），不假装验过。
  `extract` 写入时逐条验实际大小与 CRC32，
  本地头/中央目录不一致就拒绝，精心构造的包也解不出与声明
  不同的字节（限额内）。ZIP/TAR 内嵌套包靠条目名扩展名 + 内容
  魔数确认来识别；伪装成非压缩包名字的内层包不会被递归
  （单文件 gzip/bzip2 的内层按魔数嗅探）。
- **ok ≠ 安全，解出 ≠ 安全，扫过 ≠ 安全。** 没有结构发现，不代表
  文件内容、恶意软件或发送方意图没问题。`extract` 只保证结构与
  限额安全；内容扫描只通过显式 `--content-scan` 交给外部
  ClamAV/YARA（病毒库/规则与结论都是它的，unpackvet 不更新它，
  扫描干净不保证安全；扫描上限单条目 256 MiB、总量 512 MiB，
  超限条目按未扫描阻断）。不恢复时间戳/属主；ZIP 只支持
  stored/deflate，加密条目不支持解压与扫描。
- **硬上限：** 超过 2 GiB、超过 1,000,000 个条目、文件名/链接目标
  超过 64 KiB 的包会被拒绝（退出码 `2`）。不支持分卷 ZIP。
- **资源预算（check）：** 输入大小、条目数、路径深度、链接数、发现
  数量、报告大小、墙钟时间、深度校验解压输出都有上限（默认随
  `--policy` 预设，strict 最紧），可用 `--max-input-size`、
  `--max-entries`、`--max-depth`、`--max-links`、`--max-findings`、
  `--max-report-size`、`--time-limit`/`--time-limit-ms`、
  `--max-verify-output` 覆盖。超限一律报 high 级 `BUDGET_EXCEEDED`
  并阻断（报告截断/校验停止都会明说），绝不把没查完说成通过。
- **终端注入会报、且人类报告会转义：** 含控制字符的文件名触发
  `CONTROL_CHARS`（high）、双向控制符触发 `BIDI_SPOOF`（high）、
  不可见格式字符触发 `INVISIBLE_CHARS`（high）；
  人类报告把控制/双向/不可见字符转义成 `\u{001B}` 形式显示，
  不原样吐进终端。JSON 仍给原值（按 JSON 规则转义）；脚本里请用 `--json`。
- **演示页是简化版**（只查 ZIP 中央目录），严重级可能与 CLI 不同；中文默认，可切换 English。

## 把 unpackvet 当 agent / CI 门禁

```sh
unpackvet check "$ARCHIVE" --json > unpackvet-report.json
case $? in
  0) echo "no findings at/above --fail-on (default high); extraction may proceed" ;;
  1) echo "blocked by unpackvet; do not extract" >&2; exit 1 ;;
  2) echo "unpackvet could not verify this archive; stopping" >&2; exit 2 ;;
esac
```

或让 unpackvet 直接当解压步骤（严格限额下）：

```sh
unpackvet extract "$ARCHIVE" --to ./out --policy strict --json
# 0 = 已解压，1 = 拒绝（没写任何文件），2 = 失败（已清理）
```

AI agent 的调用规则见 [SKILL.md](SKILL.md)。MCP 宿主可直接用
`unpackvet mcp`（stdio，只读工具 `check_archive`，`block`/`isError`
都表示不要解压；解压仅 CLI），配置与语义见 [docs/mcp.md](docs/mcp.md)。

样例包在 [examples/](examples/)

pre-commit 钩子（压缩包提交前预检）见 [docs/pre-commit.md](docs/pre-commit.md)；GitHub Actions / GitLab CI 模板见 [vetkit CI 模板包](https://github.com/xiaoyuzhou21/vetkit/tree/main/examples/ci)。
（`normal.zip`、`evil.zip`、
`gbk.zip`、`bomb.zip`、`link.tar`、`sample.txt.gz` 及生成脚本）。

## 路线图

- 之后视需求：更多格式（xz/zstd 压缩 TAR、RAR、7z 目前明确
  不支持，会报 `UNSUPPORTED_FORMAT`，不假装检查过）。bzip2 与
  可选 ClamAV/YARA 内容扫描联动已在 v0.5.0 落地；嵌套递归体检
  与受控解压已在 v0.3.0 落地；MCP server 模式已在 v0.1.3 落地
  （[docs/mcp.md](docs/mcp.md)）；`.tar.gz` 全量体检与
  `--fail-on` 可配置阈值已在 v0.1.8 落地。

## 同系列工具

unpackvet 是一个面向 AI 时代的小型工具组合中的一员——受众不同，标准
共通：agent-first 接口（JSON + 退出码）、极小且实测的二进制、一条
命令上手、MIT 许可、范围声明诚实。

| 项目 | 受众 | 补的切片 |
| ---- | ---- | -------- |
| [pipefit](https://github.com/xiaoyuzhou21/pipefit) | 开发者 | 给 CLI 做 agent 友好度评分；校验/打包/验证 agent Skill。 |
| [enclofit](https://github.com/xiaoyuzhou21/enclofit) | 创客 | 参数化电子外壳生成器（JSON 进，STL + 校验报告出）。 |
| [sendvet](https://github.com/xiaoyuzhou21/sendvet) | 办公用户 | 发送 Word/Excel/PPT 前检查隐藏数据。 |
| [allowvet](https://github.com/xiaoyuzhou21/allowvet) | Agent 用户 | 用 24 条危险动作审计 Claude Code / Codex / Cursor 放行规则，算爆炸半径。 |
| **unpackvet**（本仓库） | 任何收到压缩包的人 | 给人和他们的 agent 用的解压前体检与受控解压。 |

## 致谢

unpackvet 是 clean-room 自研实现。我们尊重并作为先行参照（未复制任何
代码）的相邻项目包括 NanaZip、ouch、zipcheck，以及众多解压软件
——包括 WinRAR 和 7-Zip。

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。安全报告见
[SECURITY.md](SECURITY.md)。

## 许可证

MIT。见 [LICENSE](LICENSE)。
