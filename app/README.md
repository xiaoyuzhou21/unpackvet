# unpackvet 桌面版（Tauri v2）

给不用命令行的人准备的 unpackvet：双击打开，把 ZIP / TAR 压缩包拖进窗口，解压前先体检：路径穿越、链接逃逸、解压炸弹、双扩展名伪装、中文文件名乱码。只读、永不解压、不改原文件（嵌套包递归体检随 CLI；受控解压 `unpackvet extract --policy strict` 仅命令行版，App 不做解压）。

它没有自己实现任何检查逻辑。桌面版只是一个壳：文件路径交给打包在
App 里的 unpackvet CLI（sidecar）跑 `--json`，界面把 CLI 返回的 JSON
展示成中文报告（中文默认）。检查范围、严重程度、退出码（0 通过 /
1 查到问题 / 2 没查成）与 CLI 完全一致。本地运行、不上传、不联网。

## 下载（直接安装，不用解压 tar.gz）

去 [v0.5.13 Release](https://github.com/xiaoyuzhou21/unpackvet/releases/tag/v0.5.13) 下载（安装包与命令行版同一页）：

| 系统 | 文件 | 说明 |
|---|---|---|
| macOS（Apple Silicon） | `unpackvet_0.5.13_aarch64.dmg` | 双击挂载，把 App 拖进「应用程序」 |
| Windows | `unpackvet_0.5.13_x64-setup.exe` | 双击安装向导 |
| Linux（Debian/Ubuntu） | `unpackvet_0.5.13_amd64.deb` | 双击或 `sudo apt install ./unpackvet_0.5.13_amd64.deb` |
| Linux（免安装） | `unpackvet_0.5.13_amd64.AppImage` | `chmod +x` 后直接运行；自带运行时所以体积大，能用 deb 就用 deb |

Intel Mac 暂未覆盖（CI 的 macos runner 是 Apple Silicon）。
命令行版也在同一 `v0.5.13` Release，一行安装见仓库根 README。

## 未签名，先说清楚

这个 App **没有买代码签名证书**，第一次打开会被系统拦一下，这是
未签名软件的正常待遇，只需处理一次：

- **macOS**：只做了 ad-hoc 签名，没有公证。**右键（或按住 Control
  点）App 图标 → 打开 → 弹窗里再点「打开」**；如果还不行，去
  「系统设置 → 隐私与安全性」底部点「仍要打开」。
- **Windows**：没有 Authenticode 签名，SmartScreen 会弹
  「Windows 已保护你的电脑」，点 **「更多信息」→「仍要运行」**。
  较老的 Windows 10 若缺 WebView2 运行时，安装程序会联网下载它。
- **Linux**：`.deb` 依赖系统 `libwebkit2gtk-4.1-0`；AppImage 先
  `chmod +x unpackvet*.AppImage` 再运行。

请只从本仓库 Release 下载，并可用 Release 里的 `SHA256SUMS.txt` 核对。

## 目录结构 / 自己构建

```
app/
├── README.md        # 你正在看的
├── ci-app.yml       # 与 .github/workflows/app.yml 相同的工作流副本
├── ui/              # 前端：纯 HTML/CSS/JS，无构建工具，中文默认
└── src-tauri/       # Tauri v2 工程（独立 crate，不影响根目录 CLI）
    ├── Cargo.toml   # 包名 unpackvet-app；[workspace] 与根 crate 隔离
    ├── tauri.conf.json
    ├── capabilities/default.json
    ├── icons/
    ├── binaries/    # 构建时放入 sidecar（gitignored）
    └── src/main.rs  # check_file / pick_file / pick_dir + 拖拽转发
```

主程序和 sidecar 不能同名：打包后 sidecar 叫 `unpackvet`，所以 GUI
二进制叫 `unpackvet-app`（App 显示名仍是 `unpackvet`）。版本号与根目录
CLI 同步（当前 0.5.13）。

```bash
cargo build --release   # 仓库根目录，先构建 CLI
mkdir -p app/src-tauri/binaries
cp target/release/unpackvet "app/src-tauri/binaries/unpackvet-$(rustc -vV | sed -n 's/^host: //p')"
npm install --global "@tauri-apps/cli@^2"
cd app && tauri build   # 或 tauri build --bundles dmg
```

CI（`.github/workflows/app.yml`，手动触发）三平台构建并上传
artifact；App Release 用 `--latest=false` 发布，不抢 CLI 的 Latest。
开发调试可用环境变量 `UNPACKVET_BIN=/path/to/unpackvet` 指定 sidecar。

## 安全说明

- 调用 CLI 用 argv 数组，不拼 shell，文件名带空格/引号/`$(...)` 只是普通参数。
- 前端权限只有 `core:default` 和 `dialog:default`，无 shell/文件系统/网络权限。
- 界面动态文本全部 HTML 转义；App 不联网、不收集数据、不自动更新。
