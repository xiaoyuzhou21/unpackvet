# pre-commit：压缩包预检 / Archive preflight as a pre-commit hook

中文在前，English below.

## 中文

压缩包进仓库之前先体检：提交里只要有 `.zip` / `.tar` / `.gz` /
`.bz2`（含 `.tar.gz` / `.tgz` / `.tar.bz2` / `.tbz2`，全量体检）
变更，unpackvet 就只读检查
路径穿越（Zip-Slip）、解压炸弹比例、双扩展名伪装、GBK 文件名
乱码等，高危发现让提交失败。它不解压落盘、不写文件
（压缩 TAR 只在内存里流式解压体检）。

前提：PATH 上有 unpackvet（`cargo install unpackvet`，或从
[Releases](https://github.com/xiaoyuzhou21/unpackvet/releases) 下载预构建包）。
钩子只是一个小 shell 脚本，不下载、不安装任何东西；unpackvet 不在
PATH 时明确报错（退出码 2），不会假装通过。

把下面这段加进你仓库的 `.pre-commit-config.yaml`（`rev` 换成最新 tag）：

```yaml
repos:
  - repo: https://github.com/xiaoyuzhou21/unpackvet
    rev: v0.5.15
    hooks:
      - id: unpackvet-check
        # args: [--max-ratio, "50", --lang, zh]  # 可选：更严的炸弹比例 / 中文报告
```

然后 `pre-commit install`。退出码透传：0 通过（可有警告）/
1 有高危或严重发现、不要解压 / 2 用法或环境问题。

诚实边界：`.tar.gz` / `.tgz` 全量体检（内存流式解压、不落盘，
校验流 CRC），`.tar.bz2` / `.tbz2` 自 v0.5.0 起同样全量体检；
单文件 `.gz` / `.bz2` 只体检外层，内层内容未查。RAR / 7z 与
xz/zstd 压缩 TAR 不在支持范围
（钩子默认不匹配它们，unpackvet 本身会报 `UNSUPPORTED_FORMAT`、
退出码 2，绝不假装查过）。`ok` 只表示结构上没发现问题，
不等于内容安全，来源仍要可信。

CI 里同款门禁见
[vetkit 的 CI 模板包](https://github.com/xiaoyuzhou21/vetkit/tree/main/examples/ci)
（GitHub Actions / GitLab CI 都有压缩包预检模板）。

## English

Vet archives before they land in the repo: whenever a `.zip`, `.tar`,
`.gz` or `.bz2` file (including `.tar.gz` / `.tgz` / `.tar.bz2` /
`.tbz2`, fully vetted) changes in
a commit, unpackvet read-only checks for path traversal (Zip-Slip),
decompression-bomb ratios, double-extension disguises, GBK filename
mojibake and more; high/critical findings fail the commit. It never
extracts to disk and never writes files (compressed TAR is
stream-decompressed in memory only, for the check).

Requires `unpackvet` on PATH (`cargo install unpackvet`, or a prebuilt
binary from [Releases](https://github.com/xiaoyuzhou21/unpackvet/releases)).
The hook is a small shell script; it downloads and installs nothing.
If unpackvet is missing it fails loudly with exit code 2.

Add this to your `.pre-commit-config.yaml` (use the latest tag for `rev`):

```yaml
repos:
  - repo: https://github.com/xiaoyuzhou21/unpackvet
    rev: v0.5.15
    hooks:
      - id: unpackvet-check
        # args: [--max-ratio, "50", --lang, en]  # optional: stricter bomb ratio
```

Then `pre-commit install`. Exit codes pass through: 0 pass (warnings
OK) / 1 high or critical findings, do not extract / 2 usage or
environment problem.

Honest limits: `.tar.gz` / `.tgz` is fully vetted (in-memory
streaming decompression, never to disk, stream CRCs verified),
and `.tar.bz2` / `.tbz2` likewise since v0.5.0; a single-file
`.gz` / `.bz2` is vetted at the outer layer only, inner contents
unchecked. RAR / 7z and xz/zstd-compressed TAR are unsupported (the hook does not
match them by default; unpackvet itself reports
`UNSUPPORTED_FORMAT`, exit 2, never a faked pass). `ok` means no
structural problems were found, not that the contents are safe;
still trust your source.

Same gate in CI: [vetkit's CI template pack](https://github.com/xiaoyuzhou21/vetkit/tree/main/examples/ci)
(GitHub Actions and GitLab CI archive-preflight templates).
