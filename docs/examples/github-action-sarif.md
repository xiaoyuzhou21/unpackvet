# GitHub Action + SARIF → Code Scanning（完整示例）/ Full example

中文在前，English below.

## 中文

unpackvet 的 Action（`xiaoyuzhou21/unpackvet`）本身只做两件事：下载并校验
Release 二进制、跑门禁（退出码 1/2 时步骤失败），可选地把 SARIF 报告写到
`sarif-file`。**SARIF 文件写出来不等于进了 GitHub Code Scanning**——必须再
加一步官方的 `github/codeql-action/upload-sarif` 把它上传，告警才会出现在
仓库的 Security → Code scanning 里。少了这一步，SARIF 只是一个躺在
runner 上的文件，job 结束就没了。

完整 workflow（也可直接抄同目录的
[`code-scanning.yml`](code-scanning.yml) 到 `.github/workflows/`）：

```yaml
name: unpackvet code scanning

on:
  push:
  pull_request:
  workflow_dispatch:

# upload-sarif 需要 security-events: write；其余保持只读。
permissions:
  contents: read
  security-events: write

jobs:
  vet-archive:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # 1) 体检并生成 SARIF。门禁未通过时这一步会失败（退出码 1/2），
      #    但 SARIF 文件已经写好——下一步用 if: always() 照样上传，
      #    这样「被拦下的包」也能在 Code Scanning 里看到原因。
      - name: Vet archive with unpackvet
        id: unpackvet
        uses: xiaoyuzhou21/unpackvet@v0.5.15
        with:
          path: dist/release.tar.gz   # 换成你要体检的包
          policy: strict-ci
          sarif-file: unpackvet.sarif

      # 2) 上传 SARIF 到 Code Scanning（缺这一步就不会有告警）。
      - name: Upload SARIF to Code Scanning
        if: always() && hashFiles('unpackvet.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: unpackvet.sarif
          category: unpackvet
```

要点：

- `permissions.security-events: write` 是 upload-sarif 的硬要求；
  fork 的 PR 默认拿不到这个权限，上传会失败——这是 GitHub 的限制，
  不是 unpackvet 的问题，可用 `continue-on-error: true` 容忍。
- `if: always()` 很重要：unpackvet 门禁失败时步骤是红的，但你恰恰
  想把失败原因送进 Code Scanning。去掉它，上传步骤会被跳过。
- `category: unpackvet` 让多次上传/多个包的告警互不覆盖；查多个包时
  每个包一个 sarif 文件 + 一个 category。
- SARIF 里每条结果的 `ruleId` 是 unpackvet 的发现编号（如
  `PATH_TRAVERSAL`、`SYMLINK_UNVERIFIED`、`BUDGET_EXCEEDED`），
  位置是压缩包文件本身，包内条目路径在结果的 `properties.entry`。
- 只想在本地/其他 CI 生成 SARIF：`unpackvet check 包.zip --sarif > out.sarif`。
  深度校验可加 `--verify-data`（Action 的 `path`/`policy` 之外暂无此
  输入，需要时直接在 workflow 里下载二进制跑 CLI）。

## English

The unpackvet Action (`xiaoyuzhou21/unpackvet`) does two things: it
downloads and checksum-verifies the release binary, then runs the gate
(failing the step on exit 1/2), optionally writing a SARIF report to
`sarif-file`. **Writing the SARIF file does not put anything into
GitHub Code Scanning** — you must add the official
`github/codeql-action/upload-sarif` step to upload it; only then do
alerts appear under Security → Code scanning. Without that step the
SARIF is just a file on the runner that disappears with the job.

Full workflow (or copy [`code-scanning.yml`](code-scanning.yml) from
this directory into `.github/workflows/`):

```yaml
name: unpackvet code scanning

on:
  push:
  pull_request:
  workflow_dispatch:

# upload-sarif needs security-events: write; keep the rest read-only.
permissions:
  contents: read
  security-events: write

jobs:
  vet-archive:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # 1) Vet and emit SARIF. On a blocked archive this step fails
      #    (exit 1/2) but the SARIF file is already written; the
      #    upload below uses if: always() so the reason still lands
      #    in Code Scanning.
      - name: Vet archive with unpackvet
        id: unpackvet
        uses: xiaoyuzhou21/unpackvet@v0.5.15
        with:
          path: dist/release.tar.gz   # the archive to vet
          policy: strict-ci
          sarif-file: unpackvet.sarif

      # 2) Upload SARIF to Code Scanning (required; without it,
      #    no alerts are created).
      - name: Upload SARIF to Code Scanning
        if: always() && hashFiles('unpackvet.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: unpackvet.sarif
          category: unpackvet
```

Notes:

- `permissions.security-events: write` is mandatory for upload-sarif.
  Pull requests from forks do not get it by default and the upload
  will fail — a GitHub restriction, not an unpackvet one; tolerate it
  with `continue-on-error: true` if needed.
- `if: always()` matters: when the unpackvet gate blocks, the step is
  red, and that is exactly when you want the findings in Code
  Scanning. Without it, the upload step is skipped.
- `category: unpackvet` keeps uploads from overwriting each other;
  vetting several archives means one SARIF file + category each.
- Each SARIF result's `ruleId` is the unpackvet finding code (e.g.
  `PATH_TRAVERSAL`, `SYMLINK_UNVERIFIED`, `BUDGET_EXCEEDED`); the
  location is the archive file itself and the in-archive entry path
  rides in `properties.entry`.
- SARIF without the Action: `unpackvet check archive.zip --sarif > out.sarif`.
  For deep verification add `--verify-data` (not an Action input yet;
  download the binary in the workflow and run the CLI directly).
