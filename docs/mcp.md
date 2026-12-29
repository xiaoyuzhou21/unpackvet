# MCP 接口 / MCP interface

> **状态：已实现（v0.1.3 起）。** `unpackvet mcp` 是 stdio 传输的
> MCP（Model Context Protocol）服务器，只暴露一个只读工具
> `check_archive`。它与 CLI 共用同一套检查：相同的检查项、相同的
> finding code、相同的结论——MCP 只是传输层，不是第二套实现。
>
> **Status: implemented since v0.1.3.** `unpackvet mcp` is an MCP
> server over stdio exposing one read-only tool, `check_archive`.
> Same checks, same finding codes, same verdicts as the CLI — MCP
> is a transport, not a second implementation.

## 中文

### 启动与配置

```sh
unpackvet mcp            # stdio；语言跟随 locale
unpackvet mcp --lang zh  # 工具说明/instructions 用中文
unpackvet mcp --lang en  # English descriptions
```

在支持 MCP 的 agent 宿主里，把它配成一个 stdio 服务器即可，例如：

```json
{
  "mcpServers": {
    "unpackvet": {
      "command": "unpackvet",
      "args": ["mcp", "--lang", "zh"]
    }
  }
}
```

只读保证：服务器只读取被要求体检的那一个压缩包文件。没有解压（受控解压是 CLI 的 `unpackvet extract --policy strict`，不经 MCP）、
写入、执行工具，也不会修改被检查的文件。单条协议消息上限 1 MiB，
超限返回解析错误且服务器继续运行。

### 工具 `check_archive`

解压前只读体检一个 ZIP / TAR（未压缩、`.tar.gz`/`.tgz`、
`.tar.bz2`/`.tbz2`，内存流式解压、不落盘）/ 单文件 gzip/bzip2，
返回与 CLI `--json` 完全
相同的报告（同时放在 `content[0].text` 与 `structuredContent`）。

输入：

| 参数 | 类型 | 说明 |
| --- | --- | --- |
| `path` | string，必填 | 要体检的压缩包路径（ZIP、TAR、`.tar.gz`/`.tgz`、`.tar.bz2`/`.tbz2` 或单文件 gzip/bzip2；RAR/7z、xz/zstd 压缩 TAR 不支持，见下） |
| `max_ratio` | number，可选 | 未压缩:压缩比例超过此值报 `BOMB_RATIO`，默认 100，与 CLI 相同 |
| `fail_on` | string，可选 | `info`/`warn`/`high`/`critical`；达到该级别即 `verdict` 为 `block`，默认随 `policy` 预设（default 为 `high`），与 CLI `--fail-on` 相同 |
| `policy` | string，可选 | `default`/`strict`/`strict-ci`/`windows`/`linux`/`agent`/`release` 策略预设，与 CLI `--policy` 相同；显式 `fail_on`/`max_ratio` 优先 |
| `nested` | boolean，可选 | 是否递归体检嵌套压缩包，默认 `true`（与 CLI 相同）；`false` 等价 CLI `--no-nested` |
| `nested_depth` | integer，可选 | 嵌套递归深度上限 0–10，默认 3，与 CLI `--nested-depth` 相同 |

未知参数、缺 `path`、`max_ratio` 非正数、`fail_on`/`policy` 不在枚举内、`nested` 非布尔或 `nested_depth` 不在 0–10
都会以 `isError: true` 返回，不会悄悄忽略。

输出即 CLI JSON 报告：`tool`、`version`、`file`、`format`
（`zip`/`tar`/`tar.gz`/`tar.bz2`/`gzip`/`bzip2`/`unsupported`/`unknown`）、`entries`、
`total_uncompressed`、`total_compressed`、`verdict`
（`ok`/`warn`/`block`）、`status`
（`no_structural_findings`/`structural_findings_present`/
`content_findings_present`/`not_checked`）、`coverage`
（`structure`/`contents`/`crc`/`nested_archives`/`sizes`，实际
查了什么；MCP 永不内容扫描，`contents` 恒 `not_checked`、`content_scan.status` 恒 `not_requested`）、`fail_on`、`policy`、`nested`（`checked`/`unchecked` 计数）、`content_scan`、`findings[]`（`severity`/`code`/`entry`/
`message`/`suggestion`，可选 `preview`，`ENCODING_LEGACY` 另带
`encoding`）。工具的 `outputSchema`
在 `tools/list` 里声明了同一结构。finding code 的完整表见
[README.zh-CN.md](../README.zh-CN.md)「检查项」。

### 结论与退出码对应（agent 必须遵守）

| CLI 退出码 | MCP 结果 | agent 动作 |
| --- | --- | --- |
| `0` | 成功结果，`verdict` 为 `ok` 或 `warn`（无达到 `fail_on` 的发现，默认 `high`） | 可解压；`warn` 要把警告告诉用户 |
| `1` | 成功结果，`verdict` 为 `block`（有发现达到 `fail_on`） | **不要解压**。拦截是正常结果，不是工具错误 |
| `2` | `isError: true`（不支持格式/损坏/读不了，报告仍附带） | **不要解压**。没查成 = 未知，不是安全 |

`ok` 不等于安全：unpackvet 查结构、不查内容，不是杀毒软件。
[SKILL.md](../SKILL.md) 的规则在 MCP 下同样适用。

### 协议细节

- stdio 传输，逐行 JSON-RPC 2.0；stdout 只走协议消息。
- `initialize`（旧版协议版本协商）、`ping`、`tools/list`、
  `tools/call`；通知（`notifications/*`）不回复。
- 工具带注解：`readOnlyHint: true`、`destructiveHint: false`、
  `idempotentHint: true`、`openWorldHint: false`。

## English

### Launch and configuration

```sh
unpackvet mcp            # stdio; language follows the locale
unpackvet mcp --lang en  # English tool descriptions/instructions
unpackvet mcp --lang zh  # Chinese descriptions
```

Configure it as a stdio server in any MCP-capable agent host:

```json
{
  "mcpServers": {
    "unpackvet": {
      "command": "unpackvet",
      "args": ["mcp", "--lang", "en"]
    }
  }
}
```

Read-only by construction: the server only reads the one archive
file it is asked to check. There is no extract/write/execute tool (controlled extraction is the CLI `unpackvet extract --policy strict`, not MCP),
and the checked file is never modified. One protocol message is
capped at 1 MiB; an oversized line gets a parse error and the
server keeps running.

### Tool: `check_archive`

Read-only pre-extraction check of one ZIP / TAR (uncompressed and
`.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`, stream-decompressed in
memory, never to disk) / single-file gzip/bzip2 archive; returns exactly the report the CLI emits
with `--json` (both as `content[0].text` and as `structuredContent`).

Input:

| Argument | Type | Meaning |
| --- | --- | --- |
| `path` | string, required | Archive to check (ZIP, TAR, `.tar.gz`/`.tgz`, `.tar.bz2`/`.tbz2`, or single-file gzip/bzip2; RAR/7z and xz/zstd-compressed TAR unsupported) |
| `max_ratio` | number, optional | Flag `BOMB_RATIO` above this uncompressed:compressed ratio; default 100, as in the CLI |
| `fail_on` | string, optional | `info`/`warn`/`high`/`critical`; findings at or above it make `verdict` `block`; default follows the `policy` preset (`high` for default), as CLI `--fail-on` |
| `policy` | string, optional | `default`/`strict`/`strict-ci`/`windows`/`linux`/`agent`/`release` preset, as CLI `--policy`; explicit `fail_on`/`max_ratio` win |
| `nested` | boolean, optional | Recursively check nested archives; default `true` (CLI default), `false` equals CLI `--no-nested` |
| `nested_depth` | integer, optional | Nested recursion depth limit 0–10, default 3, as CLI `--nested-depth` |

Unknown arguments, a missing `path`, a non-positive `max_ratio`,
a `fail_on`/`policy` outside the enum, a non-boolean `nested`, or `nested_depth` outside 0–10 return `isError: true` — never
silently ignored.

The output is the CLI JSON report: `tool`, `version`, `file`,
`format` (`zip`/`tar`/`tar.gz`/`tar.bz2`/`gzip`/`bzip2`/`unsupported`/`unknown`),
`entries`, `total_uncompressed`, `total_compressed`, `verdict`
(`ok`/`warn`/`block`), `status` (`no_structural_findings`/
`structural_findings_present`/`not_checked`), `coverage`
(`structure`/`contents`/`crc`/`nested_archives`/`sizes` — what was
actually checked), `fail_on`, `policy`, `nested` (`checked`/`unchecked` counts), and `findings[]`
(`severity`/`code`/`entry`/`message`/`suggestion`, optional
`preview`, plus `encoding` for `ENCODING_LEGACY`). The tool's
`outputSchema` in `tools/list` declares the
same shape. See the checks table in [README.md](../README.md) for
every finding code.

### Verdict / exit-code correspondence (agents must obey)

| CLI exit | MCP result | Agent action |
| --- | --- | --- |
| `0` | Successful result, `verdict` `ok` or `warn` (nothing at or above `fail_on`, default `high`) | May extract; surface `warn` findings to the user |
| `1` | Successful result, `verdict` `block` (a finding reached `fail_on`) | **Do not extract.** A block is a normal result, not a tool error |
| `2` | `isError: true` (unsupported/corrupt/unreadable; report still attached) | **Do not extract.** Unchecked means unknown, never safe |

`ok` does not mean safe: unpackvet checks structure, not contents,
and is not antivirus. The rules in [SKILL.md](../SKILL.md) apply
unchanged over MCP.

### Protocol details

- stdio transport, newline-delimited JSON-RPC 2.0; stdout carries
  protocol messages only.
- `initialize` (legacy protocol-version negotiation), `ping`,
  `tools/list`, `tools/call`; notifications (`notifications/*`)
  get no reply.
- Tool annotations: `readOnlyHint: true`,
  `destructiveHint: false`, `idempotentHint: true`,
  `openWorldHint: false`.
