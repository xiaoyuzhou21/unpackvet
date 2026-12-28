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

只读保证：服务器只读取被要求体检的那一个压缩包文件。没有解压、
写入、执行工具，也不会修改被检查的文件。单条协议消息上限 1 MiB，
超限返回解析错误且服务器继续运行。

### 工具 `check_archive`

解压前只读体检一个 ZIP / 未压缩 TAR，返回与 CLI `--json` 完全
相同的报告（同时放在 `content[0].text` 与 `structuredContent`）。

输入：

| 参数 | 类型 | 说明 |
| --- | --- | --- |
| `path` | string，必填 | 要体检的压缩包路径（ZIP、未压缩 TAR 或单文件 gzip；`.tar.gz`/RAR/7z 不支持，见下） |
| `max_ratio` | number，可选 | 未压缩:压缩比例超过此值报 `BOMB_RATIO`，默认 100，与 CLI 相同 |

未知参数、缺 `path`、`max_ratio` 非正数都会以 `isError: true`
返回，不会悄悄忽略。

输出即 CLI JSON 报告：`tool`、`version`、`file`、`format`
（`zip`/`tar`/`gzip`/`unsupported`/`unknown`）、`entries`、
`total_uncompressed`、`total_compressed`、`verdict`
（`ok`/`warn`/`block`）、`findings[]`（`severity`/`code`/`entry`/
`message`/`suggestion`，可选 `preview`）。工具的 `outputSchema`
在 `tools/list` 里声明了同一结构。finding code 的完整表见
[README.zh-CN.md](../README.zh-CN.md)「检查项」。

### 结论与退出码对应（agent 必须遵守）

| CLI 退出码 | MCP 结果 | agent 动作 |
| --- | --- | --- |
| `0` | 成功结果，`verdict` 为 `ok` 或 `warn` | 可解压；`warn` 要把警告告诉用户 |
| `1` | 成功结果，`verdict` 为 `block` | **不要解压**。拦截是正常结果，不是工具错误 |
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
file it is asked to check. There is no extract/write/execute tool,
and the checked file is never modified. One protocol message is
capped at 1 MiB; an oversized line gets a parse error and the
server keeps running.

### Tool: `check_archive`

Read-only pre-extraction check of one ZIP / uncompressed TAR
archive; returns exactly the report the CLI emits with `--json`
(both as `content[0].text` and as `structuredContent`).

Input:

| Argument | Type | Meaning |
| --- | --- | --- |
| `path` | string, required | Archive to check (ZIP, uncompressed TAR, or single-file gzip; `.tar.gz`/RAR/7z unsupported) |
| `max_ratio` | number, optional | Flag `BOMB_RATIO` above this uncompressed:compressed ratio; default 100, as in the CLI |

Unknown arguments, a missing `path`, or a non-positive
`max_ratio` return `isError: true` — never silently ignored.

The output is the CLI JSON report: `tool`, `version`, `file`,
`format` (`zip`/`tar`/`gzip`/`unsupported`/`unknown`), `entries`,
`total_uncompressed`, `total_compressed`, `verdict`
(`ok`/`warn`/`block`), and `findings[]`
(`severity`/`code`/`entry`/`message`/`suggestion`, optional
`preview`). The tool's `outputSchema` in `tools/list` declares the
same shape. See the checks table in [README.md](../README.md) for
every finding code.

### Verdict / exit-code correspondence (agents must obey)

| CLI exit | MCP result | Agent action |
| --- | --- | --- |
| `0` | Successful result, `verdict` `ok` or `warn` | May extract; surface `warn` findings to the user |
| `1` | Successful result, `verdict` `block` | **Do not extract.** A block is a normal result, not a tool error |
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
