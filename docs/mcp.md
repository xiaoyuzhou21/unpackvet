# MCP interface (draft — not yet implemented)

> **Status: roadmap / design draft.** unpackvet does **not** currently
> ship an MCP (Model Context Protocol) server. This document describes
> the intended interface so agent-tooling authors can plan against it.
> Nothing here is callable today; use the CLI
> (`unpackvet check <file> --json`, see [../SKILL.md](../SKILL.md))
> until an MCP mode lands in a tagged release.

## Why MCP

The CLI contract (JSON report + exit codes `0`/`1`/`2`) already works
as an agent gate. An MCP server mode would let MCP-native agent hosts
call the same check as a typed tool, without shelling out or parsing
exit codes. The semantics must stay identical to the CLI: same checks,
same finding codes, same verdicts. MCP is a transport, not a second
implementation.

## Planned transport

- stdio transport, launched as `unpackvet mcp` (subcommand name to be
  confirmed at implementation time).
- Read-only: the server only reads the archive file it is asked to
  check. It exposes no extraction, write, or execute capability, and
  no tool that modifies the filesystem.

## Tool: `check_archive`

Checks one archive before extraction and returns the same report the
CLI emits with `--json`.

### Input schema (draft)

```json
{
  "type": "object",
  "properties": {
    "path": {
      "type": "string",
      "description": "Path to the archive file to check (ZIP or uncompressed TAR; compressed TAR/RAR/7z unsupported). Read-only; the file is never modified."
    },
    "max_ratio": {
      "type": "number",
      "exclusiveMinimum": 0,
      "description": "Optional. Flag entries/archives whose uncompressed:compressed ratio exceeds this value (BOMB_RATIO). Defaults to the CLI default."
    }
  },
  "required": ["path"],
  "additionalProperties": false
}
```

### Output schema (draft)

The structured result mirrors the CLI JSON report field-for-field:

```json
{
  "type": "object",
  "properties": {
    "tool":               { "type": "string", "const": "unpackvet" },
    "version":            { "type": "string" },
    "file":               { "type": "string" },
    "format":             { "type": "string", "enum": ["zip", "tar", "unsupported", "unknown"] },
    "entries":            { "type": "integer", "minimum": 0 },
    "total_uncompressed": { "type": "integer", "minimum": 0 },
    "total_compressed":   { "type": "integer", "minimum": 0 },
    "verdict":            { "type": "string", "enum": ["ok", "warn", "block"] },
    "findings": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "severity":   { "type": "string", "enum": ["info", "warn", "high", "critical"] },
          "code":       { "type": "string" },
          "entry":      { "type": "string" },
          "message":    { "type": "string" },
          "suggestion": { "type": "string" },
          "preview":    { "type": "string" }
        },
        "required": ["severity", "code", "entry", "message", "suggestion"],
        "additionalProperties": false
      }
    }
  },
  "required": ["tool", "version", "file", "format", "entries",
               "total_uncompressed", "total_compressed", "verdict", "findings"],
  "additionalProperties": false
}
```

`findings[].code` values are the stable codes documented in the
README's checks table (`PATH_TRAVERSAL`, `ABSOLUTE_PATH`,
`SYMLINK`, `HARDLINK`,
`BOMB_RATIO`, `LONG_PATH`, `UNSUPPORTED_FORMAT`, `ENCRYPTED`,
`DOUBLE_EXTENSION`, `EXECUTABLE`, `NESTED_ARCHIVE`,
`CASE_COLLISION`, `DUPLICATE_ENTRY`, `WINDOWS_RESERVED`,
`BIDI_SPOOF`, `CONTROL_CHARS`, `ENCODING_LEGACY`). `preview` is present only when a decoded entry
name can be offered (mainly `ENCODING_LEGACY`).

### Verdict / exit-code correspondence

| CLI exit code | MCP result |
| ------------- | ---------- |
| `0` | Successful result, `verdict` is `"ok"` or `"warn"`. |
| `1` | Successful result, `verdict` is `"block"`. A blocked archive is a normal result, **not** a tool error — the agent must read the findings and stop. |
| `2` | Tool error (`isError: true`) with a message explaining the usage/parse failure. Nothing was verified; agents must treat this as "unknown", never as a pass. |

### Example call (illustrative)

```json
{
  "method": "tools/call",
  "params": {
    "name": "check_archive",
    "arguments": { "path": "/home/user/Downloads/downloads.zip" }
  }
}
```

Example result content (the `verdict: "block"` case):

```json
{
  "tool": "unpackvet",
  "version": "0.1.1",
  "file": "/home/user/Downloads/downloads.zip",
  "format": "zip",
  "entries": 128,
  "total_uncompressed": 104857600,
  "total_compressed": 5242880,
  "verdict": "block",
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

## Agent behaviour contract

The rules in [../SKILL.md](../SKILL.md) apply unchanged over MCP:
check before extracting, `verdict: "block"` means stop and report,
tool error means "unchecked" and also means stop, and a suspicious
archive is never auto-extracted to "see what's inside".

## Open questions for implementation

- Exact subcommand/flag to start the server (`unpackvet mcp` vs
  `unpackvet --mcp`), and whether to also offer an HTTP transport
  (current inclination: stdio only, to keep the read-only surface
  minimal).
- Whether `path` should be restricted to a configured root directory
  when the host supports roots, to avoid the tool being used as a
  general filesystem probe.
- Versioning: the output schema above tracks the CLI JSON schema;
  breaking changes to either will be called out in `CHANGELOG.md`.

## Roadmap placement

MCP mode is planned **after** the v0.1 CLI contract ships and
stabilises. It is not part of the first release, and this draft may
change before implementation. Feedback on the schema is welcome via
issues in the meantime.
