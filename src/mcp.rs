//! MCP (Model Context Protocol) server over stdio: `unpackvet mcp`.
//!
//! Transport: newline-delimited JSON-RPC 2.0, one message per line,
//! exactly as MCP's stdio transport specifies. stdout carries protocol
//! messages exclusively; nothing else is printed there.
//!
//! One read-only tool, `check_archive {path, max_ratio?}`, returning
//! the same report the CLI emits with `--json` (same checks, same
//! finding codes, same verdicts — MCP is a transport, not a second
//! implementation). There is deliberately no extraction, write, or
//! execute tool: the server only reads the archive file it is asked
//! to check.
//!
//! Verdict mapping (mirrors the CLI exit codes):
//! - exit 0/1 → successful result, `isError: false`; a `block` verdict
//!   is a normal result the agent must obey, not a tool error.
//! - exit 2 (unreadable / unsupported / corrupt) and bad arguments →
//!   `isError: true`. Nothing was verified; treat as "unknown", never
//!   as a pass.
//!
//! Protocol negotiation follows the sibling pipefit server: legacy
//! `initialize` versions are echoed when supported (otherwise the
//! newest legacy version is offered), and the modern
//! `server/discover` + `params._meta` protocol-version flow is
//! answered too, with `-32022` for an unsupported modern version.

use std::io::{BufRead, Write};

/// One MCP message per line; cap the line so a hostile or broken
/// client cannot make the server buffer unbounded input. Real
/// requests (a path plus options) are a few hundred bytes.
const MAX_LINE_BYTES: usize = 1024 * 1024;

use crate::json::{parse, Value};
use crate::{check_path_opts, error_report_json, pick, report_json, Lang, NestedOpts, Policy};

const LEGACY_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MODERN_VERSION: &str = "2026-07-28";
const INSTRUCTIONS_ZH: &str = "解压前先体检压缩包：check_archive 只读检查 ZIP/TAR/.tar.gz/单文件 gzip（路径穿越、链接逃逸、解压炸弹、双扩展名伪装、老式编码乱码等，嵌套包默认递归体检），返回与 CLI --json 相同的报告。verdict 为 block 时不要解压；isError 表示没查成（未知），同样不要解压。ok 不等于安全。服务器没有解压/写入/执行工具（受控解压是 CLI 的 unpackvet extract --policy strict，不经 MCP）。";
const INSTRUCTIONS_EN: &str = "Vet an archive before extracting it: check_archive read-only checks ZIP / TAR / .tar.gz / single-file gzip (path traversal, escaping links, decompression bombs, double-extension disguises, legacy-encoding mojibake, …; nested archives are checked recursively by default) and returns the same report as the CLI --json. On verdict block, do not extract; isError means unchecked (unknown) — also do not extract. ok does not mean safe. The server has no extract/write/execute tool (controlled extraction is the CLI unpackvet extract --policy strict, not MCP).";

fn result(id: Value, value: Value) -> Value {
    Value::Obj(vec![
        ("jsonrpc".into(), Value::Str("2.0".into())),
        ("id".into(), id),
        ("result".into(), value),
    ])
}

fn error(id: Value, code: i64, message: &str) -> Value {
    Value::Obj(vec![
        ("jsonrpc".into(), Value::Str("2.0".into())),
        ("id".into(), id),
        (
            "error".into(),
            Value::Obj(vec![
                ("code".into(), Value::Num(code as f64)),
                ("message".into(), Value::Str(message.into())),
            ]),
        ),
    ])
}

fn error_data(id: Value, code: i64, message: &str, data: Value) -> Value {
    Value::Obj(vec![
        ("jsonrpc".into(), Value::Str("2.0".into())),
        ("id".into(), id),
        (
            "error".into(),
            Value::Obj(vec![
                ("code".into(), Value::Num(code as f64)),
                ("message".into(), Value::Str(message.into())),
                ("data".into(), data),
            ]),
        ),
    ])
}

fn obj(pairs: Vec<(&str, Value)>) -> Value {
    Value::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn s(v: &str) -> Value {
    Value::Str(v.into())
}

/// Tool result carrying the report JSON both as text content and as
/// structuredContent (identical payload, as the CLI `--json` emits).
/// The payload is already valid JSON produced by `report_json`, so it
/// is re-parsed into a `Value` for structuredContent.
fn report_content(report: &str, is_error: bool) -> Value {
    let structured = parse(report).unwrap_or(Value::Null);
    obj(vec![
        (
            "content",
            Value::Arr(vec![obj(vec![("type", s("text")), ("text", s(report))])]),
        ),
        ("structuredContent", structured),
        ("isError", Value::Bool(is_error)),
    ])
}

fn text_content(text: String, is_error: bool) -> Value {
    obj(vec![
        (
            "content",
            Value::Arr(vec![obj(vec![("type", s("text")), ("text", s(&text))])]),
        ),
        ("isError", Value::Bool(is_error)),
    ])
}

fn tools_list(lang: Lang) -> Value {
    let description = pick(
        lang,
        "解压前只读体检一个 ZIP / TAR / .tar.gz / .tar.bz2 / 单文件 gzip/bzip2 压缩包，返回与 CLI --json 相同的报告（verdict: ok/warn/block 与 findings）。只读：不解压落盘（tar.gz/tar.bz2 只在内存流式过一遍）、不写文件、不执行任何东西、不做内容扫描（ClamAV/YARA 联动仅 CLI --content-scan，MCP 永不扫描）。verdict 为 block 不要解压；isError 表示没查成，同样不要解压。ok 不等于安全。",
        "Read-only pre-extraction check of one ZIP / TAR / .tar.gz / .tar.bz2 / single-file gzip/bzip2 archive; returns the same report as the CLI --json (verdict ok/warn/block plus findings). Read-only: never extracts to disk (tar.gz/tar.bz2 streams pass through memory only), writes, executes anything, or content-scans (ClamAV/YARA integration is CLI --content-scan only; MCP never scans). On verdict block do not extract; isError means unchecked — also do not extract. ok does not mean safe.",
    );
    let path_desc = pick(
        lang,
        "要体检的压缩包文件路径（ZIP、TAR、.tar.gz/.tgz 或单文件 gzip；RAR/7z 等不支持）。只读，文件不会被修改。",
        "Path to the archive file to check (ZIP, TAR, .tar.gz/.tgz, or single-file gzip; RAR/7z etc. unsupported). Read-only; the file is never modified.",
    );
    let ratio_desc = pick(
        lang,
        "可选。条目/整包未压缩:压缩比例超过此值时报 BOMB_RATIO。默认与 CLI 相同（100）。",
        "Optional. Flag entries/archives whose uncompressed:compressed ratio exceeds this value (BOMB_RATIO). Defaults to the CLI default (100).",
    );
    let tool = obj(vec![
        ("name", s("check_archive")),
        ("description", s(description)),
        (
            "inputSchema",
            obj(vec![
                ("type", s("object")),
                (
                    "properties",
                    obj(vec![
                        (
                            "path",
                            obj(vec![("type", s("string")), ("description", s(path_desc))]),
                        ),
                        (
                            "max_ratio",
                            obj(vec![
                                ("type", s("number")),
                                ("exclusiveMinimum", Value::Num(0.0)),
                                ("description", s(ratio_desc)),
                            ]),
                        ),
                        (
                            "fail_on",
                            obj(vec![
                                ("type", s("string")),
                                (
                                    "enum",
                                    Value::Arr(vec![
                                        s("info"),
                                        s("warn"),
                                        s("high"),
                                        s("critical"),
                                    ]),
                                ),
                                (
                                    "description",
                                    s(pick(
                                        lang,
                                        "可选。达到该级别即 verdict=block（与 CLI --fail-on 相同）。默认 high。",
                                        "Optional. Findings at or above this severity make the verdict block (same as CLI --fail-on). Default high.",
                                    )),
                                ),
                            ]),
                        ),
                        (
                            "policy",
                            obj(vec![
                                ("type", s("string")),
                                (
                                    "enum",
                                    Value::Arr(vec![
                                        s("default"),
                                        s("strict"),
                                        s("strict-ci"),
                                        s("windows"),
                                        s("linux"),
                                        s("agent"),
                                        s("release"),
                                    ]),
                                ),
                                (
                                    "description",
                                    s(pick(
                                        lang,
                                        "可选。策略预设（与 CLI --policy 相同）：打包门禁阈值/膨胀比/个别发现级别。显式 fail_on/max_ratio 优先。默认 default。",
                                        "Optional. Policy preset (same as CLI --policy): bundles gate threshold, ratio ceiling and per-code severity adjustments. Explicit fail_on/max_ratio win. Default: default.",
                                    )),
                                ),
                            ]),
                        ),
                        (
                            "nested",
                            obj(vec![
                                ("type", s("boolean")),
                                (
                                    "description",
                                    s(pick(
                                        lang,
                                        "可选。是否递归体检嵌套压缩包（与 CLI 默认相同）。默认 true；false 等价 CLI --no-nested。",
                                        "Optional. Recursively check nested archives (CLI default). Default true; false equals CLI --no-nested.",
                                    )),
                                ),
                            ]),
                        ),
                        (
                            "nested_depth",
                            obj(vec![
                                ("type", s("integer")),
                                ("minimum", Value::Num(0.0)),
                                ("maximum", Value::Num(10.0)),
                                (
                                    "description",
                                    s(pick(
                                        lang,
                                        "可选。嵌套递归深度上限（与 CLI --nested-depth 相同）。默认 3。",
                                        "Optional. Nested recursion depth limit (same as CLI --nested-depth). Default 3.",
                                    )),
                                ),
                            ]),
                        ),
                    ]),
                ),
                ("required", Value::Arr(vec![s("path")])),
                ("additionalProperties", Value::Bool(false)),
            ]),
        ),
        (
            "outputSchema",
            obj(vec![
                ("type", s("object")),
                (
                    "properties",
                    obj(vec![
                        (
                            "tool",
                            obj(vec![("type", s("string")), ("const", s("unpackvet"))]),
                        ),
                        ("version", obj(vec![("type", s("string"))])),
                        ("file", obj(vec![("type", s("string"))])),
                        (
                            "format",
                            obj(vec![
                                ("type", s("string")),
                                (
                                    "enum",
                                    Value::Arr(vec![
                                        s("zip"),
                                        s("tar"),
                                        s("tar.gz"),
                                        s("gzip"),
                                        s("unsupported"),
                                        s("unknown"),
                                    ]),
                                ),
                            ]),
                        ),
                        (
                            "entries",
                            obj(vec![("type", s("integer")), ("minimum", Value::Num(0.0))]),
                        ),
                        (
                            "total_uncompressed",
                            obj(vec![("type", s("integer")), ("minimum", Value::Num(0.0))]),
                        ),
                        (
                            "total_compressed",
                            obj(vec![("type", s("integer")), ("minimum", Value::Num(0.0))]),
                        ),
                        (
                            "verdict",
                            obj(vec![
                                ("type", s("string")),
                                ("enum", Value::Arr(vec![s("ok"), s("warn"), s("block")])),
                            ]),
                        ),
                        (
                            "status",
                            obj(vec![
                                ("type", s("string")),
                                (
                                    "enum",
                                    Value::Arr(vec![
                                        s("no_structural_findings"),
                                        s("structural_findings_present"),
                                        s("not_checked"),
                                    ]),
                                ),
                            ]),
                        ),
                        (
                            "coverage",
                            obj(vec![
                                ("type", s("object")),
                                (
                                    "properties",
                                    obj(vec![
                                        ("structure", obj(vec![("type", s("string"))])),
                                        ("contents", obj(vec![("type", s("string"))])),
                                        ("crc", obj(vec![("type", s("string"))])),
                                        (
                                            "nested_archives",
                                            obj(vec![("type", s("string"))]),
                                        ),
                                        ("sizes", obj(vec![("type", s("string"))])),
                                    ]),
                                ),
                                (
                                    "required",
                                    Value::Arr(vec![
                                        s("structure"),
                                        s("contents"),
                                        s("crc"),
                                        s("nested_archives"),
                                        s("sizes"),
                                    ]),
                                ),
                                ("additionalProperties", Value::Bool(false)),
                            ]),
                        ),
                        (
                            "fail_on",
                            obj(vec![
                                ("type", s("string")),
                                (
                                    "enum",
                                    Value::Arr(vec![
                                        s("info"),
                                        s("warn"),
                                        s("high"),
                                        s("critical"),
                                    ]),
                                ),
                            ]),
                        ),
                        (
                            "findings",
                            obj(vec![
                                ("type", s("array")),
                                (
                                    "items",
                                    obj(vec![
                                        ("type", s("object")),
                                        (
                                            "properties",
                                            obj(vec![
                                                (
                                                    "severity",
                                                    obj(vec![
                                                        ("type", s("string")),
                                                        (
                                                            "enum",
                                                            Value::Arr(vec![
                                                                s("info"),
                                                                s("warn"),
                                                                s("high"),
                                                                s("critical"),
                                                            ]),
                                                        ),
                                                    ]),
                                                ),
                                                ("code", obj(vec![("type", s("string"))])),
                                                ("entry", obj(vec![("type", s("string"))])),
                                                ("message", obj(vec![("type", s("string"))])),
                                                ("suggestion", obj(vec![("type", s("string"))])),
                                                ("preview", obj(vec![("type", s("string"))])),
                                                (
                                                    "encoding",
                                                    obj(vec![
                                                        ("type", s("object")),
                                                        (
                                                            "properties",
                                                            obj(vec![
                                                                (
                                                                    "raw_hex",
                                                                    obj(vec![(
                                                                        "type",
                                                                        s("string"),
                                                                    )]),
                                                                ),
                                                                (
                                                                    "guess",
                                                                    obj(vec![(
                                                                        "type",
                                                                        Value::Arr(vec![
                                                                            s("string"),
                                                                            s("null"),
                                                                        ]),
                                                                    )]),
                                                                ),
                                                                (
                                                                    "confidence",
                                                                    obj(vec![(
                                                                        "type",
                                                                        s("number"),
                                                                    )]),
                                                                ),
                                                                (
                                                                    "alternatives",
                                                                    obj(vec![
                                                                        ("type", s("array")),
                                                                        (
                                                                            "items",
                                                                            obj(vec![(
                                                                                "type",
                                                                                s("string"),
                                                                            )]),
                                                                        ),
                                                                    ]),
                                                                ),
                                                            ]),
                                                        ),
                                                        (
                                                            "required",
                                                            Value::Arr(vec![
                                                                s("raw_hex"),
                                                                s("guess"),
                                                                s("confidence"),
                                                                s("alternatives"),
                                                            ]),
                                                        ),
                                                        (
                                                            "additionalProperties",
                                                            Value::Bool(false),
                                                        ),
                                                    ]),
                                                ),
                                            ]),
                                        ),
                                        (
                                            "required",
                                            Value::Arr(vec![
                                                s("severity"),
                                                s("code"),
                                                s("entry"),
                                                s("message"),
                                                s("suggestion"),
                                            ]),
                                        ),
                                        ("additionalProperties", Value::Bool(false)),
                                    ]),
                                ),
                            ]),
                        ),
                        (
                            "policy",
                            obj(vec![
                                ("type", s("string")),
                                (
                                    "enum",
                                    Value::Arr(vec![
                                        s("default"),
                                        s("strict"),
                                        s("strict-ci"),
                                        s("windows"),
                                        s("linux"),
                                        s("agent"),
                                        s("release"),
                                    ]),
                                ),
                            ]),
                        ),
                        (
                            "nested",
                            obj(vec![
                                ("type", s("object")),
                                (
                                    "properties",
                                    obj(vec![
                                        ("checked", obj(vec![("type", s("integer"))])),
                                        ("unchecked", obj(vec![("type", s("integer"))])),
                                    ]),
                                ),
                                (
                                    "required",
                                    Value::Arr(vec![s("checked"), s("unchecked")]),
                                ),
                                ("additionalProperties", Value::Bool(false)),
                            ]),
                        ),
                        // Present only on the isError (CLI exit 2) payload.
                        ("error", obj(vec![("type", s("string"))])),
                    ]),
                ),
                (
                    "required",
                    Value::Arr(vec![
                        s("tool"),
                        s("version"),
                        s("file"),
                        s("format"),
                        s("entries"),
                        s("total_uncompressed"),
                        s("total_compressed"),
                        s("verdict"),
                        s("status"),
                        s("coverage"),
                        s("fail_on"),
                        s("policy"),
                        s("nested"),
                        s("findings"),
                    ]),
                ),
                ("additionalProperties", Value::Bool(false)),
            ]),
        ),
        (
            "annotations",
            obj(vec![
                ("readOnlyHint", Value::Bool(true)),
                ("destructiveHint", Value::Bool(false)),
                ("idempotentHint", Value::Bool(true)),
                ("openWorldHint", Value::Bool(false)),
            ]),
        ),
    ]);
    obj(vec![("tools", Value::Arr(vec![tool]))])
}

fn call_tool(params: &Value, lang: Lang) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    if name != "check_archive" {
        return text_content(
            if lang.is_zh() {
                format!("未知工具：{name}（unpackvet 只有只读的 check_archive）")
            } else {
                format!("unknown tool: {name} (unpackvet only exposes the read-only check_archive)")
            },
            true,
        );
    }
    let args = params.get("arguments").cloned().unwrap_or(Value::Null);
    let Some(pairs) = args.as_obj() else {
        return text_content(
            pick(
                lang,
                "check_archive 的 arguments 必须是对象：{\"path\": \"…\"}",
                "check_archive arguments must be an object: {\"path\": \"…\"}",
            )
            .into(),
            true,
        );
    };
    for (key, _) in pairs {
        if !matches!(
            key.as_str(),
            "path" | "max_ratio" | "fail_on" | "policy" | "nested" | "nested_depth"
        ) {
            return text_content(
                if lang.is_zh() {
                    format!("check_archive 不认识参数「{key}」（只有 path、max_ratio、fail_on、policy、nested 与 nested_depth）")
                } else {
                    format!(
                        "check_archive does not accept argument \"{key}\" (only path, max_ratio, fail_on, policy, nested and nested_depth)"
                    )
                },
                true,
            );
        }
    }
    let Some(path) = args.get("path").and_then(Value::as_str) else {
        return text_content(
            pick(
                lang,
                "缺少必填参数 path（要体检的压缩包路径，字符串）",
                "missing required argument: path (archive file path, string)",
            )
            .into(),
            true,
        );
    };
    if path.is_empty() {
        return text_content(
            pick(lang, "path 不能为空", "path must not be empty").into(),
            true,
        );
    }
    let policy = match args.get("policy") {
        None => Policy::Default,
        Some(v) => match v.as_str().and_then(Policy::parse) {
            Some(p) => p,
            None => {
                return text_content(
                    pick(
                        lang,
                        "policy 只接受 default|strict|strict-ci|windows|linux|agent|release",
                        "policy expects default|strict|strict-ci|windows|linux|agent|release",
                    )
                    .into(),
                    true,
                )
            }
        },
    };
    let max_ratio = match args.get("max_ratio") {
        None => policy.max_ratio(),
        Some(v) => match v.as_f64() {
            Some(n) if n > 0.0 && n.is_finite() => n,
            _ => {
                return text_content(
                    pick(
                        lang,
                        "max_ratio 必须是正数",
                        "max_ratio must be a positive number",
                    )
                    .into(),
                    true,
                )
            }
        },
    };

    let fail_on = match args.get("fail_on") {
        None => None,
        Some(v) => match v.as_str().and_then(crate::Severity::parse) {
            Some(sev) => Some(sev),
            None => {
                return text_content(
                    pick(
                        lang,
                        "fail_on 只接受 info|warn|high|critical",
                        "fail_on expects info|warn|high|critical",
                    )
                    .into(),
                    true,
                )
            }
        },
    };

    let mut nested = NestedOpts::default();
    match args.get("nested") {
        None => {}
        Some(Value::Bool(b)) => nested.enabled = *b,
        Some(_) => {
            return text_content(
                pick(lang, "nested 必须是布尔值", "nested must be a boolean").into(),
                true,
            )
        }
    }
    match args.get("nested_depth") {
        None => {}
        Some(v) => match v.as_f64() {
            Some(n) if n.fract() == 0.0 && (0.0..=10.0).contains(&n) => {
                nested.max_depth = n as u32;
            }
            _ => {
                return text_content(
                    pick(
                        lang,
                        "nested_depth 必须是 0-10 的整数",
                        "nested_depth must be an integer 0-10",
                    )
                    .into(),
                    true,
                )
            }
        },
    }

    match check_path_opts(path, max_ratio, lang, nested) {
        // CLI exit 0/1: normal result (block included). Exit 2
        // (unsupported format report): isError, report still attached.
        Ok(mut report) => {
            report.apply_policy(policy, fail_on);
            let is_error = report.exit_code() == 2;
            report_content(&report_json(&report), is_error)
        }
        // CLI exit 2 parse/IO failure: same JSON shape the CLI --json
        // emits (verdict block + error field), flagged isError.
        Err(msg) => report_content(&error_report_json(path, &msg, policy), true),
    }
}

fn server_info() -> Value {
    obj(vec![
        ("name", s("unpackvet")),
        ("version", s(env!("CARGO_PKG_VERSION"))),
    ])
}

fn instructions(lang: Lang) -> &'static str {
    pick(lang, INSTRUCTIONS_ZH, INSTRUCTIONS_EN)
}

/// Handle one JSON-RPC message; returns the response to write, or
/// None for notifications (no id / notifications/* methods).
pub fn handle_message(msg: &Value, lang: Lang) -> Option<Value> {
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let id = msg.get("id").cloned();
    if method.starts_with("notifications/") || id.is_none() {
        return None;
    }
    let id = id.unwrap();
    // JSON-RPC ids are string/number/null; anything else is an
    // invalid request (reply with id null, per spec).
    if !matches!(id, Value::Str(_) | Value::Num(_) | Value::Null) {
        return Some(error(
            Value::Null,
            -32600,
            pick(
                lang,
                "无效请求：id 必须是字符串、数字或 null",
                "invalid request: id must be a string, number, or null",
            ),
        ));
    }
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    // Modern-era requests carry protocol version in params._meta.
    let modern_version = params
        .get("_meta")
        .and_then(|m| m.get("io.modelcontextprotocol/protocolVersion"))
        .and_then(Value::as_str)
        .map(str::to_string);
    if let Some(v) = &modern_version {
        if v != MODERN_VERSION {
            return Some(error_data(
                id,
                -32022,
                pick(lang, "不支持的协议版本", "unsupported protocol version"),
                obj(vec![
                    ("supported", Value::Arr(vec![s(MODERN_VERSION)])),
                    ("requested", s(v)),
                ]),
            ));
        }
    }
    let modern = modern_version.is_some() || method == "server/discover";
    Some(match method {
        "initialize" => result(
            id,
            obj(vec![
                (
                    "protocolVersion",
                    s(
                        match params.get("protocolVersion").and_then(Value::as_str) {
                            Some(v) if LEGACY_VERSIONS.contains(&v) => v,
                            _ => LEGACY_VERSIONS[0],
                        },
                    ),
                ),
                ("instructions", s(instructions(lang))),
                ("capabilities", obj(vec![("tools", obj(vec![]))])),
                ("serverInfo", server_info()),
            ]),
        ),
        "ping" => result(id, obj(vec![])),
        "server/discover" => result(
            id,
            obj(vec![
                ("resultType", s("complete")),
                ("supportedVersions", Value::Arr(vec![s(MODERN_VERSION)])),
                ("instructions", s(instructions(lang))),
                ("ttlMs", Value::Num(3_600_000.0)),
                ("cacheScope", s("public")),
                ("capabilities", obj(vec![("tools", obj(vec![]))])),
                ("serverInfo", server_info()),
            ]),
        ),
        "tools/list" => {
            let mut list = tools_list(lang);
            if modern {
                if let Value::Obj(fields) = &mut list {
                    fields.push(("resultType".into(), s("complete")));
                    fields.push(("ttlMs".into(), Value::Num(3_600_000.0)));
                    fields.push(("cacheScope".into(), s("public")));
                }
            }
            result(id, list)
        }
        "tools/call" => {
            let mut value = call_tool(&params, lang);
            if modern {
                if let Value::Obj(fields) = &mut value {
                    fields.push(("resultType".into(), s("complete")));
                }
            }
            result(id, value)
        }
        _ => error(
            id,
            -32601,
            &if lang.is_zh() {
                format!("方法不存在：{method}")
            } else {
                format!("method not found: {method}")
            },
        ),
    })
}

/// Read one line with a hard byte cap. Returns `Ok(None)` at EOF,
/// `Ok(Some(line))` for a complete line, `Err(())` when the line
/// exceeded the cap (the rest of that line is consumed and dropped,
/// so the next message is parsed cleanly).
fn read_capped_line(reader: &mut impl BufRead) -> std::io::Result<Option<Result<String, ()>>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut over = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            // EOF: a partial last line still counts as a message.
            if buf.is_empty() && !over {
                return Ok(None);
            }
            break;
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        if !over {
            if buf.len() + take > MAX_LINE_BYTES {
                over = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        reader.consume(take);
        if done {
            break;
        }
    }
    if over {
        return Ok(Some(Err(())));
    }
    Ok(Some(Ok(String::from_utf8_lossy(&buf).into_owned())))
}

/// Serve MCP on stdin/stdout until EOF. Returns the process exit code.
pub fn serve(lang: Lang) -> u8 {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = std::io::stdout().lock();
    loop {
        let line = match read_capped_line(&mut reader) {
            Ok(Some(Ok(line))) => line,
            Ok(Some(Err(()))) => {
                let response = error(
                    Value::Null,
                    -32700,
                    &if lang.is_zh() {
                        format!("解析错误：单条消息超过 {MAX_LINE_BYTES} 字节上限")
                    } else {
                        format!("parse error: message exceeds the {MAX_LINE_BYTES}-byte line limit")
                    },
                );
                if writeln!(stdout, "{}", response.to_string_compact()).is_err() {
                    return 1;
                }
                let _ = stdout.flush();
                continue;
            }
            Ok(None) => break,
            Err(_) => break,
        };
        let line = line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() {
            continue;
        }
        let response = match parse(line) {
            Ok(msg) => handle_message(&msg, lang),
            Err(e) => Some(error(
                Value::Null,
                -32700,
                &if lang.is_zh() {
                    format!("解析错误：{e}")
                } else {
                    format!("parse error: {e}")
                },
            )),
        };
        if let Some(response) = response {
            if writeln!(stdout, "{}", response.to_string_compact()).is_err() {
                return 1;
            }
            let _ = stdout.flush();
        }
    }
    0
}
