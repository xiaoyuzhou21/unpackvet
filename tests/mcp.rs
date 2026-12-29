//! MCP stdio 集成测试：真实子进程，逐行 JSON-RPC。
//! 断言只看子串（无 serde 依赖），但每条响应必须是单行 JSON。

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn example(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples")
        .join(name)
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
}

/// Feed `lines` to `unpackvet mcp --lang zh`, return stdout lines.
fn mcp(lines: &[String]) -> Vec<String> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_unpackvet"))
        .args(["mcp", "--lang", "zh"])
        .env("LC_ALL", "zh_CN.UTF-8")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let stdin = child.stdin.as_mut().unwrap();
        for line in lines {
            writeln!(stdin, "{line}").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "mcp exited {:?}", out.status);
    assert!(
        out.stderr.is_empty(),
        "stderr must stay clean: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect()
}

fn call(id: u32, args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"check_archive","arguments":{args}}}}}"#
    )
}

#[test]
fn initialize_list_and_ping() {
    let out = mcp(&[
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#.into(),
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#.into(),
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.into(),
        r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#.into(),
    ]);
    // Notification gets no response: 3 replies for 4 messages.
    assert_eq!(out.len(), 3, "{out:?}");
    assert!(
        out[0].contains(r#""protocolVersion":"2025-06-18""#),
        "{}",
        out[0]
    );
    assert!(out[0].contains(r#""name":"unpackvet""#), "{}", out[0]);
    assert!(out[0].contains("ok 不等于安全"), "{}", out[0]);
    assert!(out[1].contains(r#""name":"check_archive""#), "{}", out[1]);
    assert!(out[1].contains(r#""readOnlyHint":true"#), "{}", out[1]);
    assert!(
        out[1].contains(r#""additionalProperties":false"#),
        "{}",
        out[1]
    );
    assert!(
        out[2].contains(r#""id":3"#) && out[2].contains(r#""result":{}"#),
        "{}",
        out[2]
    );
}

#[test]
fn check_archive_ok_block_unsupported_missing() {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("unpackvet-mcp-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let seven = dir.join("x.7z");
    fs::write(&seven, b"7z\xbc\xaf'\x1c\x00\x04rest").unwrap();
    let seven = seven.to_string_lossy().replace('\\', "\\\\");

    let out = mcp(&[
        call(1, &format!(r#"{{"path":"{}"}}"#, example("normal.zip"))),
        call(2, &format!(r#"{{"path":"{}"}}"#, example("evil.zip"))),
        call(3, &format!(r#"{{"path":"{seven}"}}"#)),
        call(4, r#"{"path":"/nonexistent/nope.zip"}"#),
    ]);
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(out.len(), 4, "{out:?}");
    // ok: normal result, structuredContent mirrors CLI --json.
    assert!(out[0].contains(r#""isError":false"#), "{}", out[0]);
    assert!(out[0].contains(r#""verdict":"ok""#), "{}", out[0]);
    assert!(
        out[0].contains(r#""structuredContent":{"tool":"unpackvet""#),
        "{}",
        out[0]
    );
    // block is a normal result, NOT a tool error.
    assert!(out[1].contains(r#""isError":false"#), "{}", out[1]);
    assert!(out[1].contains(r#""verdict":"block""#), "{}", out[1]);
    assert!(out[1].contains("PATH_TRAVERSAL"), "{}", out[1]);
    // Unsupported format / unreadable: isError (CLI exit 2 class).
    assert!(out[2].contains(r#""isError":true"#), "{}", out[2]);
    assert!(out[2].contains("UNSUPPORTED_FORMAT"), "{}", out[2]);
    assert!(out[3].contains(r#""isError":true"#), "{}", out[3]);
    assert!(out[3].contains(r#""error":"#), "{}", out[3]);
}

#[test]
fn bad_arguments_and_protocol_errors() {
    let out = mcp(&[
        call(1, r#"{}"#),
        call(2, r#"{"path":""}"#),
        call(3, r#"{"path":"x.zip","max_ratio":-1}"#),
        call(4, r#"{"path":"x.zip","extract":true}"#),
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"extract","arguments":{}}}"#.into(),
        r#"{"jsonrpc":"2.0","id":6,"method":"no/such"}"#.into(),
        "{not json".into(),
        r#"{"jsonrpc":"2.0","id":{"bad":1},"method":"ping"}"#.into(),
        // Server must still be alive after all of the above.
        r#"{"jsonrpc":"2.0","id":9,"method":"ping"}"#.into(),
    ]);
    assert_eq!(out.len(), 9, "{out:?}");
    for line in &out[..5] {
        assert!(line.contains(r#""isError":true"#), "{line}");
    }
    assert!(out[5].contains("-32601"), "{}", out[5]);
    assert!(out[6].contains("-32700"), "{}", out[6]);
    assert!(out[7].contains("-32600"), "{}", out[7]);
    assert!(out[8].contains(r#""id":9"#), "{}", out[8]);
}

#[test]
fn oversized_line_rejected_and_server_survives() {
    let huge = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"ping","pad":"{}"}}"#,
        "x".repeat(2_000_000)
    );
    let out = mcp(&[huge, r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#.into()]);
    assert_eq!(out.len(), 2, "oversized line must get one error reply");
    assert!(
        out[0].contains("-32700"),
        "{}",
        &out[0][..out[0].len().min(200)]
    );
    assert!(out[1].contains(r#""id":2"#), "{}", out[1]);
}

#[test]
fn mcp_rejects_extra_args() {
    let out = Command::new(env!("CARGO_BIN_EXE_unpackvet"))
        .args(["mcp", "extra", "--lang", "en"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("mcp takes no further arguments"));
}

#[test]
fn check_archive_policy_argument() {
    let out = mcp(&[
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.into(),
        call(
            2,
            &format!(r#"{{"path":"{}","policy":"agent"}}"#, example("normal.zip")),
        ),
        call(
            3,
            &format!(r#"{{"path":"{}","policy":"bogus"}}"#, example("normal.zip")),
        ),
    ]);
    assert!(out[0].contains("\"policy\""), "{}", out[0]);
    assert!(out[0].contains("strict-ci"), "{}", out[0]);
    assert!(
        out[1].contains("\\\"policy\\\":\\\"agent\\\""),
        "{}",
        out[1]
    );
    assert!(out[2].contains("\"isError\":true"), "{}", out[2]);
}

#[test]
fn check_archive_nested_and_strict_arguments() {
    let out = mcp(&[
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#.into(),
        call(
            2,
            &format!(
                r#"{{"path":"{}","policy":"strict"}}"#,
                example("normal.zip")
            ),
        ),
        call(
            3,
            &format!(r#"{{"path":"{}","nested":false}}"#, example("evil.zip")),
        ),
        call(
            4,
            &format!(
                r#"{{"path":"{}","nested_depth":99}}"#,
                example("normal.zip")
            ),
        ),
        call(
            5,
            &format!(r#"{{"path":"{}","nested":"yes"}}"#, example("normal.zip")),
        ),
    ]);
    assert!(
        out[0].contains("\\\"nested\\\"") || out[0].contains("\"nested\""),
        "{}",
        out[0]
    );
    assert!(out[0].contains("nested_depth"), "{}", out[0]);
    assert!(out[0].contains("\"strict\""), "{}", out[0]);
    assert!(
        out[1].contains("\\\"policy\\\":\\\"strict\\\""),
        "{}",
        out[1]
    );
    // nested:false -> coverage nested_archives not_checked in report.
    assert!(out[2].contains("not_checked"), "{}", out[2]);
    assert!(out[3].contains("\"isError\":true"), "{}", out[3]);
    assert!(out[4].contains("\"isError\":true"), "{}", out[4]);
}
