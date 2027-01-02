//! 集成测试：程序化构造 ZIP / TAR 字节，跑真实二进制断言退出码与输出。
//! 不依赖任何外部样例文件。

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

/// Default test locale is Chinese, so the long-standing Chinese
/// assertions keep exercising the zh interface. Language tests pass
/// explicit env instead (`Some(..)` clears all locale variables first).
fn apply_locale(cmd: &mut Command, envs: Option<&[(&str, &str)]>) {
    match envs {
        None => {
            cmd.env("LC_ALL", "zh_CN.UTF-8");
        }
        Some(pairs) => {
            cmd.env_remove("LC_ALL")
                .env_remove("LC_MESSAGES")
                .env_remove("LANG");
            for (k, v) in pairs {
                cmd.env(k, v);
            }
        }
    }
}

fn run_unpackvet(file_name: &str, bytes: &[u8], extra_args: &[&str]) -> (i32, String, String) {
    run_unpackvet_env(file_name, bytes, extra_args, None)
}

fn run_unpackvet_env(
    file_name: &str,
    bytes: &[u8],
    extra_args: &[&str],
    envs: Option<&[(&str, &str)]>,
) -> (i32, String, String) {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir: PathBuf =
        std::env::temp_dir().join(format!("unpackvet-test-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(file_name);
    fs::write(&path, bytes).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpackvet"));
    apply_locale(&mut cmd, envs);
    let out: Output = cmd
        .arg("check")
        .arg(&path)
        .args(extra_args)
        .output()
        .unwrap();
    let _ = fs::remove_dir_all(&dir);
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_args(args: &[&str]) -> (i32, String, String) {
    run_args_env(args, None)
}

fn run_args_env(args: &[&str], envs: Option<&[(&str, &str)]>) -> (i32, String, String) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpackvet"));
    apply_locale(&mut cmd, envs);
    let out = cmd.args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// ---------------------------------------------------------------------------
// ZIP 构造器（stored / 伪造中央目录尺寸）
// ---------------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
        *slot = c;
    }
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    !crc
}

struct Z {
    name: Vec<u8>,
    flags: u16,
    ext_attrs: u32,
    method: u16,
    data: Vec<u8>,
    /// 中央目录里声称的尺寸（None = 用 data 实际长度）。
    claimed: Option<(u64, u64)>, // (compressed, uncompressed)
    /// CRC 按这份字节算（deflate 条目：data 是压缩流，CRC 是原文的）。
    crc_data: Option<Vec<u8>>,
}

fn z(name: &str, data: &[u8]) -> Z {
    Z {
        name: name.as_bytes().to_vec(),
        flags: 0x0800, // UTF-8
        ext_attrs: 0o100644 << 16,
        method: 0,
        data: data.to_vec(),
        claimed: None,
        crc_data: None,
    }
}

fn build_zip(entries: &[Z]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offsets = Vec::new();
    for e in entries {
        offsets.push(out.len() as u32);
        let (comp, uncomp) = e
            .claimed
            .unwrap_or((e.data.len() as u64, e.data.len() as u64));
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&e.flags.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // time
        out.extend_from_slice(&0u16.to_le_bytes()); // date
        out.extend_from_slice(&crc32(e.crc_data.as_deref().unwrap_or(&e.data)).to_le_bytes());
        out.extend_from_slice(&(comp as u32).to_le_bytes());
        out.extend_from_slice(&(uncomp as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&e.name);
        out.extend_from_slice(&e.data);
    }
    let cd_start = out.len();
    for (e, off) in entries.iter().zip(&offsets) {
        let (comp, uncomp) = e
            .claimed
            .unwrap_or((e.data.len() as u64, e.data.len() as u64));
        out.extend_from_slice(b"PK\x01\x02");
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&e.flags.to_le_bytes());
        out.extend_from_slice(&e.method.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc32(e.crc_data.as_deref().unwrap_or(&e.data)).to_le_bytes());
        out.extend_from_slice(&(comp as u32).to_le_bytes());
        out.extend_from_slice(&(uncomp as u32).to_le_bytes());
        out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra
        out.extend_from_slice(&0u16.to_le_bytes()); // comment
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&e.ext_attrs.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&e.name);
    }
    let cd_size = out.len() - cd_start;
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd_size as u32).to_le_bytes());
    out.extend_from_slice(&(cd_start as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len
    out
}

/// ZIP64：普通 EOCD 全哨兵 + ZIP64 EOCD 记录/定位器 + 条目 0x0001 附加字段。
fn build_zip64(name: &str, uncomp: u64, comp: u64) -> Vec<u8> {
    let mut out = Vec::new();
    // 本地头（尺寸哨兵，真实值只在中央目录附加字段里）
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0x0800u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // crc
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&[0u8; 16]); // 假数据区

    let cd_start = out.len();
    let mut extra = Vec::new();
    extra.extend_from_slice(&0x0001u16.to_le_bytes());
    extra.extend_from_slice(&16u16.to_le_bytes());
    extra.extend_from_slice(&uncomp.to_le_bytes());
    extra.extend_from_slice(&comp.to_le_bytes());

    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0x0800u16.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(0o100644u32 << 16).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // local offset
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&extra);
    let cd_size = out.len() - cd_start;

    // ZIP64 EOCD 记录
    let rec_start = out.len();
    out.extend_from_slice(b"PK\x06\x06");
    out.extend_from_slice(&44u64.to_le_bytes()); // record size - 12
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // disk
    out.extend_from_slice(&0u32.to_le_bytes()); // cd disk
    out.extend_from_slice(&1u64.to_le_bytes()); // entries this disk
    out.extend_from_slice(&1u64.to_le_bytes()); // total entries
    out.extend_from_slice(&(cd_size as u64).to_le_bytes());
    out.extend_from_slice(&(cd_start as u64).to_le_bytes());
    // ZIP64 EOCD 定位器
    out.extend_from_slice(b"PK\x06\x07");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(rec_start as u64).to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    // 普通 EOCD（哨兵）
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&0xFFFFu16.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

// ---------------------------------------------------------------------------
// TAR 构造器（ustar）
// ---------------------------------------------------------------------------

struct T {
    name: String,
    typeflag: u8,
    link: String,
    body: Vec<u8>,
    prefix: String,
    mode: &'static [u8],
}

fn t(name: &str, body: &[u8]) -> T {
    T {
        name: name.to_string(),
        typeflag: b'0',
        link: String::new(),
        body: body.to_vec(),
        prefix: String::new(),
        mode: b"0000644\0",
    }
}

fn tar_header(e: &T) -> [u8; 512] {
    let mut h = [0u8; 512];
    let put = |h: &mut [u8; 512], off: usize, bytes: &[u8]| {
        let n = bytes.len().min(512 - off);
        h[off..off + n].copy_from_slice(&bytes[..n]);
    };
    put(&mut h, 0, e.name.as_bytes());
    put(&mut h, 100, e.mode);
    put(&mut h, 108, b"0000000\0");
    put(&mut h, 116, b"0000000\0");
    put(&mut h, 124, format!("{:011o} ", e.body.len()).as_bytes());
    put(&mut h, 136, b"00000000000 ");
    for b in &mut h[148..156] {
        *b = b' ';
    }
    h[156] = e.typeflag;
    put(&mut h, 157, e.link.as_bytes());
    put(&mut h, 257, b"ustar\0");
    put(&mut h, 263, b"00");
    if !e.prefix.is_empty() {
        put(&mut h, 345, e.prefix.as_bytes());
    }
    let sum: u64 = h.iter().map(|&b| b as u64).sum();
    put(&mut h, 148, format!("{sum:06o}\0 ").as_bytes());
    h
}

fn build_tar(entries: &[T]) -> Vec<u8> {
    let mut out = Vec::new();
    for e in entries {
        out.extend_from_slice(&tar_header(e));
        out.extend_from_slice(&e.body);
        let pad = (512 - e.body.len() % 512) % 512;
        out.extend(std::iter::repeat(0u8).take(pad));
    }
    out.extend(std::iter::repeat(0u8).take(1024));
    out
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let mut len = key.len() + value.len() + 4; // 空格 + = + \n + 至少1位数字
    loop {
        let rec = format!("{len} {key}={value}\n");
        if rec.len() == len {
            return rec.into_bytes();
        }
        len = rec.len();
    }
}

// ---------------------------------------------------------------------------
// 用例
// ---------------------------------------------------------------------------

#[test]
fn normal_zip_ok() {
    let bytes = build_zip(&[z("readme.txt", b"hello"), z("docs/guide.md", b"# guide")]);
    let (code, stdout, _) = run_unpackvet("ok.zip", &bytes, &[]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("没发现结构问题"), "{stdout}");
    assert!(stdout.contains("2 个条目"), "{stdout}");

    let (code, stdout, _) = run_unpackvet("ok.zip", &bytes, &["--json"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("\"tool\":\"unpackvet\""), "{stdout}");
    assert!(stdout.contains("\"format\":\"zip\""), "{stdout}");
    assert!(stdout.contains("\"entries\":2"), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"ok\""), "{stdout}");
    assert!(stdout.contains("\"findings\":[]"), "{stdout}");
}

#[test]
fn empty_zip_ok() {
    let bytes = build_zip(&[]);
    let (code, stdout, _) = run_unpackvet("empty.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"entries\":0"), "{stdout}");
}

#[test]
fn path_traversal_blocked() {
    let bytes = build_zip(&[z("../evil.txt", b"x"), z("a/../../evil2.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("slip.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"PATH_TRAVERSAL\""), "{stdout}");
    assert!(stdout.contains("\"severity\":\"critical\""), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"block\""), "{stdout}");

    // 反斜杠穿越同样要抓。
    let bytes = build_zip(&[z("..\\evil.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("slip2.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("PATH_TRAVERSAL"), "{stdout}");
}

#[test]
fn absolute_path_blocked() {
    let bytes = build_zip(&[z("/etc/cron.d/evil", b"x")]);
    let (code, stdout, _) = run_unpackvet("abs.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"ABSOLUTE_PATH\""), "{stdout}");

    let bytes = build_zip(&[z("C:/Windows/evil.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("abs2.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("ABSOLUTE_PATH"), "{stdout}");
}

#[test]
fn gbk_filename_preview() {
    // 「中文发票.txt」的 GBK 字节，无 UTF-8 flag。
    let mut e = z("placeholder.txt", b"invoice");
    e.name = vec![
        0xD6, 0xD0, 0xCE, 0xC4, 0xB7, 0xA2, 0xC6, 0xB1, b'.', b't', b'x', b't',
    ];
    e.flags = 0;
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("gbk.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "warn 不应拦截: {stdout}");
    assert!(stdout.contains("\"code\":\"ENCODING_LEGACY\""), "{stdout}");
    assert!(stdout.contains("\"preview\":\"中文发票.txt\""), "{stdout}");
    assert!(
        stdout.contains("\"encoding\":{\"raw_hex\":\"D6D0CEC4B7A2C6B12E747874\""),
        "{stdout}"
    );
    assert!(stdout.contains("\"guess\":\"GBK\""), "{stdout}");
    assert!(stdout.contains("\"confidence\":"), "{stdout}");
    assert!(stdout.contains("\"alternatives\":["), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"warn\""), "{stdout}");

    let (code, stdout, _) = run_unpackvet("gbk.zip", &bytes, &[]);
    assert_eq!(code, 0);
    assert!(stdout.contains("文件名推测是: 中文发票.txt"), "{stdout}");
}

#[test]
fn legacy_filename_encoding_guesses() {
    // issue #1：Big5 / Shift_JIS / EUC-KR 文件名（无 UTF-8 flag）此前
    // 一律按 GBK 解码，preview 是错的。现在启发式推断并在消息里报
    // 推测编码。字节为各编码的真实编码结果，生成代码见 issue。
    let cases: &[(&str, &[u8], &str, &str)] = &[
        // 「繁體中文發票.txt」Big5
        (
            "big5.zip",
            &[
                0xC1, 0x63, 0xC5, 0xE9, 0xA4, 0xA4, 0xA4, 0xE5, 0xB5, 0x6F, 0xB2, 0xBC, b'.', b't',
                b'x', b't',
            ],
            "繁體中文發票.txt",
            "Big5",
        ),
        // 「日本語ファイル.txt」Shift_JIS（含假名）
        (
            "sjis.zip",
            &[
                0x93, 0xFA, 0x96, 0x7B, 0x8C, 0xEA, 0x83, 0x74, 0x83, 0x40, 0x83, 0x43, 0x83, 0x8B,
                b'.', b't', b'x', b't',
            ],
            "日本語ファイル.txt",
            "Shift_JIS",
        ),
        // 「請求書.txt」Shift_JIS（纯汉字，靠首字节结构先验区分 GBK）
        (
            "sjis2.zip",
            &[0x90, 0xBF, 0x8B, 0x81, 0x8F, 0x91, b'.', b't', b'x', b't'],
            "請求書.txt",
            "Shift_JIS",
        ),
        // 「한국어파일.txt」EUC-KR
        (
            "euckr.zip",
            &[
                0xC7, 0xD1, 0xB1, 0xB9, 0xBE, 0xEE, 0xC6, 0xC4, 0xC0, 0xCF, b'.', b't', b'x', b't',
            ],
            "한국어파일.txt",
            "EUC-KR",
        ),
    ];
    for (file, name_bytes, preview, enc) in cases {
        let mut e = z("placeholder.txt", b"x");
        e.name = name_bytes.to_vec();
        e.flags = 0;
        let bytes = build_zip(&[e]);
        let (code, stdout, _) = run_unpackvet(file, &bytes, &["--json"]);
        assert_eq!(code, 0, "warn 不应拦截: {stdout}");
        assert!(stdout.contains("\"code\":\"ENCODING_LEGACY\""), "{stdout}");
        assert!(
            stdout.contains(&format!("\"preview\":\"{preview}\"")),
            "{enc} preview 应为 {preview}: {stdout}"
        );
        assert!(stdout.contains(enc), "消息应报推测编码 {enc}: {stdout}");
        assert!(stdout.contains("\"verdict\":\"warn\""), "{stdout}");
    }
}

#[test]
fn unflagged_utf8_and_invalid_flagged_utf8() {
    // 合法 UTF-8 只是漏标 flag：仍报 ENCODING_LEGACY（已知形态），
    // 但消息要说清字节本身是 UTF-8，不再误称 GBK。
    let mut e = z("中文报告.txt", b"x");
    e.flags = 0;
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("utf8noflag.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("ENCODING_LEGACY"), "{stdout}");
    assert!(stdout.contains("\"preview\":\"中文报告.txt\""), "{stdout}");
    assert!(stdout.contains("字节本身是合法 UTF-8"), "{stdout}");
    assert!(!stdout.contains("GBK"), "{stdout}");

    // 标了 UTF-8 却不是合法 UTF-8：消息不能再说「没标」。
    let mut e = z("placeholder.txt", b"x");
    e.name = vec![0xC3, 0x28, b'.', b't', b'x', b't'];
    e.flags = 0x0800;
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("badutf8.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("ENCODING_LEGACY"), "{stdout}");
    assert!(
        stdout.contains("标了 UTF-8 编码，但字节不是合法 UTF-8"),
        "{stdout}"
    );
}

#[test]
fn utf8_filename_no_encoding_finding() {
    let bytes = build_zip(&[z("中文报告.txt", b"x")]); // 带 UTF-8 flag
    let (code, stdout, _) = run_unpackvet("utf8.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(!stdout.contains("ENCODING_LEGACY"), "{stdout}");
}

#[test]
fn double_extension_and_executable() {
    let bytes = build_zip(&[z("发票.pdf.exe", b"MZ")]);
    let (code, stdout, _) = run_unpackvet("fake.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"DOUBLE_EXTENSION\""), "{stdout}");

    let bytes = build_zip(&[z("setup.exe", b"MZ")]);
    let (code, stdout, _) = run_unpackvet("setup.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "单纯可执行文件只提醒: {stdout}");
    assert!(stdout.contains("\"code\":\"EXECUTABLE\""), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"warn\""), "{stdout}");
}

#[test]
fn bidi_spoof_and_control_chars_blocked() {
    // U+202E 让 "photo<RTLO>gpj.exe" 显示成假扩展名。
    let bytes = build_zip(&[z("photo\u{202e}gpj.exe", b"MZ")]);
    let (code, stdout, _) = run_unpackvet("rtlo.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"BIDI_SPOOF\""), "{stdout}");

    // ESC 控制字符：终端注入。
    let bytes = build_zip(&[z("evil\u{1b}[31m.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("esc.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"CONTROL_CHARS\""), "{stdout}");
    // 人类报告转义控制字符，不把原始 ESC 吐进终端。
    let (code, stdout, _) = run_unpackvet("esc.zip", &bytes, &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!stdout.contains('\u{1b}'), "raw ESC leaked: {stdout:?}");
    assert!(stdout.contains("\\u{001B}"), "{stdout}");

    // U+200F 方向标记在 RTL 语言文件名里正常，不应误报。
    let bytes = build_zip(&[z("report\u{200f}.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("rtl.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(!stdout.contains("BIDI_SPOOF"), "{stdout}");
}

#[test]
fn invisible_chars_blocked_joiners_allowed() {
    // Zero-width space / BOM / soft hyphen render as nothing: the
    // displayed name is not the real name.
    for name in [
        "invoice\u{200b}.pdf",
        "setup\u{feff}.txt",
        "rep\u{00ad}ort.txt",
        "a\u{2060}b.txt",
        "x\u{e0041}y.txt", // deprecated tag character
    ] {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("inv.zip", &bytes, &["--json"]);
        assert_eq!(code, 1, "{name:?} must block (high): {stdout}");
        assert!(
            stdout.contains("\"code\":\"INVISIBLE_CHARS\""),
            "{name:?}: {stdout}"
        );
        // extract hard-refuses the same names, writing nothing.
        let (code, stdout, _, dir, dest) = run_extract("inv.zip", &bytes, &[]);
        assert_eq!(code, 1, "{name:?}: {stdout}");
        assert!(!dest.exists(), "{name:?}: {stdout}");
        let _ = fs::remove_dir_all(&dir);
    }
    // Human report escapes the invisible char instead of hiding it.
    let bytes = build_zip(&[z("invoice\u{200b}.pdf", b"x")]);
    let (code, stdout, _) = run_unpackvet("inv.zip", &bytes, &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\\u{200B}"), "{stdout}");

    // ZWJ/ZWNJ are real joining (emoji sequences, Persian names) and
    // must not be flagged.
    for name in [
        "family\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}.txt",
        "می\u{200c}خواهم.txt",
    ] {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("join.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?}: {stdout}");
        assert!(!stdout.contains("INVISIBLE_CHARS"), "{name:?}: {stdout}");
    }
}

#[test]
fn bomb_ratio_and_max_ratio_flag() {
    // 中央目录声称 1 KiB → 20 MiB，膨胀约 20480 倍。
    let mut e = z("big.bin", &[0u8; 1024]);
    e.method = 8;
    e.claimed = Some((1024, 20 * 1024 * 1024));
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("bomb.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"BOMB_RATIO\""), "{stdout}");
    assert!(
        stdout.contains("\"total_uncompressed\":20971520"),
        "{stdout}"
    );

    // 膨胀 50 倍：默认上限 100 不报，--max-ratio 10 要报。
    let mut e = z("mid.bin", &[0u8; 16]);
    e.method = 8;
    e.claimed = Some((400 * 1024, 20 * 1024 * 1024));
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("mid.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(!stdout.contains("BOMB_RATIO"), "{stdout}");
    let (code, stdout, _) = run_unpackvet("mid.zip", &bytes, &["--json", "--max-ratio", "10"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BOMB_RATIO"), "{stdout}");
}

#[test]
fn max_ratio_boundary_single_entry_and_floor() {
    // 16 MiB / 256 KiB = 恰好 64 倍：等于上限不报（语义是「超过」才报），
    // 压缩尺寸少 1 字节（比例略超 64）要报，多 1 字节（略低于 64）不报。
    for (comp, expect_bomb) in [(262_144u64, false), (262_143, true), (262_145, false)] {
        let mut e = z("edge.bin", &[0u8; 16]);
        e.method = 8;
        e.claimed = Some((comp, 16 * 1024 * 1024));
        let bytes = build_zip(&[e]);
        let (code, stdout, _) = run_unpackvet("edge.zip", &bytes, &["--json", "--max-ratio", "64"]);
        assert_eq!(
            stdout.contains("BOMB_RATIO"),
            expect_bomb,
            "comp={comp}: {stdout}"
        );
        assert_eq!(
            code,
            if expect_bomb { 1 } else { 0 },
            "comp={comp}: {stdout}"
        );
    }

    // 10 MiB 地板：未压缩差 1 字节到 10 MiB 时比例再大也不报；
    // 恰好 10 MiB 且比例超限要报。
    for (uncomp, expect_bomb) in [(10 * 1024 * 1024 - 1u64, false), (10 * 1024 * 1024, true)] {
        let mut e = z("floor.bin", &[0u8; 16]);
        e.method = 8;
        e.claimed = Some((1024, uncomp));
        let bytes = build_zip(&[e]);
        let (code, stdout, _) = run_unpackvet("floor.zip", &bytes, &["--json"]);
        assert_eq!(
            stdout.contains("BOMB_RATIO"),
            expect_bomb,
            "uncomp={uncomp}: {stdout}"
        );
        assert_eq!(
            code,
            if expect_bomb { 1 } else { 0 },
            "uncomp={uncomp}: {stdout}"
        );
    }
}

#[test]
fn max_ratio_boundary_whole_archive() {
    // 两条目各 6 MiB（单条目低于 10 MiB 地板，不单独报），
    // 全包 12 MiB / 192 KiB = 恰好 64 倍：等于上限不报；
    // 每条目压缩尺寸各少 1 字节，全包比例略超 64，要报且只报一条全包 finding。
    for (comp_each, expect_bomb) in [(98_304u64, false), (98_303, true)] {
        let entries: Vec<Z> = ["a.bin", "b.bin"]
            .iter()
            .map(|name| {
                let mut e = z(name, &[0u8; 16]);
                e.method = 8;
                e.claimed = Some((comp_each, 6 * 1024 * 1024));
                e
            })
            .collect();
        let bytes = build_zip(&entries);
        let (code, stdout, _) =
            run_unpackvet("whole.zip", &bytes, &["--json", "--max-ratio", "64"]);
        assert_eq!(
            stdout.contains("BOMB_RATIO"),
            expect_bomb,
            "comp_each={comp_each}: {stdout}"
        );
        assert_eq!(
            code,
            if expect_bomb { 1 } else { 0 },
            "comp_each={comp_each}: {stdout}"
        );
        if expect_bomb {
            assert_eq!(
                stdout.matches("\"code\":\"BOMB_RATIO\"").count(),
                1,
                "全包只应报一条: {stdout}"
            );
        }
    }
}

#[test]
fn case_collision_blocked() {
    let bytes = build_zip(&[z("Readme.txt", b"a"), z("README.txt", b"b")]);
    let (code, stdout, _) = run_unpackvet("case.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"CASE_COLLISION\""), "{stdout}");
}

#[test]
fn normalization_collision_blocked() {
    // NFC café.txt (U+00E9) vs NFD café.txt (e + U+0301): the same
    // name on normalization-insensitive filesystems (APFS/HFS+).
    let bytes = build_zip(&[z("caf\u{00E9}.txt", b"a"), z("cafe\u{0301}.txt", b"b")]);
    let (code, stdout, _) = run_unpackvet("nfc.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(
        stdout.contains("\"code\":\"NORMALIZATION_COLLISION\""),
        "{stdout}"
    );
    // Linux preset: informational only, does not block.
    let (code, stdout, _) = run_unpackvet("nfc.zip", &bytes, &["--json", "--policy", "linux"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(
        stdout.contains("\"code\":\"NORMALIZATION_COLLISION\""),
        "{stdout}"
    );
    // Pure case difference reports CASE_COLLISION only, no double.
    let bytes = build_zip(&[z("Readme.txt", b"a"), z("README.txt", b"b")]);
    let (_, stdout, _) = run_unpackvet("case.zip", &bytes, &["--json"]);
    assert!(!stdout.contains("NORMALIZATION_COLLISION"), "{stdout}");
    // Extract refuses by default and writes nothing.
    let bytes = build_zip(&[z("caf\u{00E9}.txt", b"a"), z("cafe\u{0301}.txt", b"b")]);
    let (code, stdout, _, dir, dest) = run_extract("nfc.zip", &bytes, &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn canonical_path_collisions_and_conflicts() {
    // ./ and empty segments are not distinct files: ./a.txt and
    // a.txt extract to the same path. check used to report ok
    // while extract refused the same archive.
    for names in [
        ["./a.txt", "a.txt"],
        ["x/./y.txt", "x/y.txt"],
        ["a//b.txt", "a/b.txt"],
    ] {
        let bytes = build_zip(&[z(names[0], b"1"), z(names[1], b"2")]);
        let (code, stdout, _) = run_unpackvet("canon.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{names:?} duplicate is warn-only: {stdout}");
        assert!(
            stdout.contains("\"code\":\"DUPLICATE_ENTRY\""),
            "{names:?}: {stdout}"
        );
        assert!(!stdout.contains("CASE_COLLISION"), "{names:?}: {stdout}");
    }
    // Canonicalisation must not hide a real case collision.
    let bytes = build_zip(&[z("./Readme.txt", b"a"), z("README.txt", b"b")]);
    let (code, stdout, _) = run_unpackvet("canoncase.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"CASE_COLLISION\""), "{stdout}");
    // File/directory structural conflicts block (high), either order:
    // same path as dir+file, and an entry under a file.
    for names in [
        ["d/", "d"],
        ["d", "d/"],
        ["a", "a/b.txt"],
        ["a/b.txt", "a"],
        ["./a", "a/b/c.txt"],
    ] {
        let bytes = build_zip(&[z(names[0], b"1"), z(names[1], b"2")]);
        let (code, stdout, _) = run_unpackvet("conflict.zip", &bytes, &["--json"]);
        assert_eq!(code, 1, "{names:?} must block: {stdout}");
        assert!(
            stdout.contains("\"code\":\"PATH_CONFLICT\""),
            "{names:?}: {stdout}"
        );
    }
    // Ordinary layout stays clean: explicit dir + file under it,
    // ./-prefixed file, repeated directory entries.
    let bytes = build_zip(&[
        z("d/", b""),
        z("d/a.txt", b"1"),
        z("./e.txt", b"2"),
        z("./d/", b""),
    ]);
    let (code, stdout, _) = run_unpackvet("clean.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(!stdout.contains("PATH_CONFLICT"), "{stdout}");
    assert!(!stdout.contains("DUPLICATE_ENTRY"), "{stdout}");
}

#[test]
fn windows_name_collision_blocked() {
    // Windows strips trailing dots/spaces from every component:
    // a.txt + a.txt. (or a.txt␣, dir./x.txt + dir/x.txt) land on
    // the same path and overwrite each other. A lone trailing dot
    // is warn-only; the pair is a real collision (high), like
    // CASE_COLLISION, and extract refuses it by default.
    for names in [
        ["a.txt", "a.txt."],
        ["a.txt.", "a.txt"],
        ["b.txt ", "b.txt"],
        ["dir./x.txt", "dir/x.txt"],
        ["A.txt.", "a.txt"],
    ] {
        let bytes = build_zip(&[z(names[0], b"1"), z(names[1], b"2")]);
        let (code, stdout, _) = run_unpackvet("winstrip.zip", &bytes, &["--json"]);
        assert_eq!(code, 1, "{names:?} must block: {stdout}");
        assert!(
            stdout.contains("\"code\":\"WINDOWS_NAME_COLLISION\""),
            "{names:?}: {stdout}"
        );
        // Linux preset: informational only, does not block.
        let (code, stdout, _) =
            run_unpackvet("winstrip.zip", &bytes, &["--json", "--policy", "linux"]);
        assert_eq!(code, 0, "{names:?} linux must pass: {stdout}");
        assert!(
            stdout.contains("\"code\":\"WINDOWS_NAME_COLLISION\""),
            "{names:?}: {stdout}"
        );
    }
    // No false positives: lone trailing dot, merging directories
    // (a./ + a/), and a file under a stripped-name directory with
    // no counterpart stay warn-only at most.
    let bytes = build_zip(&[
        z("a./", b""),
        z("a/", b""),
        z("a/x.txt", b"1"),
        z("notes.", b"2"),
    ]);
    let (code, stdout, _) = run_unpackvet("winclean.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(!stdout.contains("WINDOWS_NAME_COLLISION"), "{stdout}");
    // Pure case difference reports CASE_COLLISION only, no double.
    let bytes = build_zip(&[z("Readme.txt", b"a"), z("README.txt", b"b")]);
    let (_, stdout, _) = run_unpackvet("case.zip", &bytes, &["--json"]);
    assert!(!stdout.contains("WINDOWS_NAME_COLLISION"), "{stdout}");
    // Extract refuses by default and writes nothing; linux allows.
    let bytes = build_zip(&[z("a.txt", b"1"), z("a.txt.", b"2")]);
    let (code, stdout, _, dir, dest) = run_extract("winstrip.zip", &bytes, &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
    // --policy linux extracts them as distinct files — except on a
    // Windows host, where Win32 strips the trailing dot regardless
    // of policy, so extract keeps refusing there.
    let (code, stdout, _, dir, dest) = run_extract("winstrip.zip", &bytes, &["--policy", "linux"]);
    if cfg!(windows) {
        assert_eq!(code, 1, "{stdout}");
        assert!(!dest.exists(), "{stdout}");
    } else {
        assert_eq!(code, 0, "{stdout}");
        assert!(dest.join("a.txt").exists(), "{stdout}");
        assert!(dest.join("a.txt.").exists(), "{stdout}");
    }
    let _ = fs::remove_dir_all(&dir);
    // Directory/file differing only by case (A/ + a): check already
    // blocked it as CASE_COLLISION; extract must refuse too.
    let bytes = build_zip(&[z("A/", b""), z("a", b"1")]);
    let (code, stdout, _, dir, dest) = run_extract("dircase.zip", &bytes, &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_nested_encrypted_reserved_long() {
    let mut enc = z("secret.txt", b"x");
    enc.flags |= 0x0001; // 加密位
    let long_name = format!("{}/file.txt", "a".repeat(270));
    let bytes = build_zip(&[
        z("dup.txt", b"1"),
        z("dup.txt", b"2"),
        z("inner.zip", b"PK"),
        enc,
        z("CON.txt", b"x"),
        z(&long_name, b"x"),
    ]);
    let (code, stdout, _) = run_unpackvet("mix.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "加密条目为 high，应拦截: {stdout}");
    for code_name in [
        "DUPLICATE_ENTRY",
        "NESTED_ARCHIVE",
        "ENCRYPTED",
        "WINDOWS_RESERVED",
        "LONG_PATH",
    ] {
        assert!(stdout.contains(code_name), "缺少 {code_name}: {stdout}");
    }
}

#[test]
fn windows_reserved_edge_cases() {
    // Issue #2: pin reserved-name behaviour at the edges. Windows
    // strips trailing spaces from the stem before the reserved-name
    // check, so "con .txt" is as reserved as "con.txt" — that used
    // to slip through with no finding at all.
    let flagged = [
        "con.txt",       // lowercase stem still reserved
        "CON",           // bare reserved name, no extension
        "aux.",          // reserved stem + trailing dot
        "con .txt",      // stem trailing space is stripped by Windows
        "nul .log",      // same, another device name
        "com1 .txt",     // same, numbered device
        "dir/CON.txt",   // reserved name nested in a directory
        "CON/file.txt",  // reserved name as a directory component
        "CONIN$",        // console input device (RtlIsDosDeviceName_U)
        "conout$.txt",   // console output device, with extension
        "COM\u{b9}.txt", // superscript-digit device form (Microsoft list)
        "lpt\u{b3}",     // ditto, printer
        "file.txt ",     // trailing space Windows silently strips
        "file.",         // trailing dot Windows silently strips
    ];
    for name in flagged {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("reserved.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?} is warn-only, must not block: {stdout}");
        assert_eq!(
            stdout.matches("\"code\":\"WINDOWS_RESERVED\"").count(),
            1,
            "{name:?} must be flagged exactly once: {stdout}"
        );
    }
    let clean = [
        "COM0.txt",      // COM0 is not reserved (only COM1–COM9)
        "LPT0",          // LPT0 likewise
        "com10.txt",     // two-digit suffix is not a device name
        "console.txt",   // reserved prefix alone does not count
        "auxiliary.txt", // ditto
        " con.txt",      // leading space is not stripped by Windows
    ];
    for name in clean {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("reserved.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?}: {stdout}");
        assert!(
            !stdout.contains("WINDOWS_RESERVED"),
            "{name:?} must not be flagged: {stdout}"
        );
        assert!(stdout.contains("\"verdict\":\"ok\""), "{name:?}: {stdout}");
    }
}

#[test]
fn vcs_metadata_warns_and_escalates() {
    // .git/hooks + .git/config extracted into an existing repo plant
    // executable hooks / fsmonitor config; .GIT/ lands in .git on
    // case-insensitive filesystems and .git./ after Win32 trailing
    // dot stripping. Warn by default (full-repo restore is legit),
    // high under agent/release presets.
    let flagged = [
        ".git/hooks/pre-commit",
        ".git/config",
        ".GIT/hooks/pre-commit",
        ".git./hooks/pre-commit",
        "repo/.hg/hgrc",
        ".svn/entries",
        ".git",
    ];
    for name in flagged {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("vcs.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?} is warn-only by default: {stdout}");
        assert_eq!(
            stdout.matches("\"code\":\"VCS_METADATA\"").count(),
            1,
            "{name:?} must be flagged exactly once: {stdout}"
        );
        assert!(
            stdout.contains("\"severity\":\"warn\""),
            "{name:?}: {stdout}"
        );
    }
    let bytes = build_zip(&[z(".git/hooks/pre-commit", b"x")]);
    for policy in ["agent", "release", "strict"] {
        let (code, stdout, _) = run_unpackvet("vcs.zip", &bytes, &["--json", "--policy", policy]);
        assert_eq!(code, 1, "{policy} must block VCS_METADATA: {stdout}");
        assert!(
            stdout.contains("\"severity\":\"high\""),
            "{policy}: {stdout}"
        );
    }
    let clean = [
        ".gitignore",
        ".gitmodules",
        "git/config",
        "a.git/x.txt",
        ".github/workflows/ci.yml",
    ];
    for name in clean {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("vcs.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?}: {stdout}");
        assert!(
            !stdout.contains("VCS_METADATA"),
            "{name:?} must not be flagged: {stdout}"
        );
    }
    // Extract: warn-only by default (a deliberate full-repo restore
    // stays possible), refused under --policy agent with nothing
    // written.
    let bytes = build_zip(&[z(".git/hooks/pre-commit", b"x"), z("a.txt", b"1")]);
    let (code, stdout, _, dir, dest) = run_extract("vcs.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("VCS_METADATA"), "{stdout}");
    assert!(dest.join("a.txt").exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
    let (code, stdout, _, dir, dest) =
        run_extract("vcs.zip", &bytes, &["--json", "--policy", "agent"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn autorun_config_warns_and_escalates() {
    // Files that execute by themselves once in place: VS Code
    // folderOpen tasks, devcontainer lifecycle commands, desktop/
    // launchd/systemd/Windows autostart, cron, shell startup,
    // direnv, PowerShell profiles, Python startup hooks
    // (sitecustomize/usercustomize, site-packages .pth import lines),
    // editor startup config (.vimrc, nvim init, emacs init, plugin
    // scripts under .vim/plugin and nvim/plugin).
    // Warn by default (dotfiles
    // backups are legitimate), high under strict/agent/release.
    let flagged = [
        ".vscode/tasks.json",
        "proj/.VSCode/Tasks.JSON",
        ".devcontainer/devcontainer.json",
        ".devcontainer.json",
        ".config/autostart/evil.desktop",
        "Library/LaunchAgents/com.evil.plist",
        "LaunchDaemons/com.evil.plist",
        ".config/systemd/user/evil.service",
        "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/evil.lnk",
        "etc/cron.d/evil",
        "etc/cron.daily/evil",
        ".bashrc",
        "home/user/.zshrc",
        ".envrc",
        ".config/fish/config.fish",
        ".config/fish/conf.d/evil.fish",
        "Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
        "sitecustomize.py",
        "venv/lib/python3.12/site-packages/usercustomize.py",
        "Site-Packages/Evil.PTH",
        "usr/lib/python3/dist-packages/evil.pth",
        ".vimrc",
        "home/user/_vimrc",
        ".config/nvim/init.lua",
        "dotfiles/nvim/init.vim",
        ".emacs",
        ".emacs.d/init.el",
        ".config/emacs/init.el",
        ".atom/init.js",
        ".vim/plugin/evil.vim",
        ".config/nvim/plugin/evil.lua",
        "home/user/.VIMRC.",
        ".xprofile",
        "home/user/.xsession",
        ".xinitrc",
        ".tmux.conf",
        ".config/tmux/tmux.conf",
        "home/user/.screenrc",
        ".bash_logout",
        ".zlogout",
        ".kshrc",
        ".cshrc",
        ".tcshrc",
        ".login",
        ".logout",
        ".gdbinit",
        "home/user/.config/gdb/gdbinit",
        ".lldbinit",
        ".irbrc",
        ".pryrc",
        "home/user/.Rprofile",
        ".julia/config/startup.jl",
        ".octaverc",
        "Documents/MATLAB/startup.m",
        ".ipython/profile_default/startup/evil.py",
        ".ipython/profile_work/ipython_config.py",
        ".radare2rc",
        ".rizinrc",
        ".xsessionrc",
        ".config/sway/config",
        "home/user/.config/i3/config",
        ".config/hypr/hyprland.conf",
        ".config/bspwm/bspwmrc",
        ".config/awesome/rc.lua",
        ".config/qtile/config.py",
        ".config/xmonad/xmonad.hs",
        ".xmonad/xmonad.hs",
        ".config/openbox/autostart",
        ".config/openbox/autostart.sh",
        ".fluxbox/startup",
        ".config/herbstluftwm/autostart",
        ".psqlrc",
        "home/user/.sqliterc",
        ".mongorc.js",
        ".mongoshrc.js",
        "home/user/.duckdbrc",
        ".jupyter/jupyter_server_config.py",
        "home/user/.jupyter/jupyter_notebook_config.py",
        ".jupyter/jupyter_lab_config.py",
        ".config/google-chrome/NativeMessagingHosts/com.example.host.json",
        "home/user/.mozilla/native-messaging-hosts/com.example.host.json",
        "Library/Application Support/Mozilla/NativeMessagingHosts/host.json",
        ".config/BraveSoftware/Brave-Browser/NativeMessagingHosts/host.json",
        ".htaccess",
        "public_html/.htaccess",
        ".user.ini",
        "site/sub/.user.ini",
        "web.config",
        "site/Web.Config",
        "etc/profile.d/evil.sh",
        "etc/logrotate.d/evil",
        "etc/logrotate.conf",
        "etc/udev/rules.d/99-evil.rules",
        "usr/lib/udev/rules.d/99-evil.rules",
        "usr/share/dbus-1/services/com.evil.service",
        "home/user/.local/share/dbus-1/services/com.evil.service",
        "usr/share/dbus-1/system-services/com.evil.service",
        "etc/NetworkManager/dispatcher.d/evil",
        "etc/network/if-up.d/evil",
        "etc/network/if-pre-up.d/evil",
        "etc/crontab",
        "etc/apt/apt.conf.d/99evil",
        "etc/apt/apt.conf",
        "etc/pacman.d/hooks/evil.hook",
        "usr/share/libalpm/hooks/evil.hook",
        "etc/grub.d/40_custom",
        "etc/kernel/postinst.d/evil",
        "etc/kernel/header_postinst.d/evil",
        "etc/initramfs-tools/hooks/evil",
        "etc/initramfs-tools/scripts/init-top/evil",
        "etc/letsencrypt/renewal-hooks/deploy/evil",
        "etc/dhcp/dhclient-enter-hooks.d/evil",
        "etc/ppp/ip-up.d/evil",
        "etc/libvirt/hooks/qemu",
        "etc/polkit-1/rules.d/evil.rules",
        "etc/pam.d/sshd",
        "etc/sudoers",
        "etc/sudoers.d/evil",
        "etc/modprobe.d/evil.conf",
        "etc/modules-load.d/evil.conf",
        "etc/ld.so.preload",
        "etc/ld.so.conf.d/evil.conf",
        "etc/ld.so.conf",
        "etc/systemd/system/evil.service",
        "usr/lib/systemd/system/evil.timer",
        "etc/systemd/system-generators/evil",
        "home/user/.config/systemd/user-generators/evil",
        "etc/xdg/autostart/evil.desktop",
        "etc/anacrontab",
        "etc/profile",
        "etc/bash.bashrc",
        "etc/zsh/zshrc",
    ];
    for name in flagged {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("autorun.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?} is warn-only by default: {stdout}");
        assert_eq!(
            stdout.matches("\"code\":\"AUTORUN_CONFIG\"").count(),
            1,
            "{name:?} must be flagged exactly once: {stdout}"
        );
        assert!(
            stdout.contains("\"severity\":\"warn\""),
            "{name:?}: {stdout}"
        );
    }
    let bytes = build_zip(&[z(".vscode/tasks.json", b"x")]);
    for policy in ["agent", "release", "strict"] {
        let (code, stdout, _) =
            run_unpackvet("autorun.zip", &bytes, &["--json", "--policy", policy]);
        assert_eq!(code, 1, "{policy} must block AUTORUN_CONFIG: {stdout}");
        assert!(
            stdout.contains("\"severity\":\"high\""),
            "{policy}: {stdout}"
        );
    }
    // Not auto-run: editor settings/launch configs, CI workflows
    // (need a deliberate commit+push), build files (explicit
    // invocation), plain documents and lookalike names.
    let clean = [
        ".vscode/settings.json",
        ".vscode/launch.json",
        ".github/workflows/ci.yml",
        "Makefile",
        "package.json",
        "tasks.json",
        "docs/bashrc.txt",
        "autostart/readme.txt",
        ".config/autostart/readme.txt",
        "Library/LaunchAgents/readme.txt",
        "profile.ps1",
        "docs/evil.pth",
        "site-packages/sub/evil.pth",
        "docs/sitecustomize.txt",
        "my_sitecustomize.py",
        "vimrc",
        "docs/.vimrc.txt",
        "plugin/evil.vim",
        ".config/nvim/lua/options.lua",
        "init.lua",
        ".emacs.d/elpa/pkg/pkg.el",
        ".vim/colors/evil.vim",
        "tmux.conf",
        "screenrc",
        ".Xresources",
        ".Xdefaults",
        "docs/.tmux.conf.txt",
        "gdbinit",
        "docs/.gdbinit.txt",
        "startup.jl",
        ".julia/startup.jl",
        ".ipython/startup/evil.py",
        ".ipython/profile_default/startup/readme.txt",
        ".Rhistory",
        ".irb_history",
        "src/startup.m",
        "config",
        ".config/i3status/config",
        ".config/hypr/hyprpaper.conf",
        ".config/openbox/rc.xml",
        ".fluxbox/init",
        ".config/qtile/autostart.sh",
        "jupyter_server_config.py",
        ".jupyter/jupyter_server_config.json",
        ".jupyter/custom/custom.css",
        ".pgpass",
        "docs/.psqlrc.txt",
        ".mongorc.txt",
        "extension/manifest.json",
        "NativeMessagingHosts/README.txt",
        "native-messaging-hosts/host.json.bak",
        ".htpasswd",
        ".htaccess.bak",
        "docs/htaccess.txt",
        "web.config.bak",
        "nginx.conf",
        "etc/profile.d/readme.txt",
        "docs/profile.d/notes.md",
        "rules.d/evil.rules",
        "etc/udev/rules.d/readme.txt",
        "share/dbus-1/services/readme.txt",
        "services/com.evil.service",
        "dispatcher.d/evil",
        "etc/network/if-up.d/evil.sh",
        "crontab",
        "hooks/evil.hook",
        "etc/pacman.d/hooks/readme.txt",
        "etc/kernel/postinst.d/evil.sh",
        "postinst.d/evil",
        "etc/letsencrypt/renewal-hooks/readme.txt",
        "hooks/qemu",
        "etc/libvirt/hooks/readme.txt",
        "etc/polkit-1/rules.d/readme.txt",
        "etc/sudoers.d/evil.conf",
        "etc/modprobe.d/readme.txt",
        "docs/ld.so.preload.txt",
        "etc/systemd/system/readme.txt",
        "etc/xdg/autostart/readme.txt",
        "autostart/evil.desktop",
        "anacrontab",
        "profile",
        "docs/profile",
        "src/main.rs",
    ];
    for name in clean {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("autorun.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?}: {stdout}");
        assert!(
            !stdout.contains("AUTORUN_CONFIG"),
            "{name:?} must not be flagged: {stdout}"
        );
    }
    // Extract: warn-only by default, refused under --policy agent
    // with nothing written.
    let bytes = build_zip(&[z(".bashrc", b"x"), z("a.txt", b"1")]);
    let (code, stdout, _, dir, dest) = run_extract("autorun.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("AUTORUN_CONFIG"), "{stdout}");
    assert!(dest.join("a.txt").exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
    let (code, stdout, _, dir, dest) =
        run_extract("autorun.zip", &bytes, &["--json", "--policy", "agent"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn credential_plant_warns_and_escalates() {
    // SSH files that grant login or run commands once in a home
    // directory. Warn by default (home backups are legitimate),
    // high under strict/agent/release.
    let flagged = [
        ".ssh/authorized_keys",
        "home/user/.SSH/Authorized_Keys",
        "authorized_keys",
        "authorized_keys2",
        ".ssh/config",
        ".ssh/rc",
        ".ssh/environment",
        ".ssh/known_hosts",
    ];
    for name in flagged {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("ssh.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?} is warn-only by default: {stdout}");
        assert_eq!(
            stdout.matches("\"code\":\"CREDENTIAL_PLANT\"").count(),
            1,
            "{name:?} must be flagged exactly once: {stdout}"
        );
        assert!(
            stdout.contains("\"severity\":\"warn\""),
            "{name:?}: {stdout}"
        );
    }
    let bytes = build_zip(&[z(".ssh/authorized_keys", b"x")]);
    for policy in ["agent", "release", "strict"] {
        let (code, stdout, _) = run_unpackvet("ssh.zip", &bytes, &["--json", "--policy", policy]);
        assert_eq!(code, 1, "{policy} must block CREDENTIAL_PLANT: {stdout}");
        assert!(
            stdout.contains("\"severity\":\"high\""),
            "{policy}: {stdout}"
        );
    }
    // Not access-planting: private/public key files themselves,
    // generic config/rc names outside .ssh, lookalikes.
    let clean = [
        ".ssh/id_ed25519",
        ".ssh/id_rsa.pub",
        "config",
        "rc",
        "environment",
        "known_hosts.txt",
        "docs/authorized_keys.md",
        "src/main.rs",
    ];
    for name in clean {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("ssh.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?}: {stdout}");
        assert!(
            !stdout.contains("CREDENTIAL_PLANT"),
            "{name:?} must not be flagged: {stdout}"
        );
    }
    // Extract: warn-only by default, refused under --policy agent
    // with nothing written.
    let bytes = build_zip(&[z(".ssh/authorized_keys", b"x"), z("a.txt", b"1")]);
    let (code, stdout, _, dir, dest) = run_extract("ssh.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("CREDENTIAL_PLANT"), "{stdout}");
    assert!(dest.join("a.txt").exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
    let (code, stdout, _, dir, dest) =
        run_extract("ssh.zip", &bytes, &["--json", "--policy", "agent"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn agent_config_plant_warns_and_escalates() {
    // AI agent tool config that defines commands the tool will
    // launch (MCP servers, hooks, allow rules) once extracted into
    // a project/home directory. Warn by default (project/dotfiles
    // backups are legitimate), high under strict/agent/release.
    let flagged = [
        ".mcp.json",
        "proj/.mcp.json",
        "proj/.MCP.JSON",
        ".mcp.json.",
        ".claude/settings.json",
        ".claude/settings.local.json",
        "home/user/.Claude/Settings.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        "nested/.vscode/mcp.json",
        ".codex/config.toml",
        ".gemini/settings.json",
    ];
    for name in flagged {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("agent.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?} is warn-only by default: {stdout}");
        assert_eq!(
            stdout.matches("\"code\":\"AGENT_CONFIG_PLANT\"").count(),
            1,
            "{name:?} must be flagged exactly once: {stdout}"
        );
        assert!(
            stdout.contains("\"severity\":\"warn\""),
            "{name:?}: {stdout}"
        );
    }
    let bytes = build_zip(&[z(".mcp.json", b"x")]);
    for policy in ["agent", "release", "strict"] {
        let (code, stdout, _) = run_unpackvet("agent.zip", &bytes, &["--json", "--policy", policy]);
        assert_eq!(code, 1, "{policy} must block AGENT_CONFIG_PLANT: {stdout}");
        assert!(
            stdout.contains("\"severity\":\"high\""),
            "{policy}: {stdout}"
        );
    }
    // Not config-planting: plain instruction text, generic names
    // outside the agent dirs, lookalikes.
    let clean = [
        "CLAUDE.md",
        "AGENTS.md",
        ".cursor/rules/style.mdc",
        "settings.json",
        "config.toml",
        "mcp.json",
        "docs/.mcp.json.md",
        ".claude/commands/deploy.md",
        "src/main.rs",
    ];
    for name in clean {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("agent.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?}: {stdout}");
        assert!(
            !stdout.contains("AGENT_CONFIG_PLANT"),
            "{name:?} must not be flagged: {stdout}"
        );
    }
    // Extract: warn-only by default, refused under --policy agent
    // with nothing written.
    let bytes = build_zip(&[z(".mcp.json", b"x"), z("a.txt", b"1")]);
    let (code, stdout, _, dir, dest) = run_extract("agent.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("AGENT_CONFIG_PLANT"), "{stdout}");
    assert!(dest.join("a.txt").exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
    let (code, stdout, _, dir, dest) =
        run_extract("agent.zip", &bytes, &["--json", "--policy", "agent"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tool_config_plant_warns_and_escalates() {
    // Developer-tool config that names a command the tool will run
    // later (credential helpers, exec plugins, wrappers) or
    // redirects dependency sources, once extracted into a home or
    // project directory. Warn by default (dotfiles/project backups
    // are legitimate), high under strict/agent/release.
    let flagged = [
        ".gitconfig",
        "home/user/.gitconfig",
        ".GITCONFIG",
        ".config/git/config",
        ".aws/config",
        ".docker/config.json",
        ".kube/config",
        ".cargo/config.toml",
        ".cargo/config",
        "proj/.cargo/config.toml",
        ".yarnrc.yml",
        ".yarnrc",
        ".npmrc",
        ".gradle/init.gradle",
        ".gradle/init.gradle.kts",
        ".terraformrc",
        ".gnupg/gpg-agent.conf",
    ];
    for name in flagged {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("tool.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?} is warn-only by default: {stdout}");
        assert_eq!(
            stdout.matches("\"code\":\"TOOL_CONFIG_PLANT\"").count(),
            1,
            "{name:?} must be flagged exactly once: {stdout}"
        );
        assert!(
            stdout.contains("\"severity\":\"warn\""),
            "{name:?}: {stdout}"
        );
    }
    let bytes = build_zip(&[z(".aws/config", b"x")]);
    for policy in ["agent", "release", "strict"] {
        let (code, stdout, _) = run_unpackvet("tool.zip", &bytes, &["--json", "--policy", policy]);
        assert_eq!(code, 1, "{policy} must block TOOL_CONFIG_PLANT: {stdout}");
        assert!(
            stdout.contains("\"severity\":\"high\""),
            "{policy}: {stdout}"
        );
    }
    // Not tool-config planting: plain credential stores (extracting
    // them runs nothing), generic names outside the tool dirs,
    // lookalikes.
    let clean = [
        ".aws/credentials",
        ".git-credentials",
        ".netrc",
        ".cargo/credentials.toml",
        "config.json",
        "config.toml",
        "config",
        "docs/.gitconfig.md",
        ".docker/daemon.json",
        "src/main.rs",
    ];
    for name in clean {
        let bytes = build_zip(&[z(name, b"x")]);
        let (code, stdout, _) = run_unpackvet("tool.zip", &bytes, &["--json"]);
        assert_eq!(code, 0, "{name:?}: {stdout}");
        assert!(
            !stdout.contains("TOOL_CONFIG_PLANT"),
            "{name:?} must not be flagged: {stdout}"
        );
    }
    // Extract: warn-only by default, refused under --policy agent
    // with nothing written.
    let bytes = build_zip(&[z(".gitconfig", b"x"), z("a.txt", b"1")]);
    let (code, stdout, _, dir, dest) = run_extract("tool.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("TOOL_CONFIG_PLANT"), "{stdout}");
    assert!(dest.join("a.txt").exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
    let (code, stdout, _, dir, dest) =
        run_extract("tool.zip", &bytes, &["--json", "--policy", "agent"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists(), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn zip_symlink_escape_blocks() {
    // Target is read from the data region: an absolute target is
    // high and blocks at the default --fail-on high.
    let mut e = z("link", b"/etc/passwd");
    e.ext_attrs = 0o120777 << 16;
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("link.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"SYMLINK\""), "{stdout}");
    assert!(stdout.contains("\"severity\":\"high\""), "{stdout}");
}

#[test]
fn zip64_parsed() {
    let bytes = build_zip64("big.txt", 5_000_000_000, 1_000_000);
    let (code, stdout, _) = run_unpackvet("zip64.zip", &bytes, &["--json"]);
    // 膨胀 5000 倍且 >10MiB → 炸弹拦截；重点是 ZIP64 尺寸被正确读出。
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"entries\":1"), "{stdout}");
    assert!(
        stdout.contains("\"total_uncompressed\":5000000000"),
        "{stdout}"
    );
    assert!(stdout.contains("BOMB_RATIO"), "{stdout}");
}

#[test]
fn tar_normal_and_prefix() {
    let mut e = t("file.txt", b"hello tar");
    e.prefix = "deep/dir".to_string();
    let bytes = build_tar(&[e, t("other.md", b"# hi")]);
    let (code, stdout, _) = run_unpackvet("ok.tar", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"format\":\"tar\""), "{stdout}");
    assert!(stdout.contains("\"entries\":2"), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"ok\""), "{stdout}");
}

#[test]
fn tar_symlink_and_hardlink_escape() {
    let mut sym = t("escape", b"");
    sym.typeflag = b'2';
    sym.link = "../../etc/passwd".to_string();
    let mut hard = t("hard", b"");
    hard.typeflag = b'1';
    hard.link = "/etc/shadow".to_string();
    let mut ok_link = t("inside", b"");
    ok_link.typeflag = b'2';
    ok_link.link = "file.txt".to_string();
    let bytes = build_tar(&[t("file.txt", b"x"), sym, hard, ok_link]);
    let (code, stdout, _) = run_unpackvet("links.tar", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"SYMLINK\""), "{stdout}");
    assert!(stdout.contains("\"code\":\"HARDLINK\""), "{stdout}");
    assert!(stdout.contains("\"severity\":\"high\""), "{stdout}");
}

#[test]
fn tar_pax_path_traversal() {
    let pax = T {
        name: "pax_header".to_string(),
        typeflag: b'x',
        link: String::new(),
        body: pax_record("path", "../pax-evil.txt"),
        prefix: String::new(),
        mode: b"0000644\0",
    };
    let bytes = build_tar(&[pax, t("innocent.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("pax.tar", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("PATH_TRAVERSAL"), "{stdout}");
    assert!(stdout.contains("../pax-evil.txt"), "{stdout}");
    assert!(stdout.contains("\"entries\":1"), "pax 头不算条目: {stdout}");
}

#[test]
fn unsupported_formats_exit_2() {
    // 截断的 gzip：解析错误 exit 2（tar.gz 已支持，不再报不支持）。
    let (code, stdout, _) =
        run_unpackvet("x.tar.gz", &[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0], &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("\"error\""), "{stdout}");
    assert!(!stdout.contains("UNSUPPORTED_FORMAT"), "{stdout}");

    // 7z magic
    let (code, stdout, _) = run_unpackvet(
        "x.7z",
        &[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c, 0x00, 0x04],
        &["--json"],
    );
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("UNSUPPORTED_FORMAT"), "{stdout}");

    // RAR magic
    let (code, stdout, _) = run_unpackvet(
        "x.rar",
        &[0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00],
        &[],
    );
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("先别解压"), "{stdout}");
}

#[test]
fn malformed_inputs_exit_2_no_panic() {
    // 截断的 ZIP
    let good = build_zip(&[z("a.txt", b"hello world")]);
    let truncated = &good[..good.len() - 30];
    let (code, _, stderr) = run_unpackvet("bad.zip", truncated, &[]);
    assert_eq!(code, 2, "{stderr}");
    assert!(!stderr.contains("panic"), "{stderr}");

    // 随机字节
    let (code, stdout, _) =
        run_unpackvet("junk.bin", b"not an archive at all........", &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("\"error\""), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"block\""), "{stdout}");

    // 空文件
    let (code, _, _) = run_unpackvet("empty.zip", b"", &[]);
    assert_eq!(code, 2);

    // 校验和错误的 tar
    let mut tar = build_tar(&[t("a.txt", b"x")]);
    tar[10] ^= 0xFF;
    let (code, _, stderr) = run_unpackvet("bad.tar", &tar, &[]);
    assert_eq!(code, 2, "{stderr}");
    assert!(!stderr.contains("panic"), "{stderr}");
}

#[test]
fn json_escaping() {
    // 文件名含引号：JSON 必须转义，同时触发 Windows 非法字符提醒。
    let bytes = build_zip(&[z("a\"b.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("quote.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("a\\\"b.txt"), "{stdout}");
    assert!(stdout.contains("WINDOWS_RESERVED"), "{stdout}");
}

#[test]
fn cli_help_version_usage() {
    let (code, stdout, _) = run_args(&["--help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("unpackvet check"), "{stdout}");

    let (code, stdout, _) = run_args(&["--version"]);
    assert_eq!(code, 0);
    assert!(stdout.starts_with("unpackvet "), "{stdout}");

    let (code, _, _) = run_args(&[]);
    assert_eq!(code, 2);

    let (code, _, _) = run_args(&["check"]);
    assert_eq!(code, 2);

    let (code, _, _) = run_args(&["check", "/nonexistent/nope.zip"]);
    assert_eq!(code, 2);

    let (code, _, _) = run_args(&["check", "x.zip", "--max-ratio", "abc"]);
    assert_eq!(code, 2);
}

// ---------------------------------------------------------------------------
// 界面语言：--lang 显式优先 + locale 跟随（LC_ALL > LC_MESSAGES > LANG）
// ---------------------------------------------------------------------------

#[test]
fn lang_help_zh_en_any_position() {
    for args in [
        &["--lang", "zh", "--help"][..],
        &["--help", "--lang", "zh"][..],
        &["check", "--help", "--lang=zh"][..],
        &["--lang=zh-CN", "--help"][..],
    ] {
        let (code, stdout, _) = run_args_env(args, Some(&[("LANG", "en_US.UTF-8")]));
        assert_eq!(code, 0, "{args:?}: {stdout}");
        assert!(stdout.contains("用法"), "{args:?}: {stdout}");
        assert!(stdout.contains("解压前体检"), "{args:?}: {stdout}");
        assert!(stdout.contains("--lang zh|en"), "{args:?}: {stdout}");
        assert!(stdout.contains("严重"), "{args:?}: {stdout}");
        assert!(!stdout.contains("USAGE"), "{args:?}: {stdout}");
    }
    for args in [
        &["--lang", "en", "--help"][..],
        &["--help", "--lang=en"][..],
    ] {
        let (code, stdout, _) = run_args_env(args, Some(&[("LANG", "zh_CN.UTF-8")]));
        assert_eq!(code, 0, "{args:?}: {stdout}");
        assert!(stdout.contains("USAGE"), "{args:?}: {stdout}");
        assert!(
            stdout.contains("ok does not mean safe"),
            "{args:?}: {stdout}"
        );
        assert!(!stdout.contains("用法"), "{args:?}: {stdout}");
    }
    // 非法 --lang：退出码 2，错误随 locale。
    let (code, _, stderr) = run_args_env(&["--lang", "fr", "--help"], Some(&[]));
    assert_eq!(code, 2);
    assert!(stderr.contains("--lang expects zh or en"), "{stderr}");
    let (code, _, stderr) = run_args_env(&["--lang"], Some(&[("LANG", "zh_CN.UTF-8")]));
    assert_eq!(code, 2);
    assert!(stderr.contains("--lang 只接受 zh 或 en"), "{stderr}");
}

#[test]
fn lang_locale_follow_and_precedence() {
    let zh_cases: &[&[(&str, &str)]] = &[
        &[("LANG", "zh_CN.UTF-8")],
        &[("LC_MESSAGES", "zh_TW.UTF-8"), ("LANG", "en_US.UTF-8")],
        &[("LC_ALL", "zh_CN.UTF-8"), ("LANG", "en_US.UTF-8")],
        &[("LC_ALL", ""), ("LANG", "zh_CN.UTF-8")],
    ];
    for envs in zh_cases {
        let (code, stdout, _) = run_args_env(&["--help"], Some(envs));
        assert_eq!(code, 0);
        assert!(stdout.contains("用法"), "{envs:?}: {stdout}");
    }
    let en_cases: &[&[(&str, &str)]] = &[
        &[("LANG", "en_US.UTF-8")],
        &[("LC_ALL", "en_US.UTF-8"), ("LANG", "zh_CN.UTF-8")],
        &[("LANG", "C.UTF-8")],
        &[],
    ];
    for envs in en_cases {
        let (code, stdout, _) = run_args_env(&["--help"], Some(envs));
        assert_eq!(code, 0);
        assert!(stdout.contains("USAGE"), "{envs:?}: {stdout}");
        assert!(!stdout.contains("用法"), "{envs:?}: {stdout}");
    }
}

#[test]
fn lang_report_errors_and_terms_bilingual() {
    // critical（穿越）+ warn（嵌套包）同包：术语 严重/警告/修复建议。
    let bytes = build_zip(&[z("../evil.txt", b"x"), z("inner.zip", b"PK")]);
    let (code, stdout, _) = run_unpackvet_env(
        "evil.zip",
        &bytes,
        &["--lang", "zh"],
        Some(&[("LANG", "en_US.UTF-8")]),
    );
    assert_eq!(code, 1, "{stdout}");
    for needle in [
        "未通过",
        "先别解压",
        "[严重]",
        "[警告]",
        "修复建议",
        "体检报告",
    ] {
        assert!(stdout.contains(needle), "zh 缺 {needle}: {stdout}");
    }
    assert!(!stdout.contains("严重危险"), "旧术语残留: {stdout}");
    assert!(!stdout.contains("[注意]"), "旧术语残留: {stdout}");

    let (code, stdout, _) = run_unpackvet_env(
        "evil.zip",
        &bytes,
        &["--lang", "en"],
        Some(&[("LANG", "zh_CN.UTF-8")]),
    );
    assert_eq!(code, 1, "{stdout}");
    for needle in [
        "BLOCK",
        "[critical]",
        "[warn]",
        "Fix:",
        "ok does not mean safe",
    ] {
        assert!(stdout.contains(needle), "en 缺 {needle}: {stdout}");
    }
    assert!(!stdout.contains("结论"), "en 报告混入中文结论: {stdout}");

    // 通过结论：ok ≠ 安全口径双语保留。
    let bytes = build_zip(&[z("readme.txt", b"hello")]);
    let (code, stdout, _) = run_unpackvet("ok.zip", &bytes, &["--lang", "zh"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("通过体检"), "{stdout}");
    assert!(stdout.contains("ok 不等于安全"), "{stdout}");
    let (code, stdout, _) = run_unpackvet("ok.zip", &bytes, &["--lang", "en"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("PASS"), "{stdout}");
    assert!(stdout.contains("ok does not mean safe"), "{stdout}");

    // 错误双语：未知选项 / 文件打不开 / 不支持格式。
    let (code, _, stderr) = run_args_env(&["check", "x.zip", "--bogus", "--lang", "en"], Some(&[]));
    assert_eq!(code, 2);
    assert!(stderr.contains("usage error"), "{stderr}");
    assert!(stderr.contains("unknown option"), "{stderr}");
    let (code, _, stderr) = run_args(&["check", "x.zip", "--bogus"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("用法错误"), "{stderr}");

    let (code, _, stderr) = run_args_env(
        &["check", "/nonexistent/nope.zip", "--lang", "en"],
        Some(&[]),
    );
    assert_eq!(code, 2);
    assert!(stderr.contains("cannot check"), "{stderr}");
    assert!(stderr.contains("cannot open this file"), "{stderr}");

    let (code, stdout, _) = run_unpackvet_env(
        "x.rar",
        &[0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x01, 0x00],
        &["--lang", "en"],
        Some(&[]),
    );
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("unsupported format"), "{stdout}");
    assert!(stdout.contains("[high]"), "{stdout}");
}

#[test]
fn lang_json_keys_english_values_follow() {
    let bytes = build_zip(&[z("../evil.txt", b"x")]);
    for (lang, msg_needle) in [
        ("zh", "文件名里带 ../"),
        ("en", "the entry name contains ../"),
    ] {
        let (code, stdout, _) =
            run_unpackvet_env("evil.zip", &bytes, &["--json", "--lang", lang], Some(&[]));
        assert_eq!(code, 1, "{stdout}");
        // 字段名与机读值（severity/code/verdict）恒英文。
        for key in [
            "\"tool\":\"unpackvet\"",
            "\"version\":",
            "\"file\":",
            "\"format\":\"zip\"",
            "\"entries\":1",
            "\"verdict\":\"block\"",
            "\"findings\":[",
            "\"severity\":\"critical\"",
            "\"code\":\"PATH_TRAVERSAL\"",
            "\"entry\":",
            "\"message\":",
            "\"suggestion\":",
        ] {
            assert!(stdout.contains(key), "{lang} 缺 {key}: {stdout}");
        }
        assert!(stdout.contains(msg_needle), "{lang}: {stdout}");
    }
}

#[test]
fn special_files_and_setuid_blocked() {
    // TAR 字符设备 / 块设备 / FIFO。
    for (flag, label) in [(b'3', "char"), (b'4', "block"), (b'6', "fifo")] {
        let mut e = t("dev/node", b"");
        e.typeflag = flag;
        let bytes = build_tar(&[e]);
        let (code, stdout, _) = run_unpackvet("dev.tar", &bytes, &["--json"]);
        assert_eq!(code, 1, "{label}: {stdout}");
        assert!(
            stdout.contains("\"code\":\"SPECIAL_FILE\""),
            "{label}: {stdout}"
        );
    }
    // ZIP unix 模式声明 FIFO / socket。
    for mode in [0o010644u32, 0o140755] {
        let mut e = z("pipe", b"");
        e.ext_attrs = mode << 16;
        let bytes = build_zip(&[e]);
        let (code, stdout, _) = run_unpackvet("pipe.zip", &bytes, &["--json"]);
        assert_eq!(code, 1, "{mode:o}: {stdout}");
        assert!(stdout.contains("SPECIAL_FILE"), "{mode:o}: {stdout}");
    }
    // TAR setuid / ZIP setgid。
    let mut e = t("bin/helper", b"ELF");
    e.mode = b"0004755\0";
    let bytes = build_tar(&[e]);
    let (code, stdout, _) = run_unpackvet("suid.tar", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"SETUID\""), "{stdout}");

    let mut e = z("bin/helper", b"ELF");
    e.ext_attrs = 0o102755 << 16;
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("sgid.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("SETUID"), "{stdout}");

    // 普通文件不误报。
    let bytes = build_tar(&[t("bin/helper", b"ELF")]);
    let (code, stdout, _) = run_unpackvet("ok.tar", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(
        !stdout.contains("SPECIAL_FILE") && !stdout.contains("SETUID"),
        "{stdout}"
    );
}

#[test]
fn link_through_symlink_dir_blocked() {
    // 符号链接目录 + 其下文件（链接指向包内相对路径也一样危险：
    // 解压顺序/工具差异下可能写穿）。
    let mut link = t("link", b"");
    link.typeflag = b'2';
    link.link = "subdir".to_string();
    let bytes = build_tar(&[link, t("link/evil.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("through.tar", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"code\":\"LINK_THROUGH\""), "{stdout}");

    // 顺序反过来同样报。
    let mut link = t("link", b"");
    link.typeflag = b'2';
    link.link = "/tmp".to_string();
    let bytes = build_tar(&[t("link/evil.txt", b"x"), link]);
    let (code, stdout, _) = run_unpackvet("through2.tar", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("LINK_THROUGH"), "{stdout}");

    // 同前缀的兄弟目录不是写穿，不误报（只有 SYMLINK warn）。
    let mut link = t("link", b"");
    link.typeflag = b'2';
    link.link = "subdir".to_string();
    let bytes = build_tar(&[link, t("link2/ok.txt", b"x"), t("subdir/ok.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("sibling.tar", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(!stdout.contains("LINK_THROUGH"), "{stdout}");
}

/// 构造合法 gzip（stored deflate 块），ISIZE 可伪造声明值。
fn build_gzip(fname: Option<&str>, body: &[u8], claimed_isize: Option<u32>) -> Vec<u8> {
    let mut out = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];
    if let Some(name) = fname {
        out[3] = 0x08; // FNAME
        out.extend_from_slice(name.as_bytes());
        out.push(0);
    }
    // stored block: BFINAL=1, BTYPE=00 -> 首字节 0x01, LEN, NLEN
    out.push(0x01);
    out.extend_from_slice(&(body.len() as u16).to_le_bytes());
    out.extend_from_slice(&(!(body.len() as u16)).to_le_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(&crc32(body).to_le_bytes());
    out.extend_from_slice(&claimed_isize.unwrap_or(body.len() as u32).to_le_bytes());
    out
}

#[test]
fn gzip_single_file_and_tar_gz_vetted() {
    // 正常单文件 gzip：FNAME + ISIZE 体检，ok。
    let bytes = build_gzip(Some("report.txt"), b"hello gzip world", None);
    let (code, stdout, _) = run_unpackvet("report.txt.gz", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"format\":\"gzip\""), "{stdout}");
    assert!(stdout.contains("\"entries\":1"), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"ok\""), "{stdout}");

    // FNAME 穿越 / 双扩展名伪装照样拦截。
    let bytes = build_gzip(Some("../../evil.txt"), b"x", None);
    let (code, stdout, _) = run_unpackvet("evil.gz", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("PATH_TRAVERSAL"), "{stdout}");

    let bytes = build_gzip(Some("invoice.pdf.exe"), b"MZ", None);
    let (code, stdout, _) = run_unpackvet("invoice.pdf.gz", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("DOUBLE_EXTENSION"), "{stdout}");

    // 伪造 ISIZE：整流校验时对不上 -> 解析错误 exit 2，不再拿
    // 声明值当大小报 BOMB_RATIO。
    let bytes = build_gzip(Some("big.bin"), b"tiny", Some(500 * 1024 * 1024));
    let (code, stdout, _) = run_unpackvet("big.bin.gz", &bytes, &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("ISIZE"), "{stdout}");

    // 名为 .tar.gz / FNAME=.tar 但内层不是 tar：exit 2，不降级假装
    // 单文件 gzip 通过。
    let bytes = build_gzip(Some("bundle.tar"), b"tarbytes", None);
    for name in ["bundle.tar.gz", "bundle.tgz", "renamed.gz"] {
        let (code, stdout, _) = run_unpackvet(name, &bytes, &["--json"]);
        assert_eq!(code, 2, "{name}: {stdout}");
        assert!(stdout.contains("\"error\""), "{name}: {stdout}");
    }

    // 无 FNAME 且内层类型不明：warn 提醒只查了外层，不拦截。
    let bytes = build_gzip(None, b"mystery", None);
    let (code, stdout, _) = run_unpackvet("data.gz", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("GZIP_INNER_UNKNOWN"), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"warn\""), "{stdout}");

    // 无 FNAME 但文件名带扩展名：按该名字体检。
    let bytes = build_gzip(None, b"hello", None);
    let (code, stdout, _) = run_unpackvet("notes.txt.gz", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(!stdout.contains("GZIP_INNER_UNKNOWN"), "{stdout}");

    // 截断 / 保留标志位：exit 2，不 panic、不假装 ok。
    let (code, _, _) = run_unpackvet("short.gz", &[0x1f, 0x8b, 8, 0, 0], &["--json"]);
    assert_eq!(code, 2);
    let mut bytes = build_gzip(Some("a.txt"), b"x", None);
    bytes[3] |= 0x80;
    let (code, _, _) = run_unpackvet("reserved.gz", &bytes, &["--json"]);
    assert_eq!(code, 2);
}

/// Fixed-Huffman deflate bomb: one literal + repeated len-258/dist-1
/// matches. ~12.9 MiB of 'A' from ~81 KiB compressed.
fn build_gzip_bomb(matches: usize) -> Vec<u8> {
    fn rev(code: u32, len: u32) -> u32 {
        let mut r = 0u32;
        for i in 0..len {
            r |= ((code >> (len - 1 - i)) & 1) << i;
        }
        r
    }
    struct Bits {
        out: Vec<u8>,
        buf: u32,
        cnt: u32,
    }
    impl Bits {
        fn put(&mut self, v: u32, n: u32) {
            self.buf |= v << self.cnt;
            self.cnt += n;
            while self.cnt >= 8 {
                self.out.push(self.buf as u8);
                self.buf >>= 8;
                self.cnt -= 8;
            }
        }
        fn code(&mut self, code: u32, len: u32) {
            self.put(rev(code, len), len);
        }
    }
    let mut b = Bits {
        out: Vec::new(),
        buf: 0,
        cnt: 0,
    };
    b.put(1, 1); // BFINAL
    b.put(1, 2); // BTYPE=fixed
    b.code(0x30 + 65, 8); // literal 'A'
    for _ in 0..matches {
        b.code(0xC0 + 5, 8); // sym 285 = len 258
        b.code(0, 5); // dist sym 0 = dist 1
    }
    b.code(0, 7); // end of block (256)
    if b.cnt > 0 {
        b.out.push(b.buf as u8);
    }
    let total = 1 + matches * 258;
    let mut out = vec![0x1f, 0x8b, 8, 0x08, 0, 0, 0, 0, 0, 255];
    out.extend_from_slice(b"big.bin\0");
    out.extend_from_slice(&b.out);
    out.extend_from_slice(&crc32(&vec![b'A'; total]).to_le_bytes());
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out
}

#[test]
fn tar_gz_streaming_and_false_ok_guards() {
    // 真 tar.gz：条目全量体检，穿越条目照样拦截。
    let tar = build_tar(&[t("ok.txt", b"hello"), t("../evil.txt", b"x")]);
    let bytes = build_gzip(Some("bundle.tar"), &tar, None);
    let (code, stdout, _) = run_unpackvet("bundle.tar.gz", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"format\":\"tar.gz\""), "{stdout}");
    assert!(stdout.contains("\"entries\":2"), "{stdout}");
    assert!(stdout.contains("PATH_TRAVERSAL"), "{stdout}");
    assert!(stdout.contains("\"crc\":\"checked\""), "{stdout}");
    assert!(stdout.contains("\"sizes\":\"measured_stream\""), "{stdout}");

    // 干净 tar.gz（改名 .gz 也按内容识别）通过。
    let tar = build_tar(&[t("ok.txt", b"hello")]);
    let bytes = build_gzip(None, &tar, None);
    let (code, stdout, _) = run_unpackvet("renamed.gz", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"format\":\"tar.gz\""), "{stdout}");
    assert!(
        stdout.contains("\"status\":\"no_structural_findings\""),
        "{stdout}"
    );

    // 单文件 gzip 尾部 CRC 损坏：整流校验必须抓到，不能提前停流假 ok。
    let mut bytes = build_gzip(Some("report.txt"), b"hello gzip world", None);
    let n = bytes.len();
    bytes[n - 8] ^= 0xff;
    let (code, stdout, _) = run_unpackvet("report.txt.gz", &bytes, &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("CRC32"), "{stdout}");

    // 单文件 gzip 后面拼垃圾 / 第二个成员损坏：同样不能假 ok。
    let mut bytes = build_gzip(Some("report.txt"), b"hello", None);
    bytes.extend_from_slice(b"GARBAGE!");
    let (code, _, _) = run_unpackvet("report.txt.gz", &bytes, &["--json"]);
    assert_eq!(code, 2);

    // TAR 结束标记后拼第二个归档（普通 tar 与 tar.gz 都算）。
    let mut tar = build_tar(&[t("ok.txt", b"hello")]);
    tar.extend_from_slice(&build_tar(&[t("../evil.txt", b"x")]));
    let (code, stdout, _) = run_unpackvet("glued.tar", &tar, &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    let bytes = build_gzip(None, &tar, None);
    let (code, stdout, _) = run_unpackvet("glued.tar.gz", &bytes, &["--json"]);
    assert_eq!(code, 2, "{stdout}");

    // 实测膨胀比炸弹（单文件 gzip，真实解压量）。
    let bytes = build_gzip_bomb(50_000);
    let (code, stdout, _) = run_unpackvet("big.bin.gz", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BOMB_RATIO"), "{stdout}");
}

#[test]
fn fail_on_and_json_contract() {
    // warn 级发现默认 exit 0；--fail-on warn 升为 block/exit 1。
    let bytes = build_zip(&[z("setup.exe", b"MZ")]);
    let (code, stdout, _) = run_unpackvet("setup.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"fail_on\":\"high\""), "{stdout}");
    assert!(
        stdout.contains("\"status\":\"structural_findings_present\""),
        "{stdout}"
    );
    assert!(
        stdout.contains("\"coverage\":{\"structure\":\"checked\""),
        "{stdout}"
    );
    let (code, stdout, _) = run_unpackvet("setup.zip", &bytes, &["--json", "--fail-on", "warn"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"verdict\":\"block\""), "{stdout}");
    assert!(stdout.contains("\"fail_on\":\"warn\""), "{stdout}");
    // 非法 --fail-on 是用法错误 exit 2。
    let (code, _, _) = run_unpackvet("setup.zip", &bytes, &["--fail-on", "bogus"]);
    assert_eq!(code, 2);
}

#[test]
fn gzip_fhcrc_verified() {
    let base = build_gzip(None, b"hi", None);
    let mut good = base.clone();
    good[3] |= 0x02;
    let hcrc = (crc32(&good[..10]) & 0xffff) as u16;
    good.splice(10..10, hcrc.to_le_bytes());
    let (code, stdout, _) = run_unpackvet("hi.txt.gz", &good, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    let mut bad = good.clone();
    bad[10] ^= 0xff;
    let (code, stdout, _) = run_unpackvet("hi.txt.gz", &bad, &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("FHCRC"), "{stdout}");
}

#[test]
fn pax_flood_bounded() {
    // A stream of pax extension headers with distinct keys and no
    // real entry must hit the pending-pax cap, not grow unbounded.
    let mut entries = Vec::new();
    for i in 0..1100 {
        entries.push(T {
            name: "pax_header".to_string(),
            typeflag: b'x',
            link: String::new(),
            body: pax_record(&format!("k{i}"), "v"),
            prefix: String::new(),
            mode: b"0000644\0",
        });
    }
    entries.push(t("ok.txt", b"x"));
    let bytes = build_tar(&entries);
    let (code, stdout, _) = run_unpackvet("paxflood.tar", &bytes, &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("pax"), "{stdout}");
}

#[test]
fn bomb_ratio_early_stop_coverage_honest() {
    // Ratio proven over the limit mid-stream: stop early, block, and
    // coverage must not claim CRC was checked.
    let bytes = build_gzip_bomb(200_000);
    let (code, stdout, _) = run_unpackvet("big.bin.gz", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BOMB_RATIO"), "{stdout}");
    assert!(stdout.contains("\"crc\":\"not_checked\""), "{stdout}");
    assert!(
        stdout.contains("\"sizes\":\"measured_partial\""),
        "{stdout}"
    );
}

#[test]
fn human_report_tar_gz_label_and_error_sanitized() {
    let tar = build_tar(&[t("ok.txt", b"hello")]);
    let bytes = build_gzip(None, &tar, None);
    let (code, stdout, _) = run_unpackvet("bundle.tar.gz", &bytes, &[]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("TAR.GZ"), "{stdout}");
    assert!(stdout.contains("不解压落盘"), "{stdout}");
    // Unknown command carrying ESC: stderr must not emit raw ESC.
    let (code, _, stderr) = run_args(&["evil\u{1b}[31mcmd"]);
    assert_eq!(code, 2);
    assert!(!stderr.contains('\u{1b}'), "raw ESC leaked: {stderr:?}");
    // Unsupported format: status is not_checked, never a pass shape.
    let (code, stdout, _) = run_unpackvet("x.7z", b"7z\xbc\xaf\x27\x1c....", &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("\"status\":\"not_checked\""), "{stdout}");
}

#[test]
fn policy_presets_and_sarif() {
    // windows: WINDOWS_RESERVED warn -> high, blocks at default high.
    let bytes = build_zip(&[z("con.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("w.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"policy\":\"default\""), "{stdout}");
    let (code, stdout, _) = run_unpackvet("w.zip", &bytes, &["--json", "--policy", "windows"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"policy\":\"windows\""), "{stdout}");
    assert!(stdout.contains("\"severity\":\"high\""), "{stdout}");
    // linux: same finding demoted to info, no warn verdict.
    let (code, stdout, _) = run_unpackvet("w.zip", &bytes, &["--json", "--policy=linux"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"severity\":\"info\""), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"ok\""), "{stdout}");
    // strict-ci: warn threshold blocks an executable warning;
    // explicit --fail-on overrides the preset back.
    let bytes = build_zip(&[z("setup.exe", b"MZ")]);
    let (code, stdout, _) = run_unpackvet("s.zip", &bytes, &["--json", "--policy", "strict-ci"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"fail_on\":\"warn\""), "{stdout}");
    let (code, _, _) = run_unpackvet(
        "s.zip",
        &bytes,
        &["--json", "--policy", "strict-ci", "--fail-on", "critical"],
    );
    assert_eq!(code, 0);
    // agent: nested archive escalated to high.
    let bytes = build_zip(&[z("inner.zip", b"PK")]);
    let (code, stdout, _) = run_unpackvet("n.zip", &bytes, &["--json", "--policy", "agent"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("NESTED_ARCHIVE"), "{stdout}");
    // Bad policy is a usage error.
    let (code, _, _) = run_unpackvet("n.zip", &bytes, &["--policy", "bogus"]);
    assert_eq!(code, 2);
    // SARIF: version, rules, result level/ruleId, properties.
    let bytes = build_zip(&[z("../evil.txt", b"x")]);
    let (code, stdout, _) = run_unpackvet("e.zip", &bytes, &["--sarif"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"version\":\"2.1.0\""), "{stdout}");
    assert!(stdout.contains("\"ruleId\":\"PATH_TRAVERSAL\""), "{stdout}");
    assert!(stdout.contains("\"level\":\"error\""), "{stdout}");
    assert!(stdout.contains("\"partialFingerprints\""), "{stdout}");
    assert!(stdout.contains("\"policy\":\"default\""), "{stdout}");
    // --format sarif equivalent; --json+--sarif conflict is usage error.
    let (code, stdout, _) = run_unpackvet("e.zip", &bytes, &["--format=sarif"]);
    assert_eq!(code, 1, "{stdout}");
    let (code, _, _) = run_unpackvet("e.zip", &bytes, &["--json", "--sarif"]);
    assert_eq!(code, 2);
    // Parse error in SARIF mode: failed invocation, not a pass.
    let (code, stdout, _) = run_unpackvet("bad.zip", b"not a zip at all", &["--sarif"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("\"executionSuccessful\":false"), "{stdout}");
    assert!(stdout.contains("\"status\":\"not_checked\""), "{stdout}");
}

// ---------------------------------------------------------------------------
// extract（受控安全解压）+ 嵌套递归体检
// ---------------------------------------------------------------------------

fn test_dir() -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("unpackvet-extract-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write archive into a fresh dir, run `extract <archive> --to <dir>/out
/// <extra...>`. Returns (code, stdout, stderr, base_dir, dest).
fn run_extract(
    file_name: &str,
    bytes: &[u8],
    extra_args: &[&str],
) -> (i32, String, String, PathBuf, PathBuf) {
    let dir = test_dir();
    let archive = dir.join(file_name);
    fs::write(&archive, bytes).unwrap();
    let dest = dir.join("out");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpackvet"));
    apply_locale(&mut cmd, None);
    let out = cmd
        .arg("extract")
        .arg(&archive)
        .arg("--to")
        .arg(&dest)
        .args(extra_args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
        dir,
        dest,
    )
}

/// Raw deflate stream made of stored blocks (valid method-8 data).
fn deflate_stored(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunks: Vec<&[u8]> = data.chunks(65535).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    for (i, chunk) in chunks.iter().enumerate() {
        out.push(if i + 1 == chunks.len() { 1 } else { 0 });
        out.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        out.extend_from_slice(&(!(chunk.len() as u16)).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

fn z_deflate(name: &str, body: &[u8]) -> Z {
    let comp = deflate_stored(body);
    let mut e = z(name, &comp);
    e.method = 8;
    e.claimed = Some((comp.len() as u64, body.len() as u64));
    e.crc_data = Some(body.to_vec());
    e
}

#[test]
fn extract_zip_stored_and_deflate_strict() {
    let body = b"hello deflate world ".repeat(50);
    let bytes = build_zip(&[
        z("a/", b""),
        z("a/b.txt", b"stored body"),
        z_deflate("c.txt", &body),
    ]);
    let (code, stdout, _, dir, dest) =
        run_extract("good.zip", &bytes, &["--policy", "strict", "--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"status\":\"extracted\""), "{stdout}");
    assert!(stdout.contains("\"archive_sha256\":\""), "{stdout}");
    assert!(stdout.contains("\"files_extracted\":2"), "{stdout}");
    assert_eq!(fs::read(dest.join("a/b.txt")).unwrap(), b"stored body");
    assert_eq!(fs::read(dest.join("c.txt")).unwrap(), body);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extract_refuses_dangerous_entries_nothing_written() {
    // ZIP traversal / absolute.
    for (name, bytes) in [
        (
            "evil.zip",
            build_zip(&[z("../evil.txt", b"x"), z("ok.txt", b"ok")]),
        ),
        ("abs.zip", build_zip(&[z("/etc/evil", b"x")])),
        ("win.zip", build_zip(&[z("..\\evil.txt", b"x")])),
    ] {
        let (code, stdout, _, dir, dest) = run_extract(name, &bytes, &[]);
        assert_eq!(code, 1, "{name}: {stdout}");
        assert!(
            !dest.exists(),
            "{name}: dest must not be created on refusal"
        );
        let _ = fs::remove_dir_all(&dir);
    }
    // TAR symlink / hardlink / FIFO / device / setuid.
    let mut link = t("link", b"");
    link.typeflag = b'2';
    link.link = "/etc".into();
    let mut hard = t("hard", b"");
    hard.typeflag = b'1';
    hard.link = "/etc/passwd".into();
    let mut fifo = t("pipe", b"");
    fifo.typeflag = b'6';
    let mut dev = t("devnode", b"");
    dev.typeflag = b'3';
    let mut suid = t("helper", b"ELF");
    suid.mode = b"0004755\0";
    for (label, entry) in [
        ("symlink", link),
        ("hardlink", hard),
        ("fifo", fifo),
        ("device", dev),
        ("setuid", suid),
    ] {
        let bytes = build_tar(&[t("ok.txt", b"ok"), entry]);
        let (code, stdout, _, dir, dest) = run_extract("x.tar", &bytes, &[]);
        assert_eq!(code, 1, "{label}: {stdout}");
        assert!(!dest.exists(), "{label}: nothing may be written");
        let _ = fs::remove_dir_all(&dir);
    }
    // ZIP symlink (unix mode) even though check only warns.
    let mut e = z("link", b"/etc");
    e.ext_attrs = 0o120777 << 16;
    let bytes = build_zip(&[e]);
    let (code, stdout, _, dir, dest) = run_extract("link.zip", &bytes, &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extract_limits_and_strict_policy() {
    let bytes = build_zip(&[z("a.txt", b"12345"), z("b.txt", b"67890")]);
    for extra in [
        &["--max-files", "1"][..],
        &["--max-total-size", "9"][..],
        &["--max-file-size", "4"][..],
        &["--max-total-size", "1KiB", "--max-files", "1"][..],
    ] {
        let (code, stdout, _, dir, dest) = run_extract("lim.zip", &bytes, extra);
        assert_eq!(code, 1, "{extra:?}: {stdout}");
        assert!(!dest.exists(), "{extra:?}");
        let _ = fs::remove_dir_all(&dir);
    }
    // Depth limit.
    let bytes = build_zip(&[z("a/b/c.txt", b"x")]);
    let (code, stdout, _, dir, _) = run_extract("deep.zip", &bytes, &["--max-depth", "2"]);
    assert_eq!(code, 1, "{stdout}");
    let _ = fs::remove_dir_all(&dir);
    let (code, stdout, _, dir, dest) = run_extract("deep.zip", &bytes, &["--max-depth", "3"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(dest.join("a/b/c.txt").exists());
    let _ = fs::remove_dir_all(&dir);

    // strict: executable warning blocks; default allows.
    let mut exe = z("run.sh", b"#!/bin/sh\n");
    exe.ext_attrs = 0o100755 << 16;
    let bytes = build_zip(&[exe]);
    let (code, stdout, _, dir, dest) = run_extract("exe.zip", &bytes, &["--policy", "strict"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists());
    let _ = fs::remove_dir_all(&dir);
    let (code, stdout, _, dir, dest) = run_extract("exe.zip", &bytes, &[]);
    assert_eq!(code, 0, "{stdout}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dest.join("run.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755, "default preserves exec bit");
    }
    let _ = fs::remove_dir_all(&dir);
    // strict with gate overridden: exec bits stripped.
    let (code, stdout, _, dir, dest) = run_extract(
        "exe.zip",
        &bytes,
        &["--policy", "strict", "--fail-on", "critical"],
    );
    assert_eq!(code, 0, "{stdout}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dest.join("run.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0, "strict strips exec bits");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extract_no_overwrite_overwrite_and_symlinks() {
    let bytes = build_zip(&[z("a.txt", b"new"), z("sub/b.txt", b"b")]);
    let dir = test_dir();
    let archive = dir.join("a.zip");
    fs::write(&archive, &bytes).unwrap();
    let dest = dir.join("out");
    fs::create_dir_all(&dest).unwrap();
    fs::write(dest.join("a.txt"), b"old").unwrap();
    let run = |extra: &[&str]| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpackvet"));
        apply_locale(&mut cmd, None);
        let out = cmd
            .arg("extract")
            .arg(&archive)
            .arg("--to")
            .arg(&dest)
            .args(extra)
            .output()
            .unwrap();
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
        )
    };
    // Existing file: refused, untouched, sibling not written either.
    let (code, stdout) = run(&[]);
    assert_eq!(code, 1, "{stdout}");
    assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"old");
    assert!(!dest.join("sub/b.txt").exists());
    // --overwrite replaces.
    let (code, stdout) = run(&["--overwrite"]);
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(fs::read(dest.join("a.txt")).unwrap(), b"new");
    assert_eq!(fs::read(dest.join("sub/b.txt")).unwrap(), b"b");
    let _ = fs::remove_dir_all(&dir);

    #[cfg(unix)]
    {
        // Symlinked target refused even with --overwrite.
        let dir = test_dir();
        let archive = dir.join("a.zip");
        fs::write(&archive, build_zip(&[z("a.txt", b"new")])).unwrap();
        let dest = dir.join("out");
        fs::create_dir_all(&dest).unwrap();
        let victim = dir.join("victim.txt");
        fs::write(&victim, b"victim").unwrap();
        std::os::unix::fs::symlink(&victim, dest.join("a.txt")).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpackvet"));
        apply_locale(&mut cmd, None);
        let out = cmd
            .arg("extract")
            .arg(&archive)
            .arg("--to")
            .arg(&dest)
            .arg("--overwrite")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert_eq!(fs::read(&victim).unwrap(), b"victim");
        // Symlinked parent directory refused.
        let dest2 = dir.join("out2");
        fs::create_dir_all(&dest2).unwrap();
        std::os::unix::fs::symlink(&dir, dest2.join("sub")).unwrap();
        fs::write(&archive, build_zip(&[z("sub/evil.txt", b"x")])).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpackvet"));
        apply_locale(&mut cmd, None);
        let out = cmd
            .arg("extract")
            .arg(&archive)
            .arg("--to")
            .arg(&dest2)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(!dir.join("evil.txt").exists());
        // Destination itself a symlink refused.
        let dest3 = dir.join("out3");
        std::os::unix::fs::symlink(&dest, &dest3).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpackvet"));
        apply_locale(&mut cmd, None);
        let out = cmd
            .arg("extract")
            .arg(&archive)
            .arg("--to")
            .arg(&dest3)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn extract_crc_mismatch_and_lying_size_cleanup() {
    // Good file first, then a stored entry whose bytes are flipped:
    // CRC verification must fail and the good file must be cleaned up.
    let mut bytes = build_zip(&[z("good.txt", b"good"), z("bad.txt", b"BADPAYLOAD")]);
    let pos = bytes.windows(10).position(|w| w == b"BADPAYLOAD").unwrap();
    bytes[pos] ^= 0xFF;
    let (code, stdout, _, dir, dest) = run_extract("crc.zip", &bytes, &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("\"status\":\"failed\""), "{stdout}");
    assert!(stdout.contains("CRC32"), "{stdout}");
    assert!(
        !dest.join("good.txt").exists(),
        "cleanup must remove good.txt"
    );
    assert!(!dest.join("bad.txt").exists());
    // No temp files left behind; the destination we created is
    // removed again by cleanup.
    if dest.exists() {
        let leftovers: Vec<_> = fs::read_dir(&dest).unwrap().collect();
        assert!(leftovers.is_empty(), "dest must be empty after cleanup");
    }
    let _ = fs::remove_dir_all(&dir);

    // Lying declared size: deflate body is 1000 bytes, header claims 10.
    let body = vec![b'A'; 1000];
    let comp = deflate_stored(&body);
    let mut e = z("lie.txt", &comp);
    e.method = 8;
    e.claimed = Some((comp.len() as u64, 10));
    e.crc_data = Some(body);
    let bytes = build_zip(&[e]);
    let (code, stdout, _, dir, dest) = run_extract("lie.zip", &bytes, &[]);
    assert_eq!(code, 2, "{stdout}");
    assert!(!dest.join("lie.txt").exists());
    let _ = fs::remove_dir_all(&dir);
    // Same lie against a total-size limit: actual bytes enforced.
    let (code, stdout, _, dir, dest) = run_extract("lie.zip", &bytes, &["--max-total-size", "100"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(!dest.join("lie.txt").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extract_tar_targz_gzip() {
    let tar = build_tar(&[t("dir/", b""), t("dir/a.txt", b"tar body")]);
    let (code, stdout, _, dir, dest) = run_extract("a.tar", &tar, &[]);
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(fs::read(dest.join("dir/a.txt")).unwrap(), b"tar body");
    let _ = fs::remove_dir_all(&dir);

    let targz = build_gzip(Some("a.tar"), &tar, None);
    let (code, stdout, _, dir, dest) = run_extract("a.tar.gz", &targz, &["--policy", "strict"]);
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(fs::read(dest.join("dir/a.txt")).unwrap(), b"tar body");
    let _ = fs::remove_dir_all(&dir);

    let gz = build_gzip(Some("note.txt"), b"note body", None);
    let (code, stdout, _, dir, dest) = run_extract("note.txt.gz", &gz, &[]);
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(fs::read(dest.join("note.txt")).unwrap(), b"note body");
    let _ = fs::remove_dir_all(&dir);

    // Gzip whose inner name traverses: refused.
    let gz = build_gzip(Some("../evil.txt"), b"x", None);
    let (code, stdout, _, dir, dest) = run_extract("evil.gz", &gz, &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extract_duplicates_case_reserved_and_self_overwrite() {
    let bytes = build_zip(&[z("dup.txt", b"1"), z("dup.txt", b"2")]);
    let (code, stdout, _, dir, dest) = run_extract("dup.zip", &bytes, &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists());
    let _ = fs::remove_dir_all(&dir);

    let bytes = build_zip(&[z("Readme.txt", b"a"), z("README.txt", b"b")]);
    let (code, stdout, _, dir, _) = run_extract("case.zip", &bytes, &[]);
    assert_eq!(code, 1, "{stdout}");
    let _ = fs::remove_dir_all(&dir);
    let (code, stdout, _, dir, dest) = run_extract("case.zip", &bytes, &["--policy", "linux"]);
    // linux policy permits case variants; only a case-sensitive
    // filesystem can actually hold both (macOS/Windows defaults
    // cannot, and extract must fail cleanly there instead).
    #[cfg(target_os = "linux")]
    {
        assert_eq!(code, 0, "{stdout}");
        assert!(dest.join("Readme.txt").exists() && dest.join("README.txt").exists());
    }
    #[cfg(not(target_os = "linux"))]
    {
        assert!(code == 1 || code == 2, "{code} {stdout}");
        assert!(!dest.exists(), "{stdout}");
    }
    let _ = fs::remove_dir_all(&dir);

    let bytes = build_zip(&[z("CON.txt", b"x")]);
    let (code, stdout, _, dir, _) = run_extract("con.zip", &bytes, &["--policy", "strict"]);
    assert_eq!(code, 1, "{stdout}");
    let _ = fs::remove_dir_all(&dir);
    let (code, stdout, _, dir, dest) = run_extract("con.zip", &bytes, &[]);
    // Default policy allows CON.txt except on Windows itself, where
    // reserved names are always refused.
    #[cfg(not(windows))]
    {
        assert_eq!(code, 0, "{stdout}");
        assert!(dest.join("CON.txt").exists());
    }
    #[cfg(windows)]
    {
        assert_eq!(code, 1, "{stdout}");
        assert!(!dest.exists());
    }
    let _ = fs::remove_dir_all(&dir);

    // Entry that would overwrite the archive itself.
    let dir = test_dir();
    let archive = dir.join("payload.zip");
    let bytes = build_zip(&[z("payload.zip", b"imposter")]);
    fs::write(&archive, &bytes).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_unpackvet"));
    apply_locale(&mut cmd, None);
    let out = cmd
        .arg("extract")
        .arg(&archive)
        .arg("--to")
        .arg(&dir)
        .arg("--overwrite")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert_eq!(fs::read(&archive).unwrap(), bytes, "archive untouched");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extract_usage_errors_and_help() {
    let (code, _, stderr) = run_args(&["extract", "x.zip"]);
    assert_eq!(code, 2);
    assert!(stderr.contains("--to"), "{stderr}");
    let (code, _, _) = run_args(&["extract", "x.zip", "--to", "out", "--sarif"]);
    assert_eq!(code, 2);
    let (code, _, _) = run_args(&["extract", "x.zip", "--to", "out", "--bogus"]);
    assert_eq!(code, 2);
    let (code, stdout, _) = run_args(&["--help"]);
    assert_eq!(code, 0);
    assert!(stdout.contains("unpackvet extract"), "{stdout}");
    assert!(stdout.contains("--policy strict"), "{stdout}");
    assert!(stdout.contains("--no-nested"), "{stdout}");
}

#[test]
fn nested_check_recursive_clean_and_evil() {
    let inner_evil = build_zip(&[z("../evil.txt", b"x")]);
    let outer = build_zip(&[z("inner.zip", &inner_evil), z("ok.txt", b"ok")]);
    let (code, stdout, _) = run_unpackvet("outer.zip", &outer, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("inner.zip!../evil.txt"), "{stdout}");
    assert!(
        stdout.contains("\"nested_archives\":\"checked\""),
        "{stdout}"
    );
    assert!(
        stdout.contains("\"nested\":{\"checked\":1,\"unchecked\":0}"),
        "{stdout}"
    );

    let inner_clean = build_zip(&[z("fine.txt", b"fine")]);
    let outer = build_zip(&[z("inner.zip", &inner_clean)]);
    let (code, stdout, _) = run_unpackvet("outer.zip", &outer, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"verdict\":\"ok\""), "{stdout}");
    assert!(stdout.contains("\"severity\":\"info\""), "{stdout}");
    assert!(
        stdout.contains("\"nested_archives\":\"checked\""),
        "{stdout}"
    );
    // agent policy: checked-clean nested no longer blocks.
    let (code, stdout, _) = run_unpackvet("outer.zip", &outer, &["--json", "--policy", "agent"]);
    assert_eq!(code, 0, "{stdout}");
    // --no-nested: old behaviour, warn + not_checked.
    let (code, stdout, _) = run_unpackvet("outer.zip", &outer, &["--json", "--no-nested"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"verdict\":\"warn\""), "{stdout}");
    assert!(
        stdout.contains("\"nested_archives\":\"not_checked\""),
        "{stdout}"
    );
    // Unreadable inner stays warn; agent escalates to block.
    let outer = build_zip(&[z("inner.zip", b"PK")]);
    let (code, stdout, _) = run_unpackvet("outer.zip", &outer, &["--json", "--policy", "agent"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(
        stdout.contains("\"nested_archives\":\"partial\""),
        "{stdout}"
    );
}

#[test]
fn nested_depth_and_count_limits() {
    // Four levels of wrapping; depth limit 1 leaves deeper unchecked.
    let mut cur = build_zip(&[z("leaf.txt", b"leaf")]);
    for _ in 0..4 {
        cur = build_zip(&[z("inner.zip", &cur)]);
    }
    let (code, stdout, _) = run_unpackvet("deep.zip", &cur, &["--json", "--nested-depth", "1"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("NESTED_LIMIT"), "{stdout}");
    assert!(
        stdout.contains("\"nested_archives\":\"partial\""),
        "{stdout}"
    );
    // Default depth 3 also stops before the leaf level.
    let (code, stdout, _) = run_unpackvet("deep.zip", &cur, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("NESTED_LIMIT"), "{stdout}");
    // Depth 10 reaches the bottom: fully checked.
    let (code, stdout, _) = run_unpackvet("deep.zip", &cur, &["--json", "--nested-depth", "10"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(!stdout.contains("NESTED_LIMIT"), "{stdout}");
    assert!(
        stdout.contains("\"nested_archives\":\"checked\""),
        "{stdout}"
    );

    // Count budget: 130 tiny inner archives, cap is 128.
    let inner = build_zip(&[z("fine.txt", b"fine")]);
    let entries: Vec<Z> = (0..130)
        .map(|i| z(&format!("inner{i:03}.zip"), &inner))
        .collect();
    let outer = build_zip(&entries);
    let (code, stdout, _) = run_unpackvet("many.zip", &outer, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("NESTED_LIMIT"), "{stdout}");
    assert!(stdout.contains("\"unchecked\":2"), "{stdout}");
}

#[test]
fn nested_in_targz_gzip_and_tar() {
    let inner_evil = build_zip(&[z("../evil.txt", b"x")]);
    // tar.gz containing inner.zip
    let tar = build_tar(&[t("inner.zip", &inner_evil), t("ok.txt", b"ok")]);
    let targz = build_gzip(Some("a.tar"), &tar, None);
    let (code, stdout, _) = run_unpackvet("a.tar.gz", &targz, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("inner.zip!../evil.txt"), "{stdout}");
    // Plain tar containing inner.zip
    let (code, stdout, _) = run_unpackvet("a.tar", &tar, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("inner.zip!../evil.txt"), "{stdout}");
    // Single-file gzip wrapping a zip (by FNAME)
    let gz = build_gzip(Some("payload.zip"), &inner_evil, None);
    let (code, stdout, _) = run_unpackvet("payload.zip.gz", &gz, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("payload.zip!../evil.txt"), "{stdout}");
    // Single-file gzip with no telling name: inner zip sniffed by magic.
    let gz = build_gzip(None, &inner_evil, None);
    let (code, stdout, _) = run_unpackvet("data.gz", &gz, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("data!../evil.txt"), "{stdout}");
    assert!(!stdout.contains("GZIP_INNER_UNKNOWN"), "{stdout}");
    // ZIP containing a tar with traversal
    let inner_tar = build_tar(&[t("../evil.txt", b"x")]);
    let outer = build_zip(&[z("inner.tar", &inner_tar)]);
    let (code, stdout, _) = run_unpackvet("outer.zip", &outer, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("inner.tar!../evil.txt"), "{stdout}");
}

#[test]
fn nested_crc_mismatch_blocks() {
    let inner = build_zip(&[z("fine.txt", b"fine")]);
    let mut outer = build_zip(&[z("inner.zip", &inner)]);
    // Flip a byte inside the stored inner.zip payload: the outer
    // entry CRC no longer matches its content.
    let pos = outer
        .windows(inner.len())
        .position(|w| w == inner.as_slice())
        .unwrap();
    outer[pos + 40] ^= 0xFF;
    let (code, stdout, _) = run_unpackvet("outer.zip", &outer, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("CRC_MISMATCH"), "{stdout}");
}

#[test]
fn extract_nested_gate() {
    let inner_evil = build_zip(&[z("../evil.txt", b"x")]);
    let outer = build_zip(&[z("inner.zip", &inner_evil), z("ok.txt", b"ok")]);
    // Default: inner evil blocks extracting the outer archive.
    let (code, stdout, _, dir, dest) = run_extract("outer.zip", &outer, &[]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists());
    let _ = fs::remove_dir_all(&dir);
    // --no-nested: outer extraction proceeds (inner.zip is just a file).
    let (code, stdout, _, dir, dest) = run_extract("outer.zip", &outer, &["--no-nested"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(dest.join("inner.zip").exists());
    assert!(dest.join("ok.txt").exists());
    let _ = fs::remove_dir_all(&dir);
    // strict + --no-nested: unchecked nested warning blocks.
    let (code, stdout, _, dir, dest) =
        run_extract("outer.zip", &outer, &["--no-nested", "--policy", "strict"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists());
    let _ = fs::remove_dir_all(&dir);
    // Clean nested under strict: checked, allowed.
    let inner_clean = build_zip(&[z("fine.txt", b"fine")]);
    let outer = build_zip(&[z("inner.zip", &inner_clean)]);
    let (code, stdout, _, dir, dest) = run_extract("outer.zip", &outer, &["--policy", "strict"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(dest.join("inner.zip").exists());
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// ZIP symlink target resolution / --verify-data / resource budget
// ---------------------------------------------------------------------------

fn zip_symlink(name: &str, target: &[u8]) -> Z {
    let mut e = z(name, target);
    e.ext_attrs = 0o120777 << 16;
    e
}

#[test]
fn zip_symlink_internal_warns_escape_variants_block() {
    // dir/link -> ../file.txt resolves inside the archive: warn only.
    let bytes = build_zip(&[z("file.txt", b"x"), zip_symlink("dir/link", b"../file.txt")]);
    let (code, stdout, _) = run_unpackvet("in.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"code\":\"SYMLINK\""), "{stdout}");
    assert!(!stdout.contains("\"severity\":\"high\""), "{stdout}");
    // Root link dipping out and back in still escapes.
    let bytes = build_zip(&[zip_symlink("link", b"../x/../y")]);
    let (code, stdout, _) = run_unpackvet("dip.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    // Windows drive target escapes.
    let bytes = build_zip(&[zip_symlink("link", b"C:\\Windows\\evil")]);
    let (code, _, _) = run_unpackvet("win.zip", &bytes, &["--json"]);
    assert_eq!(code, 1);
    // Deflate-compressed symlink target is really read.
    let mut e = zip_symlink("link", b"placeholder");
    e.method = 8;
    e.data = deflate_stored(b"../../etc/passwd");
    e.crc_data = Some(b"../../etc/passwd".to_vec());
    e.claimed = Some((e.data.len() as u64, 16));
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("defl.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("../../etc/passwd"), "{stdout}");
}

#[test]
fn zip_symlink_unverifiable_is_high() {
    // Encrypted symlink: target cannot be read -> high, blocks.
    let mut e = zip_symlink("link", b"file.txt");
    e.flags = 0x0801;
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("enc.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("SYMLINK_UNVERIFIED"), "{stdout}");
    // Unsupported compression method.
    let mut e = zip_symlink("link", b"file.txt");
    e.method = 9;
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("m9.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("SYMLINK_UNVERIFIED"), "{stdout}");
    // Corrupt target data (CRC does not match the body).
    let mut e = zip_symlink("link", b"file.txt");
    e.crc_data = Some(b"other.txt".to_vec());
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("badcrc.zip", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("SYMLINK_UNVERIFIED"), "{stdout}");
    // Empty TAR linkname is likewise unverifiable.
    let mut sym = t("link", b"");
    sym.typeflag = b'2';
    sym.link = String::new();
    let bytes = build_tar(&[sym]);
    let (code, stdout, _) = run_unpackvet("empty.tar", &bytes, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("SYMLINK_UNVERIFIED"), "{stdout}");
}

#[test]
fn verify_data_zip_ok_crc_size_and_local_header() {
    let bytes = build_zip(&[z("a.txt", b"hello"), z("b.txt", b"world!")]);
    // Default mode: declared only, verify_data null.
    let (code, stdout, _) = run_unpackvet("ok.zip", &bytes, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"verify_data\":null"), "{stdout}");
    assert!(stdout.contains("\"crc\":\"not_checked\""), "{stdout}");
    // Deep mode: CRC checked, real bytes recorded.
    let (code, stdout, _) = run_unpackvet("ok.zip", &bytes, &["--json", "--verify-data"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"crc\":\"checked\""), "{stdout}");
    assert!(stdout.contains("\"sizes\":\"measured\""), "{stdout}");
    assert!(stdout.contains("\"entries_verified\":2"), "{stdout}");
    assert!(stdout.contains("\"decompressed_bytes\":11"), "{stdout}");
    // Tampered stored body: default passes (declared only), deep
    // mode catches the CRC mismatch.
    let mut bad = bytes.clone();
    let pos = bad.windows(5).position(|w| w == b"hello").unwrap();
    bad[pos] = b'H';
    let (code, _, _) = run_unpackvet("bad.zip", &bad, &["--json"]);
    assert_eq!(code, 0);
    let (code, stdout, _) = run_unpackvet("bad.zip", &bad, &["--json", "--verify-data"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("CRC_MISMATCH"), "{stdout}");
    assert!(stdout.contains("\"crc\":\"partial\""), "{stdout}");
    // Declared size lie (stored body longer than declared).
    let mut e = z("a.txt", b"hello");
    e.claimed = Some((5, 3));
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("lie.zip", &bytes, &["--json", "--verify-data"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("SIZE_MISMATCH"), "{stdout}");
    // Local-header name differs from central directory.
    let mut bad = build_zip(&[z("a.txt", b"hello")]);
    bad[30] = b'z'; // first byte of local-header name
    let (code, stdout, _) = run_unpackvet("lh.zip", &bad, &["--json", "--verify-data"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("LOCAL_HEADER_MISMATCH"), "{stdout}");
    // Deflate entry verifies; corrupt deflate is DATA_CORRUPT.
    let mut e = z("a.txt", b"placeholder");
    e.method = 8;
    e.data = deflate_stored(b"hello deflate");
    e.crc_data = Some(b"hello deflate".to_vec());
    e.claimed = Some((e.data.len() as u64, 13));
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet("defl.zip", &bytes, &["--json", "--verify-data"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"decompressed_bytes\":13"), "{stdout}");
}

#[test]
fn verify_data_tar_and_targz_stats() {
    let bytes = build_tar(&[t("a.txt", b"hello")]);
    let (code, stdout, _) = run_unpackvet("ok.tar", &bytes, &["--json", "--verify-data"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"mode\":\"deep\""), "{stdout}");
    assert!(stdout.contains("\"sizes\":\"measured\""), "{stdout}");
    assert!(stdout.contains("\"crc\":\"not_applicable\""), "{stdout}");
}

#[test]
fn budget_limits_block_with_finding() {
    let bytes = build_zip(&[z("a/b/c/d.txt", b"x"), z("e.txt", b"y")]);
    // Depth budget.
    let (code, stdout, _) = run_unpackvet("d.zip", &bytes, &["--json", "--max-depth", "2"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BUDGET_EXCEEDED"), "{stdout}");
    // Entry-count budget.
    let (code, stdout, _) = run_unpackvet("d.zip", &bytes, &["--json", "--max-entries=1"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BUDGET_EXCEEDED"), "{stdout}");
    // Input-size budget: not read, not a pass.
    let (code, stdout, _) = run_unpackvet("d.zip", &bytes, &["--json", "--max-input-size", "10"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BUDGET_EXCEEDED"), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"block\""), "{stdout}");
    // Link-count budget.
    let bytes = build_zip(&[zip_symlink("l1", b"a"), zip_symlink("l2", b"b")]);
    let (code, stdout, _) = run_unpackvet("l.zip", &bytes, &["--json", "--max-links", "1"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BUDGET_EXCEEDED"), "{stdout}");
    // Findings budget: many warnings, cap keeps the report bounded
    // and blocks instead of silently dropping.
    let entries: Vec<Z> = (0..50).map(|i| z(&format!("f{i}.exe"), b"x")).collect();
    let bytes = build_zip(&entries);
    let (code, stdout, _) = run_unpackvet("many.zip", &bytes, &["--json", "--max-findings", "5"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BUDGET_EXCEEDED"), "{stdout}");
    assert_eq!(stdout.matches("\"code\":").count(), 5, "{stdout}");
    // Report-size budget: rendered JSON fits the cap and blocks.
    let (code, stdout, _) =
        run_unpackvet("many.zip", &bytes, &["--json", "--max-report-size", "2048"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.len() <= 2048 + 1, "{} bytes", stdout.len());
    assert!(stdout.contains("BUDGET_EXCEEDED"), "{stdout}");
    // Verify-output budget stops deep verification and blocks.
    let bytes = build_zip(&[z("big.txt", &vec![b'x'; 100_000])]);
    let (code, stdout, _) = run_unpackvet(
        "big.zip",
        &bytes,
        &["--json", "--verify-data", "--max-verify-output", "1024"],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BUDGET_EXCEEDED"), "{stdout}");
    assert!(stdout.contains("\"entries_unverified\":1"), "{stdout}");
    // Time budget: 1 ms against deep verification of a larger entry.
    let mut e = z("big.txt", b"placeholder");
    e.method = 8;
    let body = vec![b'y'; 2_000_000];
    e.data = deflate_stored(&body);
    e.crc_data = Some(body);
    e.claimed = Some((e.data.len() as u64, 2_000_000));
    let bytes = build_zip(&[e]);
    let (code, stdout, _) = run_unpackvet(
        "slow.zip",
        &bytes,
        &["--json", "--verify-data", "--time-limit-ms", "1"],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BUDGET_EXCEEDED"), "{stdout}");
}

// ---------------------------------------------------------------------------
// bzip2 / tar.bz2（样本由 Python bz2/tarfile 独立编码器生成后内嵌）
// ---------------------------------------------------------------------------

const NORMAL_TAR_BZ2: &[u8] = &[
    66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 141, 103, 205, 183, 0, 0, 181, 91, 160, 206, 144, 64,
    1, 255, 128, 16, 128, 102, 101, 158, 192, 32, 0, 40, 8, 32, 0, 149, 4, 168, 76, 154, 3, 64, 50,
    0, 0, 34, 149, 52, 105, 233, 13, 52, 6, 131, 76, 141, 30, 83, 35, 97, 66, 8, 148, 42, 198, 144,
    68, 186, 236, 141, 4, 130, 13, 164, 138, 196, 72, 3, 186, 32, 81, 186, 146, 215, 12, 4, 48, 72,
    32, 124, 34, 16, 62, 246, 22, 225, 115, 150, 145, 131, 218, 46, 18, 138, 72, 117, 49, 193, 18,
    117, 34, 98, 123, 68, 165, 59, 95, 34, 195, 5, 10, 242, 168, 158, 103, 223, 83, 44, 68, 161,
    69, 73, 148, 51, 232, 94, 40, 127, 23, 114, 69, 56, 80, 144, 141, 103, 205, 183,
];
const EVIL_TAR_BZ2: &[u8] = &[
    66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 114, 223, 113, 181, 0, 0, 100, 123, 128, 201, 128, 1,
    0, 64, 1, 245, 128, 2, 4, 110, 45, 95, 192, 8, 8, 32, 0, 116, 18, 74, 100, 105, 15, 80, 244,
    154, 48, 9, 158, 168, 18, 81, 52, 0, 13, 0, 26, 3, 232, 101, 173, 67, 132, 3, 61, 108, 137, 33,
    15, 116, 7, 197, 64, 95, 90, 144, 148, 38, 96, 144, 52, 6, 94, 41, 173, 245, 103, 124, 144,
    164, 78, 160, 70, 24, 196, 71, 120, 252, 105, 83, 18, 206, 144, 106, 198, 130, 48, 55, 103,
    204, 127, 92, 113, 107, 87, 245, 56, 251, 176, 249, 62, 80, 143, 234, 76, 72, 63, 139, 185, 34,
    156, 40, 72, 57, 111, 184, 218, 128,
];
const BOMB_TAR_BZ2: &[u8] = &[
    66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 210, 116, 108, 110, 1, 129, 174, 219, 136, 200, 128,
    64, 1, 101, 128, 0, 32, 112, 161, 30, 0, 0, 16, 0, 8, 32, 0, 117, 9, 20, 210, 13, 6, 129, 234,
    1, 74, 164, 98, 50, 0, 30, 167, 157, 113, 80, 160, 44, 184, 146, 40, 11, 111, 121, 107, 114,
    211, 68, 132, 128, 1, 48, 125, 90, 5, 12, 69, 233, 187, 80, 217, 114, 213, 138, 187, 208, 159,
    185, 153, 28, 227, 24, 216, 69, 1, 127, 23, 114, 69, 56, 80, 144, 210, 116, 108, 110,
];
const NOTE_BZ2: &[u8] = &[
    66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 7, 182, 158, 243, 0, 0, 59, 209, 128, 0, 16, 64, 0,
    34, 17, 142, 0, 32, 0, 80, 128, 24, 5, 42, 154, 104, 61, 59, 39, 228, 217, 54, 77, 19, 100,
    209, 61, 38, 19, 9, 132, 194, 112, 93, 201, 20, 225, 66, 64, 30, 218, 123, 204,
];
const MYSTERY_BZ2: &[u8] = &[
    66, 90, 104, 49, 49, 65, 89, 38, 83, 89, 94, 139, 233, 62, 0, 0, 0, 8, 32, 0, 0, 144, 0, 32, 0,
    33, 0, 130, 131, 23, 114, 69, 56, 80, 144, 94, 139, 233, 62,
];
const NESTED_TAR_BZ2: &[u8] = &[
    66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 149, 0, 40, 16, 0, 0, 153, 255, 242, 255, 132, 5, 0,
    64, 9, 239, 144, 0, 24, 64, 130, 98, 33, 94, 208, 72, 4, 0, 2, 0, 8, 0, 4, 8, 8, 32, 0, 146,
    136, 64, 128, 0, 0, 13, 0, 3, 64, 73, 33, 2, 3, 77, 26, 105, 161, 160, 0, 52, 61, 73, 92, 234,
    10, 29, 198, 152, 179, 2, 12, 179, 18, 3, 26, 157, 51, 0, 9, 236, 141, 44, 185, 217, 144, 178,
    172, 83, 204, 129, 30, 175, 28, 23, 49, 9, 7, 230, 161, 239, 173, 210, 168, 87, 93, 228, 2,
    210, 148, 197, 179, 138, 12, 33, 37, 16, 180, 204, 221, 33, 206, 100, 92, 98, 194, 9, 30, 190,
    229, 10, 2, 23, 145, 204, 61, 244, 195, 216, 7, 93, 138, 156, 81, 40, 5, 120, 99, 79, 233, 244,
    137, 18, 168, 140, 36, 31, 197, 220, 145, 78, 20, 36, 37, 64, 10, 4, 0,
];

#[test]
fn tar_bz2_checked_like_tar_gz() {
    let (code, stdout, _) = run_unpackvet("normal.tar.bz2", NORMAL_TAR_BZ2, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"format\":\"tar.bz2\""), "{stdout}");
    assert!(stdout.contains("\"entries\":2"), "{stdout}");
    assert!(stdout.contains("\"crc\":\"checked\""), "{stdout}");
    assert!(stdout.contains("\"sizes\":\"measured_stream\""), "{stdout}");
    assert!(stdout.contains("\"contents\":\"not_checked\""), "{stdout}");
    assert!(
        stdout.contains("\"content_scan\":{\"requested\":false,\"status\":\"not_requested\""),
        "{stdout}"
    );
    // Traversal + symlink escape inside tar.bz2 block.
    let (code, stdout, _) = run_unpackvet("evil.tar.bz2", EVIL_TAR_BZ2, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("PATH_TRAVERSAL"), "{stdout}");
    assert!(stdout.contains("SYMLINK"), "{stdout}");
    // Bomb ratio: early stop, partial coverage, never ok.
    let (code, stdout, _) = run_unpackvet("bomb.tar.bz2", BOMB_TAR_BZ2, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("BOMB_RATIO"), "{stdout}");
    assert!(stdout.contains("\"structure\":\"partial\""), "{stdout}");
    assert!(stdout.contains("\"crc\":\"not_checked\""), "{stdout}");
    // Nested archive inside tar.bz2 recursed.
    let (code, stdout, _) = run_unpackvet("nested.tar.bz2", NESTED_TAR_BZ2, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("inner.zip!../inner.txt"), "{stdout}");
    // verify-data records real stream bytes.
    let (code, stdout, _) = run_unpackvet(
        "normal.tar.bz2",
        NORMAL_TAR_BZ2,
        &["--json", "--verify-data"],
    );
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"entries_verified\":2"), "{stdout}");
}

#[test]
fn single_file_bzip2_outer_only_and_corruption() {
    let (code, stdout, _) = run_unpackvet("note.txt.bz2", NOTE_BZ2, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"format\":\"bzip2\""), "{stdout}");
    assert!(stdout.contains("\"structure\":\"outer_only\""), "{stdout}");
    assert!(stdout.contains("\"total_uncompressed\":240"), "{stdout}");
    // Unknown inner type warns, contents not checked.
    let (code, stdout, _) = run_unpackvet("mystery.bz2", MYSTERY_BZ2, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("BZIP2_INNER_UNKNOWN"), "{stdout}");
    assert!(stdout.contains("\"verdict\":\"warn\""), "{stdout}");
    // Corrupt payload and trailing garbage are exit 2, never ok.
    let mut corrupt = NOTE_BZ2.to_vec();
    let mid = corrupt.len() / 2;
    corrupt[mid] ^= 0xFF;
    let (code, stdout, _) = run_unpackvet("note.txt.bz2", &corrupt, &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("\"status\":\"not_checked\""), "{stdout}");
    let mut trailing = NOTE_BZ2.to_vec();
    trailing.extend_from_slice(b"junk");
    let (code, _, _) = run_unpackvet("note.txt.bz2", &trailing, &["--json"]);
    assert_eq!(code, 2);
    // Named .tar.bz2 but not bzip2 content: explicit unsupported.
    let (code, stdout, _) = run_unpackvet("fake.tar.bz2", b"not bzip2 at all......", &["--json"]);
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("UNSUPPORTED_FORMAT"), "{stdout}");
    // Concatenated streams decode in sequence.
    let mut concat = NOTE_BZ2.to_vec();
    concat.extend_from_slice(NOTE_BZ2);
    let (code, stdout, _) = run_unpackvet("note.txt.bz2", &concat, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"total_uncompressed\":480"), "{stdout}");
}

#[test]
fn extract_tar_bz2_and_single_bzip2() {
    let (code, stdout, _, dir, dest) = run_extract(
        "normal.tar.bz2",
        NORMAL_TAR_BZ2,
        &["--policy", "strict", "--json"],
    );
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"format\":\"tar.bz2\""), "{stdout}");
    assert_eq!(fs::read(dest.join("hello.txt")).unwrap(), b"hello world\n");
    let _ = fs::remove_dir_all(&dir);
    // Evil tar.bz2 refused, destination not created.
    let (code, stdout, _, dir, dest) = run_extract("evil.tar.bz2", EVIL_TAR_BZ2, &["--json"]);
    assert_eq!(code, 1, "{stdout}");
    assert!(!dest.exists());
    let _ = fs::remove_dir_all(&dir);
    // Single-file bzip2 extracts to the stem name.
    let (code, stdout, _, dir, dest) = run_extract("note.txt.bz2", NOTE_BZ2, &["--json"]);
    assert_eq!(code, 0, "{stdout}");
    assert_eq!(fs::read(dest.join("note.txt")).unwrap().len(), 240);
    let _ = fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// 内容扫描联动（假扫描器脚本集成测试；本机无 ClamAV/YARA，未真机验证）
// ---------------------------------------------------------------------------

#[cfg(unix)]
fn fake_scanner(dir: &std::path::Path, name: &str, body: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path.to_string_lossy().into_owned()
}

#[cfg(unix)]
const FAKE_CLAMSCAN: &str = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo 'ClamAV 1.0.0-fake'; exit 0; fi\nfor last; do :; done\nfound=0\nfor f in \"$last\"/*; do if grep -q EVILMARKER \"$f\" 2>/dev/null; then echo \"$f: Fake.Test.Signature FOUND\"; found=1; fi; done\nexit $found\n";

#[cfg(unix)]
const FAKE_YARA: &str = "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo '4.5.0-fake'; exit 0; fi\nfor last; do :; done\nfor f in \"$last\"/*; do if grep -q YARAMARKER \"$f\" 2>/dev/null; then echo \"FakeRule $f\"; fi; done\nexit 0\n";

#[cfg(unix)]
#[test]
fn content_scan_fake_clamav_yara_gate() {
    let dir = test_dir();
    let clam = fake_scanner(&dir, "fake-clamscan.sh", FAKE_CLAMSCAN);
    let yara = fake_scanner(&dir, "fake-yara.sh", FAKE_YARA);
    let rules = dir.join("rules.yar");
    fs::write(&rules, "rule FakeRule { condition: true }\n").unwrap();
    let rules = rules.to_string_lossy().into_owned();

    let scan_zip = build_zip(&[
        z("clean.txt", b"hello"),
        z("bad.txt", b"xx EVILMARKER yy"),
        z("y.txt", b"zz YARAMARKER"),
    ]);
    // ClamAV match: critical, blocks, coverage scanned_external.
    let (code, stdout, _) = run_unpackvet(
        "scan.zip",
        &scan_zip,
        &[
            "--json",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            &clam,
        ],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("MALWARE_DETECTED"), "{stdout}");
    assert!(
        stdout.contains("\"contents\":\"scanned_external\""),
        "{stdout}"
    );
    assert!(stdout.contains("\"status\":\"completed\""), "{stdout}");
    assert!(stdout.contains("\"matches\":1"), "{stdout}");
    assert!(
        stdout.contains("\"status\":\"content_findings_present\""),
        "{stdout}"
    );
    // YARA match: high, blocks at default fail-on.
    let (code, stdout, _) = run_unpackvet(
        "scan.zip",
        &scan_zip,
        &[
            "--json",
            "--content-scan",
            "yara",
            "--yara-rules",
            &rules,
            "--yara-path",
            &yara,
        ],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("YARA_MATCH"), "{stdout}");
    // Both scanners, clean archive: ok with scanned_external.
    let clean = build_zip(&[z("a.txt", b"hello"), z("b.txt", b"world")]);
    let (code, stdout, _) = run_unpackvet(
        "clean.zip",
        &clean,
        &[
            "--json",
            "--content-scan",
            "both",
            "--clamscan-path",
            &clam,
            "--yara-rules",
            &rules,
            "--yara-path",
            &yara,
        ],
    );
    assert_eq!(code, 0, "{stdout}");
    assert!(
        stdout.contains("\"contents\":\"scanned_external\""),
        "{stdout}"
    );
    assert!(stdout.contains("\"entries_scanned\":2"), "{stdout}");
    // SARIF carries the scan codes and content_scan properties.
    let (code, stdout, _) = run_unpackvet(
        "scan.zip",
        &scan_zip,
        &[
            "--sarif",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            &clam,
        ],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("MALWARE_DETECTED"), "{stdout}");
    assert!(stdout.contains("\"content_scan\""), "{stdout}");
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn content_scan_unavailable_and_incomplete_never_clean() {
    let clean = build_zip(&[z("a.txt", b"hello")]);
    // Missing scanner binary: unavailable, exit 2, not clean.
    let (code, stdout, _) = run_unpackvet(
        "clean.zip",
        &clean,
        &[
            "--json",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            "/nonexistent/clamscan",
        ],
    );
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("CONTENT_SCAN_UNAVAILABLE"), "{stdout}");
    assert!(stdout.contains("\"status\":\"unavailable\""), "{stdout}");
    assert!(stdout.contains("\"contents\":\"not_checked\""), "{stdout}");
    assert!(!stdout.contains("\"verdict\":\"ok\""), "{stdout}");
    // Missing YARA rules file: unavailable, exit 2.
    let dir = test_dir();
    let yara = fake_scanner(&dir, "fake-yara.sh", FAKE_YARA);
    let (code, stdout, _) = run_unpackvet(
        "clean.zip",
        &clean,
        &[
            "--json",
            "--content-scan",
            "yara",
            "--yara-rules",
            "/nonexistent/rules.yar",
            "--yara-path",
            &yara,
        ],
    );
    assert_eq!(code, 2, "{stdout}");
    assert!(stdout.contains("CONTENT_SCAN_UNAVAILABLE"), "{stdout}");
    // Scanner error exit: partial coverage, blocks, never ok.
    let err_clam = fake_scanner(
        &dir,
        "fake-clamscan-err.sh",
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo fake; exit 0; fi\necho broken >&2\nexit 2\n",
    );
    let (code, stdout, _) = run_unpackvet(
        "clean.zip",
        &clean,
        &[
            "--json",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            &err_clam,
        ],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("CONTENT_SCAN_ERROR"), "{stdout}");
    assert!(stdout.contains("\"contents\":\"partial\""), "{stdout}");
    // Encrypted entry cannot be scanned: CONTENT_NOT_SCANNED blocks.
    let clam = fake_scanner(&dir, "fake-clamscan.sh", FAKE_CLAMSCAN);
    let mut enc = z("secret.txt", b"hidden");
    enc.flags |= 0x0001;
    let bytes = build_zip(&[z("a.txt", b"hello"), enc]);
    let (code, stdout, _) = run_unpackvet(
        "enc.zip",
        &bytes,
        &[
            "--json",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            &clam,
        ],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("CONTENT_NOT_SCANNED"), "{stdout}");
    assert!(stdout.contains("\"entries_not_scanned\":1"), "{stdout}");
    assert!(stdout.contains("\"contents\":\"partial\""), "{stdout}");
    // Usage errors: yara without rules, scan flags without scan.
    let (code, _, _) = run_unpackvet("clean.zip", &clean, &["--content-scan", "yara"]);
    assert_eq!(code, 2);
    let (code, _, _) = run_unpackvet("clean.zip", &clean, &["--yara-rules", "x.yar"]);
    assert_eq!(code, 2);
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn content_scan_nested_and_extract_gate() {
    let dir = test_dir();
    let clam = fake_scanner(&dir, "fake-clamscan.sh", FAKE_CLAMSCAN);
    // Marker inside a nested zip is found via recursive scanning.
    let inner = build_zip(&[z("inner-bad.txt", b"EVILMARKER")]);
    let outer = build_zip(&[z("outer.txt", b"clean"), z("inner.zip", &inner)]);
    let (code, stdout, _) = run_unpackvet(
        "nested.zip",
        &outer,
        &[
            "--json",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            &clam,
        ],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("inner.zip!inner-bad.txt"), "{stdout}");
    // --no-nested: inner contents not separately scanned -> partial.
    let (code, stdout, _) = run_unpackvet(
        "nested.zip",
        &outer,
        &[
            "--json",
            "--no-nested",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            &clam,
        ],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("CONTENT_NOT_SCANNED"), "{stdout}");
    assert!(stdout.contains("\"contents\":\"partial\""), "{stdout}");
    // Extract refuses on match, destination not created.
    let scan_zip = build_zip(&[z("bad.txt", b"EVILMARKER")]);
    let (code, stdout, _, dir2, dest) = run_extract(
        "scan.zip",
        &scan_zip,
        &[
            "--json",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            &clam,
        ],
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.contains("\"status\":\"refused\""), "{stdout}");
    assert!(!dest.exists());
    let _ = fs::remove_dir_all(&dir2);
    // Extract with clean scan proceeds; unavailable scan fails (2).
    let clean = build_zip(&[z("a.txt", b"hello")]);
    let (code, stdout, _, dir2, dest) = run_extract(
        "clean.zip",
        &clean,
        &[
            "--json",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            &clam,
        ],
    );
    assert_eq!(code, 0, "{stdout}");
    assert!(stdout.contains("\"status\":\"completed\""), "{stdout}");
    assert!(dest.join("a.txt").exists());
    let _ = fs::remove_dir_all(&dir2);
    let (code, stdout, _, dir2, dest) = run_extract(
        "clean.zip",
        &clean,
        &[
            "--json",
            "--content-scan",
            "clamav",
            "--clamscan-path",
            "/nonexistent/clamscan",
        ],
    );
    assert_eq!(code, 2, "{stdout}");
    assert!(!dest.exists());
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir);
}
