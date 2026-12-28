//! unpackvet — 解压前体检（Archive preflight）
//!
//! 只读检查 ZIP / TAR 压缩包，在解压之前发现路径穿越、链接、
//! 解压炸弹、文件名乱码等问题。永不解压、永不写文件。
//!
//! Interface language: explicit `--lang zh|en` wins (any position);
//! otherwise the locale decides (`LC_ALL` > `LC_MESSAGES` > `LANG`,
//! first non-empty value; containing `zh` means Chinese, anything else
//! English). Help, the human report and errors follow the language;
//! JSON field names stay English (values follow the language).
//!
//! clean-room 自研实现，仅依据 ZIP (APPNOTE) 与 ustar 格式的公开结构描述。

mod json;
mod mcp;

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const DEFAULT_MAX_RATIO: f64 = 100.0;
/// 条目数上限：防止畸形文件诱导超大分配。
const MAX_ENTRIES: u64 = 1_000_000;
/// 单个文件名/链接目标字节上限。
const MAX_NAME_BYTES: usize = 64 * 1024;
/// 整个归档文件读入上限（2 GiB）；超出明确报错而非 OOM。
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

// ---------------------------------------------------------------------------
// 界面语言 / Interface language
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Lang {
    Zh,
    En,
}

impl Lang {
    pub(crate) fn is_zh(self) -> bool {
        self == Lang::Zh
    }
    /// Parse an explicit `--lang` value: `zh`, `zh-CN`, `zh_CN.UTF-8`, `en`, …
    fn parse(value: &str) -> Option<Lang> {
        let v = value.trim().to_ascii_lowercase();
        if v == "zh" || v.starts_with("zh-") || v.starts_with("zh_") {
            Some(Lang::Zh)
        } else if v == "en" || v.starts_with("en-") || v.starts_with("en_") {
            Some(Lang::En)
        } else {
            None
        }
    }
    /// Locale detection, POSIX precedence: first non-empty of
    /// LC_ALL, LC_MESSAGES, LANG decides; containing `zh` → Chinese.
    fn from_env() -> Lang {
        Self::detect(
            env::var("LC_ALL").ok().as_deref(),
            env::var("LC_MESSAGES").ok().as_deref(),
            env::var("LANG").ok().as_deref(),
        )
    }
    fn detect(lc_all: Option<&str>, lc_messages: Option<&str>, lang: Option<&str>) -> Lang {
        for v in [lc_all, lc_messages, lang].into_iter().flatten() {
            let v = v.trim();
            if !v.is_empty() {
                return if v.to_ascii_lowercase().contains("zh") {
                    Lang::Zh
                } else {
                    Lang::En
                };
            }
        }
        Lang::En
    }
}

/// Pick the string for the active language (Chinese first, as authored).
pub(crate) fn pick<'a>(lang: Lang, zh: &'a str, en: &'a str) -> &'a str {
    if lang.is_zh() {
        zh
    } else {
        en
    }
}

// ---------------------------------------------------------------------------
// 数据模型
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Severity {
    /// 契约保留级别（JSON severity 可为 info），当前规则暂未产生。
    #[allow(dead_code)]
    Info,
    Warn,
    High,
    Critical,
}

impl Severity {
    fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warn => "warn",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
    /// Human-report label (vet-family terms: 警告/高/严重); the JSON
    /// `severity` value (`as_str`) stays English and stable.
    fn label(self, lang: Lang) -> &'static str {
        match (self, lang) {
            (Severity::Info, Lang::Zh) => "提示",
            (Severity::Warn, Lang::Zh) => "警告",
            (Severity::High, Lang::Zh) => "高",
            (Severity::Critical, Lang::Zh) => "严重",
            _ => self.as_str(),
        }
    }
}

struct Finding {
    severity: Severity,
    code: &'static str,
    entry: String,
    message: String,
    suggestion: String,
    preview: Option<String>,
}

impl Finding {
    fn new(
        severity: Severity,
        code: &'static str,
        entry: impl Into<String>,
        message: impl Into<String>,
        suggestion: impl Into<String>,
    ) -> Self {
        Finding {
            severity,
            code,
            entry: entry.into(),
            message: message.into(),
            suggestion: suggestion.into(),
            preview: None,
        }
    }
}

#[derive(Default)]
struct Entry {
    /// 展示用文件名（已尽量解码）。
    name: String,
    /// 原始文件名字节（ZIP 编码推断用）。
    raw_name: Vec<u8>,
    /// ZIP general purpose bit 11：文件名是 UTF-8。
    utf8_flag: bool,
    is_dir: bool,
    is_symlink: bool,
    is_hardlink: bool,
    /// 特殊文件类型（设备/FIFO/socket），解压时可能创建危险节点。
    special_file: Option<&'static str>, // char | block | fifo | socket
    /// setuid/setgid 位：解压后运行可能提权。
    setuid: bool,
    link_target: Option<String>,
    encrypted: bool,
    compressed: u64,
    uncompressed: u64,
}

pub(crate) struct Report {
    file: String,
    format: &'static str, // zip | tar | unsupported | unknown
    entries: u64,
    total_uncompressed: u64,
    total_compressed: u64,
    findings: Vec<Finding>,
    /// 不支持的格式：有 finding，但退出码按解析错误走 2。
    exit_override: Option<u8>,
}

impl Report {
    fn verdict(&self) -> &'static str {
        if self.findings.iter().any(|f| f.severity >= Severity::High) {
            "block"
        } else if self.findings.iter().any(|f| f.severity == Severity::Warn) {
            "warn"
        } else {
            "ok"
        }
    }
    pub(crate) fn exit_code(&self) -> u8 {
        if let Some(c) = self.exit_override {
            return c;
        }
        if self.findings.iter().any(|f| f.severity >= Severity::High) {
            1
        } else {
            0
        }
    }
}

// ---------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------

const HELP_ZH: &str = "\
unpackvet — 解压前体检（Archive preflight）

用法:
  unpackvet check <文件> [--json] [--max-ratio N] [--lang zh|en]
  unpackvet mcp [--lang zh|en]   MCP 服务器（stdio，只读工具 check_archive）
  unpackvet --help [--lang zh|en]
  unpackvet --version

语言:
  --lang zh|en 显式优先（可放在任意位置，含 --help 与报错时）；
  未指定时跟随 locale（LC_ALL > LC_MESSAGES > LANG，首个非空值含 zh
  为中文，否则英文）。JSON 字段名始终为英文，值随语言。

说明:
  在解压之前只读检查 ZIP / TAR / 单文件 gzip，永不解压、永不写文件。
  检查项: 路径穿越、绝对路径、符号/硬链接、链接写穿、设备/FIFO 等
  特殊文件、setuid/setgid、解压炸弹比例、嵌套包、
  双扩展名伪装、双向文本伪装、控制字符、大小写冲突、
  Windows 保留名/超长路径、重复条目、加密条目、老式编码文件名乱码（GBK/Big5/Shift_JIS/EUC-KR 推断预览）。

选项:
  --json          输出 JSON（给脚本/agent 用）
  --max-ratio N   解压膨胀比上限，超过视为疑似解压炸弹（默认 100）
  --lang zh|en    界面语言（默认跟随 locale）

严重程度: 严重 critical > 高 high > 警告 warn > 提示 info。
结论: 通过（ok）/ 警告（warn）/ 未通过（block）。ok 不等于安全。

退出码:
  0  通过或只有警告（没有高/严重项）
  1  未通过：有高/严重项，建议不要解压
  2  用法错误、文件无法解析或格式不支持

支持: ZIP、未压缩 TAR、单文件 gzip（只读头尾体检，不解压）。
不支持: RAR、7z、.tar.gz 等压缩 tar（会明确报 UNSUPPORTED_FORMAT，不假装支持）
";

const HELP_EN: &str = "\
unpackvet — vet an archive before you extract it (archive preflight)

USAGE:
  unpackvet check <file> [--json] [--max-ratio N] [--lang zh|en]
  unpackvet mcp [--lang zh|en]   MCP server over stdio (read-only tool: check_archive)
  unpackvet --help [--lang zh|en]
  unpackvet --version

LANGUAGE:
  --lang zh|en wins (any position, including --help and errors);
  without it the locale decides (LC_ALL > LC_MESSAGES > LANG, first
  non-empty value; containing zh means Chinese, otherwise English).
  JSON field names always stay English; values follow the language.

ABOUT:
  Read-only check of ZIP / TAR / single-file gzip before extraction. Never
  extracts, never writes files. Checks: path traversal, absolute
  paths, symlinks/hardlinks, write-through-link entries, device/FIFO
  special files, setuid/setgid bits, decompression-bomb ratios, nested
  archives, double-extension disguises, bidirectional-text spoofing,
  control characters, case collisions, Windows reserved names and
  over-long paths, duplicate entries, encrypted entries, and legacy
  legacy-encoding (GBK/Big5/Shift_JIS/EUC-KR) filename mojibake
  with a decoded preview.

OPTIONS:
  --json          Emit JSON (for scripts/agents)
  --max-ratio N   Decompression-ratio ceiling; above it an entry or
                  archive looks like a decompression bomb (default 100)
  --lang zh|en    Interface language (default: follow the locale)

SEVERITY: critical > high > warn > info.
Verdict: ok (pass) / warn / block. ok does not mean safe.

EXIT CODES:
  0  Pass, or warnings only (no high/critical findings)
  1  Blocked: high/critical findings present; do not extract
  2  Usage error, unparseable file, or unsupported format

Supported: ZIP, uncompressed TAR, single-file gzip (header/trailer
check only, never decompressed). Not supported: RAR, 7z, compressed
tar such as .tar.gz (reported explicitly as UNSUPPORTED_FORMAT,
never pretended checked).
";

struct Opts {
    file: String,
    json: bool,
    max_ratio: f64,
    lang: Lang,
}

enum Cli {
    Run(Opts),
    Mcp(Lang),
    Help(Lang),
    Version,
    Error(String, Lang),
}

/// Extract explicit `--lang` (any position, last one wins) so help,
/// errors and reports all agree. Returns the language plus the
/// remaining arguments with `--lang` tokens removed.
/// `Err(lang)` = malformed `--lang`; the error is reported in the
/// locale language.
fn extract_lang(args: &[String]) -> Result<(Lang, Vec<String>), Lang> {
    let mut found: Option<Lang> = None;
    let mut rest: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--lang" {
            i += 1;
            match args.get(i).and_then(|v| Lang::parse(v)) {
                Some(l) => found = Some(l),
                None => return Err(Lang::from_env()),
            }
        } else if let Some(v) = a.strip_prefix("--lang=") {
            match Lang::parse(v) {
                Some(l) => found = Some(l),
                None => return Err(Lang::from_env()),
            }
        } else {
            rest.push(a.clone());
        }
        i += 1;
    }
    Ok((found.unwrap_or_else(Lang::from_env), rest))
}

fn parse_cli(args: &[String]) -> Cli {
    let (lang, args) = match extract_lang(args) {
        Ok(v) => v,
        Err(lang) => {
            return Cli::Error(
                pick(lang, "--lang 只接受 zh 或 en", "--lang expects zh or en").into(),
                lang,
            )
        }
    };
    if args.is_empty() {
        return Cli::Error(
            pick(
                lang,
                "缺少命令。试试 unpackvet --help",
                "missing command. Try unpackvet --help",
            )
            .into(),
            lang,
        );
    }
    match args[0].as_str() {
        "--help" | "-h" | "help" => return Cli::Help(lang),
        "--version" | "-V" | "version" => return Cli::Version,
        "mcp" => {
            return match &args[1..] {
                [] => Cli::Mcp(lang),
                [flag] if flag.as_str() == "--help" || flag.as_str() == "-h" => Cli::Help(lang),
                _ => Cli::Error(
                    pick(
                        lang,
                        "mcp 后面不接受其他参数（语言用 --lang zh|en）",
                        "mcp takes no further arguments (language via --lang zh|en)",
                    )
                    .into(),
                    lang,
                ),
            }
        }
        "check" => {}
        other => {
            return Cli::Error(
                if lang.is_zh() {
                    format!("不认识的命令「{other}」。试试 unpackvet --help")
                } else {
                    format!("unknown command \"{other}\". Try unpackvet --help")
                },
                lang,
            )
        }
    }
    let mut file: Option<String> = None;
    let mut json = false;
    let mut max_ratio = DEFAULT_MAX_RATIO;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" => json = true,
            "--help" | "-h" => return Cli::Help(lang),
            "--max-ratio" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    return Cli::Error(
                        pick(
                            lang,
                            "--max-ratio 后面需要一个数字，例如 --max-ratio 100",
                            "--max-ratio needs a number, e.g. --max-ratio 100",
                        )
                        .into(),
                        lang,
                    );
                };
                match v.parse::<f64>() {
                    Ok(n) if n > 0.0 && n.is_finite() => max_ratio = n,
                    _ => {
                        return Cli::Error(
                            if lang.is_zh() {
                                format!("--max-ratio 的值「{v}」不是正数")
                            } else {
                                format!("--max-ratio value \"{v}\" is not a positive number")
                            },
                            lang,
                        )
                    }
                }
            }
            s if s.starts_with("--max-ratio=") => {
                let v = &s["--max-ratio=".len()..];
                match v.parse::<f64>() {
                    Ok(n) if n > 0.0 && n.is_finite() => max_ratio = n,
                    _ => {
                        return Cli::Error(
                            if lang.is_zh() {
                                format!("--max-ratio 的值「{v}」不是正数")
                            } else {
                                format!("--max-ratio value \"{v}\" is not a positive number")
                            },
                            lang,
                        )
                    }
                }
            }
            s if s.starts_with('-') && s.len() > 1 => {
                return Cli::Error(
                    if lang.is_zh() {
                        format!("不认识的选项「{s}」。试试 unpackvet --help")
                    } else {
                        format!("unknown option \"{s}\". Try unpackvet --help")
                    },
                    lang,
                );
            }
            s => {
                if file.is_some() {
                    return Cli::Error(
                        pick(lang, "一次只能检查一个文件", "only one file at a time").into(),
                        lang,
                    );
                }
                file = Some(s.to_string());
            }
        }
        i += 1;
    }
    match file {
        Some(file) => Cli::Run(Opts {
            file,
            json,
            max_ratio,
            lang,
        }),
        None => Cli::Error(
            pick(
                lang,
                "缺少要检查的文件，例如 unpackvet check 下载的包.zip",
                "missing file to check, e.g. unpackvet check download.zip",
            )
            .into(),
            lang,
        ),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match parse_cli(&args) {
        Cli::Help(lang) => {
            print!("{}", pick(lang, HELP_ZH, HELP_EN));
            ExitCode::from(0)
        }
        Cli::Version => {
            println!("unpackvet {VERSION}");
            ExitCode::from(0)
        }
        Cli::Error(msg, lang) => {
            eprintln!("{}: {msg}", pick(lang, "用法错误", "usage error"));
            ExitCode::from(2)
        }
        Cli::Run(opts) => ExitCode::from(run(&opts)),
        Cli::Mcp(lang) => ExitCode::from(mcp::serve(lang)),
    }
}

fn run(opts: &Opts) -> u8 {
    match check_path(&opts.file, opts.max_ratio, opts.lang) {
        Ok(report) => {
            if opts.json {
                println!("{}", report_json(&report));
            } else {
                print!("{}", report_human(&report, opts.lang));
            }
            report.exit_code()
        }
        Err(msg) => parse_error(opts, &msg),
    }
}

/// Shared CLI/MCP core: read one archive file (read-only) and inspect
/// it. `Err(msg)` is the CLI exit-2 class (unreadable / empty /
/// unparseable); an unsupported format is `Ok(report)` whose
/// `exit_code()` is 2, exactly as the CLI reports it.
pub(crate) fn check_path(file: &str, max_ratio: f64, lang: Lang) -> Result<Report, String> {
    let path = Path::new(file);
    let meta = fs::metadata(path).map_err(|e| {
        if lang.is_zh() {
            format!("打不开这个文件: {e}")
        } else {
            format!("cannot open this file: {e}")
        }
    })?;
    if !meta.is_file() {
        return Err(pick(lang, "这不是一个普通文件", "this is not a regular file").into());
    }
    if meta.len() > MAX_FILE_BYTES {
        return Err(if lang.is_zh() {
            format!(
                "文件太大（{}），unpackvet 只检查 2 GiB 以内的包",
                human_size(meta.len())
            )
        } else {
            format!(
                "file too large ({}); unpackvet only checks archives up to 2 GiB",
                human_size(meta.len())
            )
        });
    }
    let data = fs::read(path).map_err(|e| {
        if lang.is_zh() {
            format!("读不了这个文件: {e}")
        } else {
            format!("cannot read this file: {e}")
        }
    })?;
    if data.is_empty() {
        return Err(pick(
            lang,
            "文件是空的（0 字节），不是压缩包",
            "the file is empty (0 bytes), not an archive",
        )
        .into());
    }
    inspect(file, &data, max_ratio, lang)
}

/// Exit-2 JSON payload (CLI `--json` and MCP `isError` share it):
/// a block-verdict report skeleton plus an `error` field.
pub(crate) fn error_report_json(file: &str, msg: &str) -> String {
    let report = Report {
        file: file.to_string(),
        format: "unknown",
        entries: 0,
        total_uncompressed: 0,
        total_compressed: 0,
        findings: Vec::new(),
        exit_override: Some(2),
    };
    let mut s = report_json(&report);
    s = s.replace("\"verdict\":\"ok\"", "\"verdict\":\"block\"");
    s.pop();
    s.push_str(&format!(",\"error\":{}}}", json_str(msg)));
    s
}

/// 解析错误：退出码 2。--json 时仍输出合法 JSON，方便 agent 处理。
fn parse_error(opts: &Opts, msg: &str) -> u8 {
    if opts.json {
        println!("{}", error_report_json(&opts.file, msg));
    } else {
        eprintln!("{}: {msg}", pick(opts.lang, "没法检查", "cannot check"));
        eprintln!(
            "{}",
            pick(
                opts.lang,
                "（unpackvet 只支持 ZIP 和未压缩的 TAR；RAR/7z/.tar.gz 会明确报不支持）",
                "(unpackvet supports ZIP and uncompressed TAR only; RAR/7z/.tar.gz are reported as unsupported)"
            )
        );
    }
    2
}

// ---------------------------------------------------------------------------
// 格式识别
// ---------------------------------------------------------------------------

fn inspect(file: &str, data: &[u8], max_ratio: f64, lang: Lang) -> Result<Report, String> {
    // 单文件 gzip 可只读头尾体检（不解压）；.tar.gz 里面是 tar
    // 条目清单、头尾看不到，仍诚实报不支持（见 parse_gzip）。
    if data.starts_with(&[0x1f, 0x8b]) {
        if let Some(report) = gzip_tar_unsupported(file, data, lang) {
            return Ok(report);
        }
        let (entry, inner_known) = parse_gzip(file, data, lang)?;
        let mut report = build_report(
            file,
            "gzip",
            vec![entry],
            Some(data.len() as u64),
            max_ratio,
            lang,
        );
        if !inner_known {
            report.findings.push(Finding::new(
                Severity::Warn,
                "GZIP_INNER_UNKNOWN",
                "",
                pick(
                    lang,
                    "这是单文件 gzip，只体检了外层（原文件名与声明的解压大小）；里面到底是什么类型看不出来，如果里面其实是 tar，tar 里的条目这次没检查到",
                    "this is a single-file gzip and only the outer layer was checked (original name and declared uncompressed size); the inner type is unknown — if it is really a tar, its entries were not checked",
                ),
                pick(
                    lang,
                    "解压出内层文件后，对它再跑一次 unpackvet check 再打开/再解压",
                    "after decompressing the inner file, run unpackvet check on it before opening or extracting it further",
                ),
            ));
            report
                .findings
                .sort_by_key(|f| std::cmp::Reverse(f.severity));
        }
        return Ok(report);
    }
    if let Some((kind_zh, kind_en)) = unsupported_kind(data, file) {
        return Ok(Report {
            file: file.to_string(),
            format: "unsupported",
            entries: 0,
            total_uncompressed: 0,
            total_compressed: data.len() as u64,
            findings: vec![Finding::new(
                Severity::High,
                "UNSUPPORTED_FORMAT",
                "",
                if lang.is_zh() {
                    format!("这是 {kind_zh}，unpackvet 不支持这种格式，没法在解压前替你体检")
                } else {
                    format!(
                        "this is {kind_en}; unpackvet does not support this format and cannot vet it before extraction"
                    )
                },
                pick(
                    lang,
                    "换一个能体检的工具先看一眼里面的文件清单，或者让发送方改发 ZIP",
                    "use a tool that can list its contents first, or ask the sender for a ZIP instead",
                ),
            )],
            exit_override: Some(2),
        });
    }
    if is_zip(data) {
        let entries = parse_zip(data, lang)?;
        return Ok(build_report(file, "zip", entries, None, max_ratio, lang));
    }
    if is_tar(data) {
        let entries = parse_tar(data, lang)?;
        return Ok(build_report(
            file,
            "tar",
            entries,
            Some(data.len() as u64),
            max_ratio,
            lang,
        ));
    }
    Err(pick(
        lang,
        "认不出这是什么格式（文件头既不像 ZIP 也不像 TAR），可能已损坏或根本不是压缩包",
        "unrecognised format (the header looks like neither ZIP nor TAR); the file may be corrupt or not an archive at all",
    )
    .into())
}

fn unsupported_kind(data: &[u8], file: &str) -> Option<(&'static str, &'static str)> {
    let starts = |magic: &[u8]| data.len() >= magic.len() && &data[..magic.len()] == magic;
    if starts(b"BZh") {
        return Some((
            "bzip2 压缩文件（.bz2 / .tar.bz2）",
            "a bzip2 file (.bz2 / .tar.bz2)",
        ));
    }
    if starts(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        return Some(("xz 压缩文件（.xz / .tar.xz）", "an xz file (.xz / .tar.xz)"));
    }
    if starts(&[0x28, 0xb5, 0x2f, 0xfd]) {
        return Some((
            "zstd 压缩文件（.zst / .tar.zst）",
            "a zstd file (.zst / .tar.zst)",
        ));
    }
    if starts(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
        return Some(("7z 压缩包", "a 7z archive"));
    }
    if starts(&[0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]) {
        return Some(("RAR 压缩包", "a RAR archive"));
    }
    // 扩展名兜底：文件头被截断时也别假装支持。
    // 但内容明确是 ZIP/TAR 时以内容为准（改名包），故先排除。
    if is_zip(data) || is_tar(data) {
        return None;
    }
    let lower = file.to_ascii_lowercase();
    for (ext, kind) in [
        (
            ".tar.gz",
            (
                "gzip 压缩的 tar（.tar.gz）",
                "a gzip-compressed tar (.tar.gz)",
            ),
        ),
        (
            ".tgz",
            ("gzip 压缩的 tar（.tgz）", "a gzip-compressed tar (.tgz)"),
        ),
        (
            ".tar.bz2",
            (
                "bzip2 压缩的 tar（.tar.bz2）",
                "a bzip2-compressed tar (.tar.bz2)",
            ),
        ),
        (
            ".tar.xz",
            ("xz 压缩的 tar（.tar.xz）", "an xz-compressed tar (.tar.xz)"),
        ),
        (
            ".tar.zst",
            (
                "zstd 压缩的 tar（.tar.zst）",
                "a zstd-compressed tar (.tar.zst)",
            ),
        ),
        (".7z", ("7z 压缩包", "a 7z archive")),
        (".rar", ("RAR 压缩包", "a RAR archive")),
        (".gz", ("gzip 压缩文件（.gz）", "a gzip file (.gz)")),
    ] {
        if lower.ends_with(ext) {
            return Some(kind);
        }
    }
    None
}

/// gzip 头里的原文件名（FNAME），没有则 None。只解析头结构，
/// 不解压、不校验数据区。畸形头返回 Err（退出码 2 类）。
fn gzip_fname(data: &[u8], lang: Lang) -> Result<Option<String>, String> {
    let bad = |zh: &'static str, en: &'static str| pick(lang, zh, en).to_string();
    if data.len() < 18 {
        return Err(bad(
            "gzip 文件太短（头+尾至少 18 字节），可能已损坏或被截断",
            "gzip file too short (header+trailer need at least 18 bytes); it may be corrupt or truncated",
        ));
    }
    if data[2] != 8 {
        return Err(bad(
            "gzip 压缩方法不是 deflate（CM!=8），unpackvet 无法体检",
            "gzip compression method is not deflate (CM!=8); unpackvet cannot vet it",
        ));
    }
    let flg = data[3];
    if flg & 0xe0 != 0 {
        return Err(bad(
            "gzip 头含保留标志位，文件可能已损坏",
            "gzip header has reserved flag bits set; the file may be corrupt",
        ));
    }
    let mut pos = 10usize;
    let need = |pos: usize, n: usize| -> Result<(), String> {
        // 数据区+8 字节尾至少要留得下。
        if pos + n + 8 > data.len() {
            Err(bad(
                "gzip 头超出了文件范围，文件可能已损坏或被截断",
                "gzip header extends past the end of the file; it may be corrupt or truncated",
            ))
        } else {
            Ok(())
        }
    };
    if flg & 0x04 != 0 {
        // FEXTRA
        need(pos, 2)?;
        let xlen = u16le(data, pos).unwrap_or(0) as usize;
        pos += 2;
        need(pos, xlen)?;
        pos += xlen;
    }
    let mut fname = None;
    for bit in [0x08u8, 0x10] {
        // FNAME, then FCOMMENT: zero-terminated.
        if flg & bit != 0 {
            let start = pos;
            while pos < data.len() && data[pos] != 0 {
                pos += 1;
                if pos - start > MAX_NAME_BYTES {
                    return Err(bad(
                        "gzip 头里的文件名/注释过长，拒绝解析",
                        "gzip header filename/comment is too long; refusing to parse",
                    ));
                }
            }
            need(pos, 1)?;
            if bit == 0x08 {
                let raw = &data[start..pos];
                // 规范说是 ISO-8859-1，实际很多工具写 UTF-8：先试 UTF-8。
                fname = Some(
                    String::from_utf8(raw.to_vec())
                        .unwrap_or_else(|_| raw.iter().map(|&b| b as char).collect()),
                );
            }
            pos += 1;
        }
    }
    if flg & 0x02 != 0 {
        need(pos, 2)?; // FHCRC（不校验，声明值体检）
    }
    Ok(fname.filter(|n| !n.is_empty()))
}

/// .tar.gz / .tgz（或 FNAME 以 .tar 结尾）：内层 tar 条目在压缩
/// 数据里、只读头尾看不到，诚实报不支持，绝不假装体检过。
fn gzip_tar_unsupported(file: &str, data: &[u8], lang: Lang) -> Option<Report> {
    let lower = file.to_ascii_lowercase();
    let by_name = [".tar.gz", ".tgz", ".taz"]
        .iter()
        .any(|e| lower.ends_with(e));
    let by_fname = gzip_fname(data, lang)
        .ok()
        .flatten()
        .map(|n| n.to_ascii_lowercase().ends_with(".tar"))
        .unwrap_or(false);
    if !by_name && !by_fname {
        return None;
    }
    Some(Report {
        file: file.to_string(),
        format: "unsupported",
        entries: 0,
        total_uncompressed: 0,
        total_compressed: data.len() as u64,
        findings: vec![Finding::new(
            Severity::High,
            "UNSUPPORTED_FORMAT",
            "",
            pick(
                lang,
                "这是 gzip 压缩的 tar（.tar.gz），tar 里的条目清单在压缩数据里，unpackvet 不解压就看不到，没法在解压前替你体检",
                "this is a gzip-compressed tar (.tar.gz); its entry list lives inside the compressed data, which unpackvet cannot see without decompressing, so it cannot vet it before extraction",
            ),
            pick(
                lang,
                "换一个能体检的工具先看一眼里面的文件清单，或者让发送方改发 ZIP",
                "use a tool that can list its contents first, or ask the sender for a ZIP instead",
            ),
        )],
        exit_override: Some(2),
    })
}

/// 单文件 gzip 体检：条目名取 FNAME（没有则取文件名的去 .gz 部分），
/// 解压大小取尾部 ISIZE 声明值（模 2^32，多成员 gzip 只反映最后
/// 一个成员——与 ZIP 中央目录一样是「声明值」体检，见 README 限制）。
/// 返回 (条目, 内层类型是否可知)。
fn parse_gzip(file: &str, data: &[u8], lang: Lang) -> Result<(Entry, bool), String> {
    let fname = gzip_fname(data, lang)?;
    let isize = u32le(data, data.len() - 4).unwrap_or(0) as u64;
    let (name, known) = match fname {
        Some(n) => (n, true),
        None => {
            let base = file.rsplit(['/', '\\']).next().unwrap_or(file);
            let stem = base
                .strip_suffix(".gz")
                .or_else(|| base.strip_suffix(".gzip"))
                .or_else(|| base.strip_suffix(".GZ"))
                .unwrap_or(base);
            (stem.to_string(), stem.contains('.'))
        }
    };
    Ok((
        Entry {
            raw_name: name.as_bytes().to_vec(),
            is_dir: false,
            is_symlink: false,
            is_hardlink: false,
            special_file: None,
            setuid: false,
            link_target: None,
            encrypted: false,
            compressed: data.len() as u64,
            uncompressed: isize,
            utf8_flag: true,
            name,
        },
        known,
    ))
}

fn is_zip(data: &[u8]) -> bool {
    data.len() >= 4
        && &data[0..2] == b"PK"
        && matches!(&data[2..4], b"\x03\x04" | b"\x05\x06" | b"\x07\x08")
}

fn is_tar(data: &[u8]) -> bool {
    if data.len() < 512 {
        return false;
    }
    if &data[257..262] == b"ustar" {
        return true;
    }
    // 老式 v7 tar 没有 magic，靠头部校验和识别。
    tar_checksum_ok(&data[..512])
}

// ---------------------------------------------------------------------------
// 小工具：小端读取（全部带边界检查，不 panic）
// ---------------------------------------------------------------------------

fn u16le(d: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*d.get(off)?, *d.get(off + 1)?]))
}
fn u32le(d: &[u8], off: usize) -> Option<u32> {
    let s = d.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}
fn u64le(d: &[u8], off: usize) -> Option<u64> {
    let s = d.get(off..off + 8)?;
    let mut b = [0u8; 8];
    b.copy_from_slice(s);
    Some(u64::from_le_bytes(b))
}

// ---------------------------------------------------------------------------
// ZIP：解析中央目录（含 ZIP64 EOCD 基本支持）
// ---------------------------------------------------------------------------

fn parse_zip(data: &[u8], lang: Lang) -> Result<Vec<Entry>, String> {
    // 找 EOCD：从文件尾向前扫（注释最长 65535 字节）。
    let scan = data.len().min(65_557);
    let start = data.len() - scan;
    let mut eocd: Option<usize> = None;
    let mut i = data.len().saturating_sub(22);
    loop {
        if i < start {
            break;
        }
        if &data[i..i + 4] == b"PK\x05\x06" {
            if let Some(comment_len) = u16le(data, i + 20) {
                if i + 22 + comment_len as usize == data.len() {
                    eocd = Some(i);
                    break;
                }
            }
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    let eocd = eocd.ok_or_else(|| {
        pick(
            lang,
            "ZIP 文件尾找不到中央目录结束标记（EOCD），文件可能已损坏或被截断",
            "no end-of-central-directory marker (EOCD) at the end of the ZIP; the file may be corrupt or truncated",
        )
        .to_string()
    })?;

    let disk = u16le(data, eocd + 4).unwrap_or(0);
    if disk != 0 {
        return Err(pick(
            lang,
            "这是分卷 ZIP 的一部分，unpackvet 不支持分卷包",
            "this is part of a split (multi-disk) ZIP; unpackvet does not support split archives",
        )
        .into());
    }
    let mut total_entries = u16le(data, eocd + 10).unwrap_or(0) as u64;
    let mut cd_size = u32le(data, eocd + 12).unwrap_or(0) as u64;
    let mut cd_offset = u32le(data, eocd + 16).unwrap_or(0) as u64;

    // ZIP64：任一字段是哨兵值时，去读 ZIP64 EOCD。
    if total_entries == 0xFFFF || cd_size == 0xFFFF_FFFF || cd_offset == 0xFFFF_FFFF {
        let (n, size, off) = parse_zip64_eocd(data, eocd, lang)?;
        total_entries = n;
        cd_size = size;
        cd_offset = off;
    }
    if total_entries > MAX_ENTRIES {
        return Err(if lang.is_zh() {
            format!("ZIP 声称有 {total_entries} 个条目，超过安全上限 {MAX_ENTRIES}，拒绝解析")
        } else {
            format!(
                "ZIP claims {total_entries} entries, over the safety limit of {MAX_ENTRIES}; refusing to parse"
            )
        });
    }
    let cd_start = usize::try_from(cd_offset).map_err(|_| {
        pick(
            lang,
            "ZIP 中央目录偏移超出可寻址范围",
            "ZIP central-directory offset is out of addressable range",
        )
        .to_string()
    })?;
    let cd_end = cd_start
        .checked_add(usize::try_from(cd_size).map_err(|_| {
            pick(
                lang,
                "ZIP 中央目录大小异常",
                "ZIP central-directory size is invalid",
            )
            .to_string()
        })?)
        .ok_or_else(|| {
            pick(
                lang,
                "ZIP 中央目录范围溢出",
                "ZIP central-directory range overflows",
            )
            .to_string()
        })?;
    if cd_end > data.len() {
        return Err(pick(
            lang,
            "ZIP 中央目录超出了文件范围，文件可能已损坏或被截断",
            "ZIP central directory extends past the end of the file; the file may be corrupt or truncated",
        )
        .into());
    }

    let mut entries = Vec::with_capacity((total_entries as usize).min(65_536));
    let mut pos = cd_start;
    for idx in 0..total_entries {
        if pos + 46 > cd_end || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err(if lang.is_zh() {
                format!("ZIP 中央目录第 {} 条损坏（签名不对或被截断）", idx + 1)
            } else {
                format!(
                    "ZIP central-directory entry {} is corrupt (bad signature or truncated)",
                    idx + 1
                )
            });
        }
        let flags = u16le(data, pos + 8).unwrap_or(0);
        let mut compressed = u32le(data, pos + 20).unwrap_or(0) as u64;
        let mut uncompressed = u32le(data, pos + 24).unwrap_or(0) as u64;
        let name_len = u16le(data, pos + 28).unwrap_or(0) as usize;
        let extra_len = u16le(data, pos + 30).unwrap_or(0) as usize;
        let comment_len = u16le(data, pos + 32).unwrap_or(0) as usize;
        let ext_attrs = u32le(data, pos + 38).unwrap_or(0);
        let mut local_offset = u32le(data, pos + 42).unwrap_or(0) as u64;

        let name_start = pos + 46;
        let name_end = name_start
            .checked_add(name_len)
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| {
                pick(
                    lang,
                    "ZIP 条目文件名超出了中央目录范围",
                    "ZIP entry filename extends past the central directory",
                )
                .to_string()
            })?;
        let extra_end = name_end
            .checked_add(extra_len)
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| {
                pick(
                    lang,
                    "ZIP 条目附加字段超出了中央目录范围",
                    "ZIP entry extra field extends past the central directory",
                )
                .to_string()
            })?;
        let next = extra_end
            .checked_add(comment_len)
            .filter(|&e| e <= cd_end)
            .ok_or_else(|| {
                pick(
                    lang,
                    "ZIP 条目注释超出了中央目录范围",
                    "ZIP entry comment extends past the central directory",
                )
                .to_string()
            })?;
        if name_len > MAX_NAME_BYTES {
            return Err(pick(
                lang,
                "ZIP 条目文件名过长，拒绝解析",
                "ZIP entry filename is too long; refusing to parse",
            )
            .into());
        }
        let raw_name = data[name_start..name_end].to_vec();

        // ZIP64 附加字段 0x0001：按 uncompressed、compressed、local_offset 顺序，
        // 只为哨兵值字段出现。
        let extra = &data[name_end..extra_end];
        let mut epos = 0usize;
        while epos + 4 <= extra.len() {
            let tag = u16le(extra, epos).unwrap_or(0);
            let len = u16le(extra, epos + 2).unwrap_or(0) as usize;
            let body_start = epos + 4;
            let body_end = match body_start.checked_add(len) {
                Some(e) if e <= extra.len() => e,
                _ => break,
            };
            if tag == 0x0001 {
                let body = &extra[body_start..body_end];
                let mut bpos = 0usize;
                if uncompressed == 0xFFFF_FFFF {
                    if let Some(v) = u64le(body, bpos) {
                        uncompressed = v;
                    }
                    bpos += 8;
                }
                if compressed == 0xFFFF_FFFF {
                    if let Some(v) = u64le(body, bpos) {
                        compressed = v;
                    }
                    bpos += 8;
                }
                if local_offset == 0xFFFF_FFFF {
                    if let Some(v) = u64le(body, bpos) {
                        local_offset = v;
                    }
                }
            }
            epos = body_end;
        }
        let _ = local_offset; // 只读体检不读本地数据区

        let utf8_flag = flags & 0x0800 != 0;
        let (name, _, _) = decode_zip_name(&raw_name, utf8_flag);
        let unix_mode = ext_attrs >> 16;
        let is_symlink = unix_mode & 0o170000 == 0o120000;
        let special_file = match unix_mode & 0o170000 {
            0o020000 => Some("char"),
            0o060000 => Some("block"),
            0o010000 => Some("fifo"),
            0o140000 => Some("socket"),
            _ => None,
        };
        let is_dir = name.ends_with('/') || name.ends_with('\\');

        entries.push(Entry {
            name,
            raw_name,
            utf8_flag,
            is_dir,
            is_symlink,
            is_hardlink: false,
            special_file,
            setuid: unix_mode & 0o6000 != 0,
            link_target: None, // ZIP 链接目标在数据区，体检不解压故不读
            encrypted: flags & 0x0001 != 0,
            compressed,
            uncompressed,
        });
        pos = next;
    }
    Ok(entries)
}

fn parse_zip64_eocd(data: &[u8], eocd: usize, lang: Lang) -> Result<(u64, u64, u64), String> {
    // ZIP64 EOCD locator（20 字节）紧挨在普通 EOCD 之前。
    if eocd < 20 || &data[eocd - 20..eocd - 16] != b"PK\x06\x07" {
        return Err(pick(
            lang,
            "ZIP64 包缺少定位器（locator），无法解析",
            "ZIP64 archive is missing its locator; cannot parse",
        )
        .into());
    }
    let rec_offset = u64le(data, eocd - 20 + 8)
        .ok_or_else(|| pick(lang, "ZIP64 定位器损坏", "ZIP64 locator is corrupt"))?;
    let rec = usize::try_from(rec_offset).map_err(|_| {
        pick(lang, "ZIP64 记录偏移异常", "ZIP64 record offset is invalid").to_string()
    })?;
    if rec + 56 > data.len() || &data[rec..rec + 4] != b"PK\x06\x06" {
        return Err(pick(
            lang,
            "ZIP64 中央目录结束记录损坏或被截断",
            "ZIP64 end-of-central-directory record is corrupt or truncated",
        )
        .into());
    }
    let entries = u64le(data, rec + 32)
        .ok_or_else(|| pick(lang, "ZIP64 记录损坏", "ZIP64 record is corrupt"))?;
    let cd_size = u64le(data, rec + 40)
        .ok_or_else(|| pick(lang, "ZIP64 记录损坏", "ZIP64 record is corrupt"))?;
    let cd_offset = u64le(data, rec + 48)
        .ok_or_else(|| pick(lang, "ZIP64 记录损坏", "ZIP64 record is corrupt"))?;
    Ok((entries, cd_size, cd_offset))
}

/// 解码 ZIP 文件名。返回 (展示名, 是否疑似 legacy 编码, 推测编码名)。
/// 无 UTF-8 flag 且含非 ASCII：先看是不是其实是 UTF-8，否则在
/// GBK / Big5 / Shift_JIS / EUC-KR 里启发式推断（见 legacy_score）。
/// 推断只是预览：纯汉字名在几种编码间可能长得一样，猜错时
/// preview 会是错的解码，finding 里会明说「推测」。
fn decode_zip_name(raw: &[u8], utf8_flag: bool) -> (String, bool, Option<&'static str>) {
    if raw.iter().all(|b| b.is_ascii()) {
        return (String::from_utf8_lossy(raw).into_owned(), false, None);
    }
    if utf8_flag {
        return match std::str::from_utf8(raw) {
            Ok(s) => (s.to_string(), false, None),
            // 标了 UTF-8 却不是合法 UTF-8：编码名未知，单独措辞。
            Err(_) => (String::from_utf8_lossy(raw).into_owned(), true, None),
        };
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        // 没打 UTF-8 flag 但字节本身是合法 UTF-8：多半是现代工具漏打 flag。
        return (s.to_string(), true, Some("UTF-8"));
    }
    // 平局时靠前者胜：GBK 是既有行为与主要用户群，保持优先。
    let candidates: [(&'static str, &'static encoding_rs::Encoding); 4] = [
        ("GBK", encoding_rs::GBK),
        ("Big5", encoding_rs::BIG5),
        ("Shift_JIS", encoding_rs::SHIFT_JIS),
        ("EUC-KR", encoding_rs::EUC_KR),
    ];
    let mut best: Option<(&'static str, String, i32)> = None;
    for (label, enc) in candidates {
        let (decoded, _, had_errors) = enc.decode(raw);
        let score = legacy_score(label, &decoded, had_errors, raw);
        if best.as_ref().map_or(true, |(_, _, b)| score > *b) {
            best = Some((label, decoded.into_owned(), score));
        }
    }
    let (label, decoded, _) = best.expect("候选编码非空");
    (decoded, true, Some(label))
}

/// legacy 编码推断打分。交叉解码常常「不报错但解错」：GBK 字节按
/// Shift_JIS 解多半成半角片假名、按 EUC-KR 解会冒出谚文、Big5 按
/// GBK 解常夹假名——这些异类字符就是扣分信号；反之假名只奖励
/// Shift_JIS、谚文只奖励 EUC-KR。再叠字节结构先验：低尾字节
/// （0x40–0x7E）常见于 Big5/Shift_JIS、少见于 GBK；首字节低于
/// 0xA1 常见于 Shift_JIS、少见于 GBK。
fn legacy_score(label: &str, decoded: &str, had_errors: bool, raw: &[u8]) -> i32 {
    let mut score = if had_errors { -30 } else { 0 };
    for c in decoded.chars() {
        score += match c {
            c if c.is_ascii() => 0,
            '\u{fffd}' => -50,
            '\u{ff61}'..='\u{ff9f}' => -12, // 半角片假名：交叉解码的典型产物
            '\u{3040}'..='\u{30ff}' | '\u{31f0}'..='\u{31ff}' => {
                if label == "Shift_JIS" {
                    6
                } else {
                    -8
                }
            }
            '\u{ac00}'..='\u{d7a3}' => {
                if label == "EUC-KR" {
                    3
                } else {
                    -8
                }
            }
            // 谚文字母（jamo）单独出现多为交叉解码产物，只给小分。
            '\u{1100}'..='\u{11ff}' | '\u{3130}'..='\u{318f}' => {
                if label == "EUC-KR" {
                    1
                } else {
                    -8
                }
            }
            // EUC-KR 候选里的汉字不加分：GBK 名按 EUC-KR 交叉解码常是
            // 「汉字+谚文」混排，真韩文名以谚文为主，靠谚文分取胜即可。
            '\u{4e00}'..='\u{9fff}' | '\u{3400}'..='\u{4dbf}' | '\u{f900}'..='\u{faff}' => {
                if label == "EUC-KR" {
                    0
                } else {
                    2
                }
            }
            '\u{e000}'..='\u{f8ff}' => -20, // 私有区
            c if c.is_control() => -20,
            _ => -4, // 西里尔/希腊等异类文字
        };
    }
    let mut i = 0;
    while i + 1 < raw.len() {
        let (lead, trail) = (raw[i], raw[i + 1]);
        if lead >= 0x80 {
            if (0x40..=0x7e).contains(&trail) {
                score += match label {
                    "Big5" | "Shift_JIS" => 2,
                    "GBK" => -2,
                    // EUC-KR 尾字节应在 0xA1 以上；WHATWG 解码器宽容
                    // 不报错，靠结构先验把交叉解码压下去。
                    "EUC-KR" => -6,
                    _ => 0,
                };
            }
            if lead < 0xa1 {
                score += match label {
                    "Shift_JIS" => 1,
                    "GBK" => -2,
                    _ => 0,
                };
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    score
}

// ---------------------------------------------------------------------------
// TAR：ustar（含 typeflag 链接、prefix、pax path、GNU 长名）
// ---------------------------------------------------------------------------

fn tar_field(block: &[u8], off: usize, len: usize) -> &[u8] {
    let s = &block[off..off + len];
    let end = s.iter().position(|&b| b == 0).unwrap_or(len);
    &s[..end]
}

fn tar_octal(block: &[u8], off: usize, len: usize, lang: Lang) -> Result<u64, String> {
    let field = &block[off..off + len];
    // GNU base-256：首字节高位为 1，其余按大端二进制。
    if field[0] & 0x80 != 0 {
        let mut v: u64 = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            v = v
                .checked_mul(256)
                .and_then(|x| x.checked_add(b as u64))
                .ok_or_else(|| {
                    pick(lang, "TAR 数值字段溢出", "TAR numeric field overflows").to_string()
                })?;
        }
        return Ok(v);
    }
    let text: String = field
        .iter()
        .map(|&b| b as char)
        .collect::<String>()
        .trim_matches(|c| c == ' ' || c == '\0')
        .to_string();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(&text, 8).map_err(|_| {
        if lang.is_zh() {
            format!("TAR 数值字段不是合法八进制: {text:?}")
        } else {
            format!("TAR numeric field is not valid octal: {text:?}")
        }
    })
}

fn tar_checksum_ok(block: &[u8]) -> bool {
    if block.len() < 512 {
        return false;
    }
    let stored = match tar_octal(block, 148, 8, Lang::En) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let mut unsigned: u64 = 0;
    let mut signed: i64 = 0;
    for (i, &b) in block[..512].iter().enumerate() {
        let v = if (148..156).contains(&i) { b' ' } else { b };
        unsigned += v as u64;
        signed += v as i8 as i64;
    }
    stored == unsigned || stored as i64 == signed
}

/// 解析 pax 扩展头数据："<长度> <key>=<value>\n" 重复。
fn parse_pax(data: &[u8]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let mut pos = 0usize;
    while pos < data.len() {
        let Some(sp) = data[pos..].iter().position(|&b| b == b' ') else {
            break;
        };
        let len_str = String::from_utf8_lossy(&data[pos..pos + sp]);
        let Ok(rec_len) = len_str.trim().parse::<usize>() else {
            break;
        };
        if rec_len == 0 || pos + rec_len > data.len() {
            break;
        }
        let rec = &data[pos + sp + 1..pos + rec_len];
        let rec = rec.strip_suffix(b"\n").unwrap_or(rec);
        if let Some(eq) = rec.iter().position(|&b| b == b'=') {
            let key = String::from_utf8_lossy(&rec[..eq]).into_owned();
            let val = String::from_utf8_lossy(&rec[eq + 1..]).into_owned();
            map.insert(key, val);
        }
        pos += rec_len;
    }
    map
}

fn parse_tar(data: &[u8], lang: Lang) -> Result<Vec<Entry>, String> {
    let mut entries: Vec<Entry> = Vec::new();
    let mut pos = 0usize;
    let mut pending_pax: HashMap<String, String> = HashMap::new();
    let mut pending_long_name: Option<String> = None;
    let mut pending_long_link: Option<String> = None;
    let mut zero_blocks = 0;

    while pos + 512 <= data.len() {
        let block = &data[pos..pos + 512];
        if block.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            pos += 512;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        zero_blocks = 0;
        if !tar_checksum_ok(block) {
            return Err(if lang.is_zh() {
                format!(
                    "TAR 第 {} 个头部校验和不对，文件可能已损坏",
                    entries.len() + 1
                )
            } else {
                format!(
                    "TAR header {} has a bad checksum; the file may be corrupt",
                    entries.len() + 1
                )
            });
        }
        if entries.len() as u64 >= MAX_ENTRIES {
            return Err(if lang.is_zh() {
                format!("TAR 条目数超过安全上限 {MAX_ENTRIES}，拒绝解析")
            } else {
                format!(
                    "TAR entry count exceeds the safety limit of {MAX_ENTRIES}; refusing to parse"
                )
            });
        }
        let name_raw = tar_field(block, 0, 100);
        let prefix_raw = tar_field(block, 345, 155);
        let mut name = if !prefix_raw.is_empty() && &block[257..262] == b"ustar" {
            format!(
                "{}/{}",
                String::from_utf8_lossy(prefix_raw),
                String::from_utf8_lossy(name_raw)
            )
        } else {
            String::from_utf8_lossy(name_raw).into_owned()
        };
        let size = tar_octal(block, 124, 12, lang)?;
        let mode = tar_octal(block, 100, 8, lang).unwrap_or(0);
        let typeflag = block[156];
        let link_raw = tar_field(block, 157, 100);
        let mut link_target = if link_raw.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(link_raw).into_owned())
        };

        let data_start = pos + 512;
        let padded = size
            .checked_add(511)
            .map(|v| v / 512 * 512)
            .ok_or_else(|| {
                pick(lang, "TAR 条目大小溢出", "TAR entry size overflows").to_string()
            })?;
        let data_end = (data_start as u64).checked_add(padded).ok_or_else(|| {
            pick(lang, "TAR 条目范围溢出", "TAR entry range overflows").to_string()
        })?;
        if data_end > data.len() as u64 {
            return Err(if lang.is_zh() {
                format!("TAR 条目「{name}」的数据被截断（声称 {size} 字节，文件不够长）")
            } else {
                format!(
                    "TAR entry \"{name}\" data is truncated (claims {size} bytes, file is too short)"
                )
            });
        }
        let body_len = usize::try_from(size)
            .map_err(|_| pick(lang, "TAR 条目大小异常", "TAR entry size is invalid").to_string())?;
        let body = &data[data_start..data_start + body_len];

        match typeflag {
            b'x' | b'g' => {
                // pax 扩展头：path/linkpath/size 覆盖下一个条目（g 为全局，同样收集）。
                if body_len > MAX_NAME_BYTES * 16 {
                    return Err(pick(
                        lang,
                        "TAR pax 扩展头过大，拒绝解析",
                        "TAR pax extended header is too large; refusing to parse",
                    )
                    .into());
                }
                for (k, v) in parse_pax(body) {
                    pending_pax.insert(k, v);
                }
            }
            b'L' => {
                if body_len > MAX_NAME_BYTES {
                    return Err(pick(
                        lang,
                        "TAR GNU 长文件名过长，拒绝解析",
                        "TAR GNU long filename is too long; refusing to parse",
                    )
                    .into());
                }
                pending_long_name =
                    Some(String::from_utf8_lossy(tar_field(body, 0, body.len())).into_owned());
            }
            b'K' => {
                if body_len > MAX_NAME_BYTES {
                    return Err(pick(
                        lang,
                        "TAR GNU 长链接目标过长，拒绝解析",
                        "TAR GNU long link target is too long; refusing to parse",
                    )
                    .into());
                }
                pending_long_link =
                    Some(String::from_utf8_lossy(tar_field(body, 0, body.len())).into_owned());
            }
            _ => {
                if let Some(p) = pending_pax.remove("path") {
                    name = p;
                }
                if let Some(p) = pending_pax.remove("linkpath") {
                    link_target = Some(p);
                }
                let eff_size = pending_pax
                    .remove("size")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(size);
                if let Some(n) = pending_long_name.take() {
                    name = n;
                }
                if let Some(l) = pending_long_link.take() {
                    link_target = Some(l);
                }
                if name.len() > MAX_NAME_BYTES {
                    return Err(pick(
                        lang,
                        "TAR 条目文件名过长，拒绝解析",
                        "TAR entry filename is too long; refusing to parse",
                    )
                    .into());
                }
                entries.push(Entry {
                    raw_name: name.as_bytes().to_vec(),
                    is_dir: typeflag == b'5' || name.ends_with('/'),
                    is_symlink: typeflag == b'2',
                    is_hardlink: typeflag == b'1',
                    special_file: match typeflag {
                        b'3' => Some("char"),
                        b'4' => Some("block"),
                        b'6' => Some("fifo"),
                        _ => None,
                    },
                    setuid: mode & 0o6000 != 0,
                    link_target,
                    encrypted: false,
                    compressed: eff_size,
                    uncompressed: eff_size,
                    utf8_flag: true,
                    name,
                });
            }
        }
        pos = data_end as usize;
    }
    if entries.is_empty() && zero_blocks == 0 {
        return Err(pick(
            lang,
            "TAR 里一个条目都没读到，文件可能已损坏",
            "no entries could be read from the TAR; the file may be corrupt",
        )
        .into());
    }
    Ok(entries)
}

// ---------------------------------------------------------------------------
// 检查规则
// ---------------------------------------------------------------------------

const EXEC_EXTS: &[&str] = &[
    "exe",
    "com",
    "scr",
    "bat",
    "cmd",
    "ps1",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "hta",
    "msi",
    "msp",
    "lnk",
    "jar",
    "appimage",
    "sh",
    "bash",
    "zsh",
    "dll",
    "sys",
    "cpl",
    "reg",
    "gadget",
    "application",
    "xbap",
];
/// 双扩展名里"伪装成"的那一层。
const DISGUISE_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "jpg", "jpeg", "png", "gif", "bmp",
    "mp3", "mp4", "avi", "mov", "zip", "rar", "7z", "tar", "gz", "html", "htm", "rtf", "csv",
    "log", "md",
];
const ARCHIVE_EXTS: &[&str] = &[
    "zip", "tar", "tgz", "gz", "bz2", "xz", "zst", "7z", "rar", "jar", "war", "ear", "iso", "dmg",
    "cab", "arj", "lz4",
];
const WINDOWS_RESERVED: &[&str] = &[
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
];

fn extensions(name: &str) -> Vec<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let mut parts = base.split('.');
    let _stem = parts.next();
    parts.map(|p| p.to_ascii_lowercase()).collect()
}

fn is_absolute_path(name: &str) -> bool {
    let n = name.replace('\\', "/");
    if n.starts_with('/') {
        return true; // 含 UNC //server/share
    }
    let b = n.as_bytes();
    // Windows 盘符 C:/ 或 C:（盘符相对也危险）
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn has_traversal(name: &str) -> bool {
    name.replace('\\', "/").split('/').any(|c| c == "..")
}

fn build_report(
    file: &str,
    format: &'static str,
    entries: Vec<Entry>,
    archive_len: Option<u64>,
    max_ratio: f64,
    lang: Lang,
) -> Report {
    let mut findings: Vec<Finding> = Vec::new();
    let total_uncompressed: u64 = entries.iter().map(|e| e.uncompressed).sum();
    let total_compressed: u64 = match archive_len {
        Some(n) => n,
        None => entries.iter().map(|e| e.compressed).sum(),
    };

    // 重复 / 大小写冲突（全包范围）。
    let mut exact: HashMap<&str, u64> = HashMap::new();
    let mut folded: HashMap<String, &str> = HashMap::new();
    for e in &entries {
        let count = exact.entry(e.name.as_str()).or_insert(0);
        *count += 1;
        if *count == 2 {
            findings.push(Finding::new(
                Severity::Warn,
                "DUPLICATE_ENTRY",
                e.name.clone(),
                pick(
                    lang,
                    "包里有重名的文件，解压时后面的会盖掉前面的",
                    "the archive contains duplicate names; on extraction the later copy overwrites the earlier one",
                ),
                pick(
                    lang,
                    "确认这是不是你想要的；不确定就先别解压，问发送方",
                    "confirm this is intended; if unsure, do not extract yet — ask the sender",
                ),
            ));
        }
        let key = e.name.replace('\\', "/").to_lowercase();
        match folded.get(&key) {
            Some(prev) if *prev != e.name.as_str() => {
                findings.push(Finding::new(
                    Severity::High,
                    "CASE_COLLISION",
                    e.name.clone(),
                    if lang.is_zh() {
                        format!("和包里的「{prev}」只差大小写，在 Windows/macOS 上解压会互相覆盖")
                    } else {
                        format!(
                            "differs only by case from \"{prev}\" in the archive; on Windows/macOS they overwrite each other on extraction"
                        )
                    },
                    pick(
                        lang,
                        "先别直接解压；让发送方改名，或在大小写敏感的文件系统里处理",
                        "do not extract directly; ask the sender to rename, or handle it on a case-sensitive filesystem",
                    ),
                ));
            }
            _ => {
                folded.insert(key, e.name.as_str());
            }
        }
    }

    // 符号链接目录 + 其下条目：解压时后者可能顺着链接写到包外
    // （与条目顺序无关地判定；合法包不应同时含链接目录和其下文件）。
    let norm = |n: &str| {
        n.replace('\\', "/")
            .trim_start_matches("./")
            .trim_end_matches('/')
            .to_string()
    };
    let symlink_dirs: Vec<String> = entries
        .iter()
        .filter(|e| e.is_symlink)
        .map(|e| norm(&e.name))
        .filter(|n| !n.is_empty())
        .collect();
    for e in &entries {
        if e.is_symlink {
            continue;
        }
        let n = norm(&e.name);
        if let Some(dir) = symlink_dirs.iter().find(|d| {
            n.len() > d.len() && n.starts_with(d.as_str()) && n.as_bytes()[d.len()] == b'/'
        }) {
            findings.push(Finding::new(
                Severity::High,
                "LINK_THROUGH",
                e.name.clone(),
                if lang.is_zh() {
                    format!("这个文件在符号链接「{dir}」下面，解压时可能顺着链接写到包外去")
                } else {
                    format!(
                        "this entry sits under the symlink \"{dir}\" and may be written through it, outside the archive"
                    )
                },
                pick(
                    lang,
                    "不要解压这个包；先让发送方去掉链接或把文件移出链接目录",
                    "do not extract this archive; ask the sender to drop the link or move the file out from under it",
                ),
            ));
        }
    }

    for e in &entries {
        let name = &e.name;

        if has_traversal(name) {
            findings.push(Finding::new(
                Severity::Critical,
                "PATH_TRAVERSAL",
                name.clone(),
                pick(
                    lang,
                    "文件名里带 ../，解压时可能写到你选的文件夹外面去（Zip-Slip）",
                    "the entry name contains ../ and may write outside the folder you chose (Zip-Slip)",
                ),
                pick(
                    lang,
                    "不要解压这个包；来源不可信就直接删掉",
                    "do not extract this archive; delete it if the source is untrusted",
                ),
            ));
        }
        if is_absolute_path(name) {
            findings.push(Finding::new(
                Severity::High,
                "ABSOLUTE_PATH",
                name.clone(),
                pick(
                    lang,
                    "这是绝对路径，解压时可能直接写到系统目录里",
                    "this is an absolute path and may write straight into system directories on extraction",
                ),
                pick(
                    lang,
                    "不要解压这个包；正规的包只应包含相对路径",
                    "do not extract this archive; a legitimate archive contains relative paths only",
                ),
            ));
        }
        // 双向文本控制符伪装（RTLO 等）：U+202E 能把 "photo\u{202e}gpj.exe"
        // 在文件管理器里显示成 "photoexe.jpg" 一类假象，扩展名被视觉调换。
        // 只查嵌入/覆盖/隔离控制符，不查 U+200E/U+200F 方向标记——后者在
        // 阿拉伯语/希伯来语文件名里是正常用法。
        if name
            .chars()
            .any(|c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
        {
            findings.push(Finding::new(
                Severity::High,
                "BIDI_SPOOF",
                name.clone(),
                pick(
                    lang,
                    "文件名含双向文本控制符（如 U+202E），显示出来的名字和扩展名可能是假的，真实类型被藏起来了",
                    "the entry name contains bidirectional-text controls (e.g. U+202E); the displayed name and extension may be fake, hiding the real type",
                ),
                pick(
                    lang,
                    "不要按显示的名字判断类型；来源不可信就不要解压、不要打开",
                    "do not judge the type by the displayed name; if the source is untrusted, do not extract or open it",
                ),
            ));
        }
        // 控制字符（ESC 等）：解压后文件名本身非法/怪异，且在终端里列出
        // 时可能注入转义序列伪造输出。
        if name.chars().any(|c| c.is_control()) {
            findings.push(Finding::new(
                Severity::High,
                "CONTROL_CHARS",
                name.clone(),
                pick(
                    lang,
                    "文件名含控制字符（如 ESC 转义），在终端里显示时可能伪造输出，解压后也是非法/怪异名字",
                    "the entry name contains control characters (e.g. ESC escapes); listing it in a terminal may forge output, and the extracted name would be illegal/odd",
                ),
                pick(
                    lang,
                    "不要解压这个包；正规的包不会在文件名里放控制字符",
                    "do not extract this archive; legitimate archives do not put control characters in entry names",
                ),
            ));
        }
        if e.is_symlink {
            let (sev, msg) = match &e.link_target {
                Some(t) if is_absolute_path(t) || has_traversal(t) => (
                    Severity::High,
                    if lang.is_zh() {
                        format!("符号链接指向包外的位置「{t}」，后续文件可能顺着它写出去")
                    } else {
                        format!(
                            "symlink points outside the archive to \"{t}\"; later entries may write through it"
                        )
                    },
                ),
                Some(t) => (
                    Severity::Warn,
                    if lang.is_zh() {
                        format!("这是一个符号链接，指向「{t}」")
                    } else {
                        format!("this is a symlink pointing to \"{t}\"")
                    },
                ),
                None => (
                    Severity::Warn,
                    pick(
                        lang,
                        "这是一个符号链接（目标在数据区，体检不解压所以看不到指向哪）",
                        "this is a symlink (its target lives in the data region, which this read-only check does not read)",
                    )
                    .into(),
                ),
            };
            findings.push(Finding::new(
                sev,
                "SYMLINK",
                name.clone(),
                msg,
                pick(
                    lang,
                    "不确定来源时，用不支持链接或会拦截链接的解压工具",
                    "if the source is uncertain, use an extractor that does not restore links or that blocks them",
                ),
            ));
        }
        if e.is_hardlink {
            let (sev, msg) = match &e.link_target {
                Some(t) if is_absolute_path(t) || has_traversal(t) => (
                    Severity::High,
                    if lang.is_zh() {
                        format!("硬链接指向包外的位置「{t}」，可能读到/覆盖系统文件")
                    } else {
                        format!(
                            "hardlink points outside the archive to \"{t}\" and may read or overwrite system files"
                        )
                    },
                ),
                Some(t) => (
                    Severity::Warn,
                    if lang.is_zh() {
                        format!("这是一个硬链接，指向「{t}」")
                    } else {
                        format!("this is a hardlink pointing to \"{t}\"")
                    },
                ),
                None => (
                    Severity::Warn,
                    pick(lang, "这是一个硬链接", "this is a hardlink").into(),
                ),
            };
            findings.push(Finding::new(
                sev,
                "HARDLINK",
                name.clone(),
                msg,
                pick(
                    lang,
                    "不确定来源时不要解压，或用会拦截链接的工具",
                    "if the source is uncertain, do not extract, or use a tool that blocks links",
                ),
            ));
        }
        if let Some(kind) = e.special_file {
            let (zh, en) = match kind {
                "char" => ("字符设备", "character device"),
                "block" => ("块设备", "block device"),
                "fifo" => ("FIFO 管道", "FIFO pipe"),
                _ => ("socket", "socket"),
            };
            findings.push(Finding::new(
                Severity::High,
                "SPECIAL_FILE",
                name.clone(),
                if lang.is_zh() {
                    format!("这是特殊文件（{zh}），解压时可能在磁盘上创建设备/管道节点")
                } else {
                    format!(
                        "this is a special file ({en}); extraction may create a device/pipe node on disk"
                    )
                },
                pick(
                    lang,
                    "不要解压这个包；普通下载包不该含设备节点，尤其不要用 root 解压",
                    "do not extract this archive; ordinary downloads should not contain device nodes — never extract it as root",
                ),
            ));
        }
        if e.setuid {
            findings.push(Finding::new(
                Severity::High,
                "SETUID",
                name.clone(),
                pick(
                    lang,
                    "这个文件带 setuid/setgid 位，解压后运行可能以文件所有者的权限提权",
                    "this entry carries setuid/setgid bits; running it after extraction may escalate to the file owner's privileges",
                ),
                pick(
                    lang,
                    "不要解压/运行；确认这是可信的系统包且你确实需要这个权限位再说",
                    "do not extract or run it; only reconsider for a trusted system package that genuinely needs these bits",
                ),
            ));
        }
        if e.encrypted {
            findings.push(Finding::new(
                Severity::High,
                "ENCRYPTED",
                name.clone(),
                pick(
                    lang,
                    "这个文件被加密了，解压前没法检查它的内容是否安全",
                    "this entry is encrypted, so its contents cannot be checked before extraction",
                ),
                pick(
                    lang,
                    "确认密码和来源都可信再解压；杀毒软件也扫不了加密内容",
                    "only extract if both the password and the source are trusted; antivirus cannot scan encrypted contents either",
                ),
            ));
        }

        // 编码：ZIP 非 ASCII 文件名的 legacy 编码推断。
        if format == "zip" && !e.raw_name.iter().all(|b| b.is_ascii()) {
            let (_, legacy, guessed) = decode_zip_name(&e.raw_name, e.utf8_flag);
            if legacy {
                let (message, hint) = match guessed {
                    Some("UTF-8") => (
                        pick(
                            lang,
                            "文件名没标 UTF-8 编码，但字节本身是合法 UTF-8，多半是打包工具漏标；老式解压工具仍可能按本地编码解出乱码",
                            "the filename has no UTF-8 flag but its bytes are valid UTF-8 — probably a packer that forgot the flag; legacy extractors may still decode it as a local encoding and garble it",
                        )
                        .to_string(),
                        pick(
                            lang,
                            "用现代工具解压一般没事；保险起见让发送方用带 UTF-8 标记的方式重新打包",
                            "modern extractors handle this fine; to be safe, ask the sender to repack with the UTF-8 flag set",
                        )
                        .to_string(),
                    ),
                    Some(enc) => (
                        if lang.is_zh() {
                            format!("文件名没标 UTF-8 编码，推测是 {enc} 老式编码，解压后容易变乱码")
                        } else {
                            format!("the filename has no UTF-8 flag and is probably legacy {enc} encoding; it may turn into mojibake on extraction")
                        },
                        if lang.is_zh() {
                            format!("解压时在工具里把文件名编码选成 {enc}，或让发送方用 UTF-8 重新打包")
                        } else {
                            format!("set the filename encoding to {enc} in your extractor, or ask the sender to repack with UTF-8 names")
                        },
                    ),
                    None => (
                        pick(
                            lang,
                            "文件名标了 UTF-8 编码，但字节不是合法 UTF-8，解压后容易变乱码",
                            "the filename is flagged as UTF-8 but its bytes are not valid UTF-8; it may turn into mojibake on extraction",
                        )
                        .to_string(),
                        pick(
                            lang,
                            "让发送方用 UTF-8 重新打包，或解压后按预览名改名",
                            "ask the sender to repack with UTF-8 names, or rename after extraction using the preview",
                        )
                        .to_string(),
                    ),
                };
                let mut f = Finding::new(
                    Severity::Warn,
                    "ENCODING_LEGACY",
                    name.clone(),
                    &message,
                    &hint,
                );
                f.preview = Some(name.clone());
                findings.push(f);
            }
        }

        if !e.is_dir {
            let exts = extensions(name);
            if let Some(last) = exts.last() {
                if EXEC_EXTS.contains(&last.as_str()) {
                    let disguise =
                        exts.len() >= 2 && DISGUISE_EXTS.contains(&exts[exts.len() - 2].as_str());
                    if disguise {
                        findings.push(Finding::new(
                            Severity::High,
                            "DOUBLE_EXTENSION",
                            name.clone(),
                            if lang.is_zh() {
                                format!(
                                    "双扩展名伪装：看起来像 .{} 文件，其实是可执行的 .{} 程序",
                                    exts[exts.len() - 2],
                                    last
                                )
                            } else {
                                format!(
                                    "double-extension disguise: looks like a .{} file but is really an executable .{} program",
                                    exts[exts.len() - 2],
                                    last
                                )
                            },
                            pick(
                                lang,
                                "不要双击打开；这多半是伪装成文档/图片的病毒",
                                "do not double-click it; this is most likely malware disguised as a document or image",
                            ),
                        ));
                    } else {
                        findings.push(Finding::new(
                            Severity::Warn,
                            "EXECUTABLE",
                            name.clone(),
                            if lang.is_zh() {
                                format!("这是可执行程序（.{last}），双击就会运行")
                            } else {
                                format!("this is an executable program (.{last}); double-clicking runs it")
                            },
                            pick(
                                lang,
                                "确认来源可信再运行；不认识的程序不要打开",
                                "only run it if the source is trusted; do not open programs you do not recognise",
                            ),
                        ));
                    }
                } else if ARCHIVE_EXTS.contains(&last.as_str()) {
                    findings.push(Finding::new(
                        Severity::Warn,
                        "NESTED_ARCHIVE",
                        name.clone(),
                        pick(
                            lang,
                            "包里还套着一个压缩包，里面的内容这次没检查到",
                            "the archive contains another archive whose contents were not checked this time",
                        ),
                        pick(
                            lang,
                            "解压后对里面的包再跑一次 unpackvet check",
                            "after extracting, run unpackvet check on the inner archive too",
                        ),
                    ));
                }
            }
        }

        // Windows 保留名 / 非法字符 / 结尾点空格。
        for comp in name.replace('\\', "/").split('/') {
            if comp.is_empty() || comp == "." || comp == ".." {
                continue;
            }
            // Windows 剥掉词干尾部的空格再判保留名：「con .txt」与
            // 「con.txt」一样是保留名（PureWindowsPath.is_reserved 同判）。
            let stem = comp
                .split('.')
                .next()
                .unwrap_or(comp)
                .trim_end_matches(' ')
                .to_ascii_lowercase();
            if WINDOWS_RESERVED.contains(&stem.as_str()) {
                findings.push(Finding::new(
                    Severity::Warn,
                    "WINDOWS_RESERVED",
                    name.clone(),
                    if lang.is_zh() {
                        format!("「{comp}」是 Windows 保留名，在 Windows 上解压会失败或出怪事")
                    } else {
                        format!(
                            "\"{comp}\" is a Windows reserved name; extracting on Windows will fail or behave oddly"
                        )
                    },
                    pick(
                        lang,
                        "让发送方改名；或只在 Linux/macOS 上解压",
                        "ask the sender to rename it, or extract only on Linux/macOS",
                    ),
                ));
                break;
            }
            if comp.ends_with('.') || comp.ends_with(' ') {
                findings.push(Finding::new(
                    Severity::Warn,
                    "WINDOWS_RESERVED",
                    name.clone(),
                    if lang.is_zh() {
                        format!("「{comp}」以点或空格结尾，Windows 会悄悄改掉它，可能造成覆盖")
                    } else {
                        format!(
                            "\"{comp}\" ends with a dot or space, which Windows silently strips; that can cause overwrites"
                        )
                    },
                    pick(
                        lang,
                        "让发送方改名后再发",
                        "ask the sender to rename it and resend",
                    ),
                ));
                break;
            }
            if comp.chars().any(|c| "<>:\"|?*".contains(c)) {
                findings.push(Finding::new(
                    Severity::Warn,
                    "WINDOWS_RESERVED",
                    name.clone(),
                    if lang.is_zh() {
                        format!("「{comp}」含 Windows 不允许的字符（< > : \" | ? *）")
                    } else {
                        format!("\"{comp}\" contains characters Windows forbids (< > : \" | ? *)")
                    },
                    pick(
                        lang,
                        "在 Windows 上解压前先改名",
                        "rename it before extracting on Windows",
                    ),
                ));
                break;
            }
        }

        // 超长路径。
        let char_len = name.chars().count();
        let longest_comp = name
            .replace('\\', "/")
            .split('/')
            .map(|c| c.chars().count())
            .max()
            .unwrap_or(0);
        if char_len > 260 || longest_comp > 255 {
            findings.push(Finding::new(
                Severity::Warn,
                "LONG_PATH",
                name.clone(),
                if lang.is_zh() {
                    format!("路径很长（{char_len} 个字符），在 Windows 上可能解压失败")
                } else {
                    format!(
                        "the path is very long ({char_len} characters) and may fail to extract on Windows"
                    )
                },
                pick(
                    lang,
                    "解压到尽量浅的目录（如 C:\\x），或让发送方缩短路径",
                    "extract into a shallow directory (e.g. C:\\x), or ask the sender to shorten the path",
                ),
            ));
        }

        // 单条目膨胀比（只对大文件有意义，避免小文件误报）。
        if e.compressed > 0 && e.uncompressed >= 10 * 1024 * 1024 {
            let ratio = e.uncompressed as f64 / e.compressed as f64;
            if ratio > max_ratio {
                findings.push(Finding::new(
                    Severity::High,
                    "BOMB_RATIO",
                    name.clone(),
                    if lang.is_zh() {
                        format!(
                            "这个文件解压后膨胀约 {ratio:.0} 倍（{} → {}），像解压炸弹",
                            human_size(e.compressed),
                            human_size(e.uncompressed)
                        )
                    } else {
                        format!(
                            "this entry expands about {ratio:.0}x on extraction ({} -> {}), like a decompression bomb",
                            human_size(e.compressed),
                            human_size(e.uncompressed)
                        )
                    },
                    pick(
                    lang,
                    "不要解压；确认来源和磁盘空间都万无一失再说",
                    "do not extract; only reconsider once the source and free disk space are beyond doubt",
                ),
                ));
            }
        }
    }

    // 全包膨胀比。
    if total_compressed > 0 && total_uncompressed >= 10 * 1024 * 1024 {
        let ratio = total_uncompressed as f64 / total_compressed as f64;
        if ratio > max_ratio && !findings.iter().any(|f| f.code == "BOMB_RATIO") {
            findings.push(Finding::new(
                Severity::High,
                "BOMB_RATIO",
                "",
                if lang.is_zh() {
                    format!(
                        "整个包解压后膨胀约 {ratio:.0} 倍（{} → {}），像解压炸弹",
                        human_size(total_compressed),
                        human_size(total_uncompressed)
                    )
                } else {
                    format!(
                        "the whole archive expands about {ratio:.0}x on extraction ({} -> {}), like a decompression bomb",
                        human_size(total_compressed),
                        human_size(total_uncompressed)
                    )
                },
                pick(
                    lang,
                    "不要解压；确认来源和磁盘空间都万无一失再说",
                    "do not extract; only reconsider once the source and free disk space are beyond doubt",
                ),
            ));
        }
    }

    // 严重在前，方便人和 agent 先看要紧的。
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));

    Report {
        file: file.to_string(),
        format,
        entries: entries.len() as u64,
        total_uncompressed,
        total_compressed,
        findings,
        exit_override: None,
    }
}

// ---------------------------------------------------------------------------
// 输出
// ---------------------------------------------------------------------------

fn human_size(n: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

fn report_human(r: &Report, lang: Lang) -> String {
    let mut out = String::new();
    // 大白话结论在前：普通用户看第一行就够。/ Plain verdict first.
    let headline = match (r.verdict(), lang) {
        ("block", Lang::Zh) => "结论: 未通过（严重）——先别解压，这个包有高/严重项。",
        ("warn", Lang::Zh) => "结论: 警告——有警告项，先看下面再决定是否解压。",
        (_, Lang::Zh) => {
            "结论: 通过体检，没发现结构问题。这不等于安全——文件内容没有检查，解压前仍请确认来源可信。"
        }
        ("block", Lang::En) => {
            "Verdict: BLOCK (critical) — do not extract yet; this archive has high/critical findings."
        }
        ("warn", Lang::En) => {
            "Verdict: WARN — there are warnings; read below before deciding whether to extract."
        }
        (_, Lang::En) => {
            "Verdict: PASS — no structural problems found. That does not mean safe: file contents were not checked, so still confirm the source is trusted before extracting."
        }
    };
    out.push_str(headline);
    out.push('\n');
    let format_label = match r.format {
        "zip" => "ZIP",
        "tar" => "TAR",
        "gzip" => "gzip",
        "unsupported" => pick(lang, "不支持的格式", "unsupported format"),
        _ => pick(lang, "未知格式", "unknown format"),
    };
    if lang.is_zh() {
        out.push_str(&format!("文件: {}（{}）\n", r.file, format_label));
        if r.format != "unsupported" {
            out.push_str(&format!(
                "里面有 {} 个条目，压缩后 {}，解压后约 {}。\n",
                r.entries,
                human_size(r.total_compressed),
                human_size(r.total_uncompressed)
            ));
        }
    } else {
        out.push_str(&format!("File: {} ({})\n", r.file, format_label));
        if r.format != "unsupported" {
            out.push_str(&format!(
                "{} entries, {} compressed, about {} extracted.\n",
                r.entries,
                human_size(r.total_compressed),
                human_size(r.total_uncompressed)
            ));
        }
    }
    if r.findings.is_empty() {
        out.push_str(pick(
            lang,
            "体检报告: 路径穿越、链接、炸弹比例、伪装扩展名、乱码等都没发现异常。\n",
            "Report: no path traversal, links, bomb ratios, disguised extensions, mojibake or other anomalies found.\n",
        ));
    } else {
        if lang.is_zh() {
            out.push_str(&format!("\n体检报告: 发现 {} 个问题:\n", r.findings.len()));
        } else {
            out.push_str(&format!("\nReport: {} finding(s):\n", r.findings.len()));
        }
        for (i, f) in r.findings.iter().enumerate() {
            out.push_str(&format!(
                "\n{}. [{}] {}\n",
                i + 1,
                f.severity.label(lang),
                f.message
            ));
            if !f.entry.is_empty() {
                out.push_str(&format!(
                    "   {}: {}\n",
                    pick(lang, "文件", "Entry"),
                    f.entry
                ));
            }
            if let Some(p) = &f.preview {
                out.push_str(&format!(
                    "   {}: {p}\n",
                    pick(lang, "文件名推测是", "Filename probably is")
                ));
            }
            out.push_str(&format!(
                "   {}: {}\n",
                pick(lang, "修复建议", "Fix"),
                f.suggestion
            ));
        }
    }
    out.push_str(pick(
        lang,
        "\n（unpackvet 只读检查结构，没有解压、没有写任何文件；ok 不等于安全。）\n",
        "\n(unpackvet checked structure read-only; it extracted nothing and wrote no files. ok does not mean safe.)\n",
    ));
    out
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(crate) fn report_json(r: &Report) -> String {
    let mut out = String::new();
    out.push_str("{\"tool\":\"unpackvet\"");
    out.push_str(&format!(",\"version\":{}", json_str(VERSION)));
    out.push_str(&format!(",\"file\":{}", json_str(&r.file)));
    out.push_str(&format!(",\"format\":{}", json_str(r.format)));
    out.push_str(&format!(",\"entries\":{}", r.entries));
    out.push_str(&format!(",\"total_uncompressed\":{}", r.total_uncompressed));
    out.push_str(&format!(",\"total_compressed\":{}", r.total_compressed));
    out.push_str(&format!(",\"verdict\":{}", json_str(r.verdict())));
    out.push_str(",\"findings\":[");
    for (i, f) in r.findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"severity\":{},\"code\":{},\"entry\":{},\"message\":{},\"suggestion\":{}",
            json_str(f.severity.as_str()),
            json_str(f.code),
            json_str(&f.entry),
            json_str(&f.message),
            json_str(&f.suggestion)
        ));
        if let Some(p) = &f.preview {
            out.push_str(&format!(",\"preview\":{}", json_str(p)));
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

#[cfg(test)]
mod lang_tests {
    use super::*;

    #[test]
    fn locale_precedence_and_zh_detection() {
        // LANG alone.
        assert_eq!(Lang::detect(None, None, Some("zh_CN.UTF-8")), Lang::Zh);
        assert_eq!(Lang::detect(None, None, Some("zh-Hans")), Lang::Zh);
        assert_eq!(Lang::detect(None, None, Some("en_US.UTF-8")), Lang::En);
        // LC_MESSAGES beats LANG; LC_ALL beats both, in both directions.
        assert_eq!(
            Lang::detect(None, Some("zh_TW.UTF-8"), Some("en_US.UTF-8")),
            Lang::Zh
        );
        assert_eq!(
            Lang::detect(
                Some("en_US.UTF-8"),
                Some("zh_CN.UTF-8"),
                Some("zh_CN.UTF-8")
            ),
            Lang::En
        );
        assert_eq!(
            Lang::detect(Some("zh_CN.UTF-8"), None, Some("en_US.UTF-8")),
            Lang::Zh
        );
        // Empty values fall through; unset/C/POSIX/other mean English.
        assert_eq!(
            Lang::detect(Some(""), Some("  "), Some("zh_CN.UTF-8")),
            Lang::Zh
        );
        assert_eq!(Lang::detect(None, None, None), Lang::En);
        assert_eq!(Lang::detect(None, None, Some("C.UTF-8")), Lang::En);
        assert_eq!(Lang::detect(None, None, Some("ja_JP.UTF-8")), Lang::En);
        // Case-insensitive zh detection.
        assert_eq!(Lang::detect(None, None, Some("ZH_cn")), Lang::Zh);
    }

    #[test]
    fn explicit_lang_parsing() {
        assert_eq!(Lang::parse("zh"), Some(Lang::Zh));
        assert_eq!(Lang::parse("zh-CN"), Some(Lang::Zh));
        assert_eq!(Lang::parse("zh_CN.UTF-8"), Some(Lang::Zh));
        assert_eq!(Lang::parse("en"), Some(Lang::En));
        assert_eq!(Lang::parse("en-US"), Some(Lang::En));
        assert_eq!(Lang::parse("fr"), None);
        assert_eq!(Lang::parse(""), None);
    }

    #[test]
    fn severity_labels_unified_terms() {
        assert_eq!(Severity::Critical.label(Lang::Zh), "严重");
        assert_eq!(Severity::High.label(Lang::Zh), "高");
        assert_eq!(Severity::Warn.label(Lang::Zh), "警告");
        assert_eq!(Severity::Info.label(Lang::Zh), "提示");
        assert_eq!(Severity::Critical.label(Lang::En), "critical");
        assert_eq!(Severity::Warn.label(Lang::En), "warn");
        // JSON severity values stay English regardless of language.
        assert_eq!(Severity::High.as_str(), "high");
    }
}
