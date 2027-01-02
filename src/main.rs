//! unpackvet — 解压前体检 + 受控安全解压（Archive preflight & safe extract）
//!
//! `check`（默认行为）只读检查 ZIP / TAR / tar.gz / tar.bz2 压缩包，在解压之前发现
//! 路径穿越、链接、解压炸弹、文件名乱码等问题，并递归体检嵌套压缩包；
//! check 永不解压落盘、永不写文件。`extract` 是显式 opt-in 的受控解压：
//! 同一文件句柄单次读入、先体检后解压，拒绝穿越/绝对路径/链接恢复/
//! 设备/FIFO/setuid，限文件数/总大小/单文件/路径深度，失败清理已写文件。
//!
//! Interface language: explicit `--lang zh|en` wins (any position);
//! otherwise the locale decides (`LC_ALL` > `LC_MESSAGES` > `LANG`,
//! first non-empty value; containing `zh` means Chinese, anything else
//! English). Help, the human report and errors follow the language;
//! JSON field names stay English (values follow the language).
//!
//! clean-room 自研实现，仅依据 ZIP (APPNOTE)、ustar、gzip (RFC 1952)、
//! DEFLATE (RFC 1951) 与 bzip2 容器格式的公开结构描述。tar.gz/tar.bz2
//! 流式解压只在内存里过一遍喂给 tar 解析器（不落盘、不写文件），
//! gzip CRC/ISIZE 逐成员校验，bzip2 块 CRC 与组合 CRC 全校验。
//! 内容扫描（--content-scan clamav|yara|both）是显式 opt-in 的外部
//! 工具联动，见 scan.rs；默认不扫描，unpackvet 本身不是杀毒软件。

mod bzip2;
mod extract;
mod inflate;
mod json;
mod mcp;
mod normalize;
mod scan;

use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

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
    fn parse(v: &str) -> Option<Severity> {
        match v.to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "warn" => Some(Severity::Warn),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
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

/// Policy presets: a named bundle of gate threshold, ratio ceiling
/// and per-code severity adjustments for a use context. Explicit
/// --fail-on / --max-ratio always override the preset values.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Policy {
    Default,
    /// Strictest preset: any warning blocks, tight ratio, and (for
    /// `extract`) tight limits plus executable-bit stripping.
    Strict,
    StrictCi,
    Windows,
    Linux,
    Agent,
    Release,
}

impl Policy {
    pub(crate) fn parse(v: &str) -> Option<Policy> {
        match v.to_ascii_lowercase().as_str() {
            "default" => Some(Policy::Default),
            "strict" => Some(Policy::Strict),
            "strict-ci" => Some(Policy::StrictCi),
            "windows" => Some(Policy::Windows),
            "linux" => Some(Policy::Linux),
            "agent" => Some(Policy::Agent),
            "release" => Some(Policy::Release),
            _ => None,
        }
    }
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Policy::Default => "default",
            Policy::Strict => "strict",
            Policy::StrictCi => "strict-ci",
            Policy::Windows => "windows",
            Policy::Linux => "linux",
            Policy::Agent => "agent",
            Policy::Release => "release",
        }
    }
    pub(crate) fn fail_on(self) -> Severity {
        match self {
            Policy::Strict | Policy::StrictCi | Policy::Agent | Policy::Release => Severity::Warn,
            _ => Severity::High,
        }
    }
    pub(crate) fn max_ratio(self) -> f64 {
        match self {
            Policy::Strict | Policy::StrictCi | Policy::Agent => 50.0,
            Policy::Release => 20.0,
            _ => DEFAULT_MAX_RATIO,
        }
    }
    /// Severity adjustment for one finding code under this policy.
    /// Escalations make context-critical warnings block at the
    /// preset threshold; the linux preset demotes Windows-only
    /// warnings to info so they do not warn on a Linux gate.
    fn adjust(self, code: &str, sev: Severity) -> Severity {
        let escalate: &[&str] = match self {
            Policy::Strict => &[
                "NESTED_ARCHIVE",
                "NESTED_LIMIT",
                "GZIP_INNER_UNKNOWN",
                "BZIP2_INNER_UNKNOWN",
                "ENCODING_LEGACY",
                "EXECUTABLE",
                "ENCRYPTED",
                "DUPLICATE_ENTRY",
                "CASE_COLLISION",
                "WINDOWS_RESERVED",
                "LONG_PATH",
                "UNSUPPORTED_ENTRY",
                "VCS_METADATA",
                "AUTORUN_CONFIG",
                "CREDENTIAL_PLANT",
                "AGENT_CONFIG_PLANT",
                "TOOL_CONFIG_PLANT",
            ],
            Policy::Windows => &["WINDOWS_RESERVED", "LONG_PATH", "CASE_COLLISION"],
            Policy::Linux => &["SYMLINK", "HARDLINK"],
            Policy::Agent => &[
                "NESTED_ARCHIVE",
                "NESTED_LIMIT",
                "GZIP_INNER_UNKNOWN",
                "BZIP2_INNER_UNKNOWN",
                "ENCODING_LEGACY",
                "EXECUTABLE",
                "ENCRYPTED",
                "VCS_METADATA",
                "AUTORUN_CONFIG",
                "CREDENTIAL_PLANT",
                "AGENT_CONFIG_PLANT",
                "TOOL_CONFIG_PLANT",
            ],
            Policy::Release => &[
                "DUPLICATE_ENTRY",
                "CASE_COLLISION",
                "ENCODING_LEGACY",
                "NESTED_ARCHIVE",
                "NESTED_LIMIT",
                "GZIP_INNER_UNKNOWN",
                "BZIP2_INNER_UNKNOWN",
                "VCS_METADATA",
                "AUTORUN_CONFIG",
                "CREDENTIAL_PLANT",
                "AGENT_CONFIG_PLANT",
                "TOOL_CONFIG_PLANT",
            ],
            _ => &[],
        };
        if escalate.contains(&code) && sev == Severity::Warn {
            return Severity::High;
        }
        if self == Policy::Linux
            && matches!(code, "WINDOWS_RESERVED" | "LONG_PATH")
            && sev == Severity::Warn
        {
            return Severity::Info;
        }
        // Case collisions only bite on case-insensitive filesystems;
        // the linux preset treats them as informational (extract
        // --policy linux likewise allows case-differing entries).
        if self == Policy::Linux && code == "CASE_COLLISION" {
            return Severity::Info;
        }
        // Same reasoning for Unicode normalization collisions:
        // they bite on normalization-insensitive filesystems
        // (APFS/HFS+), not on a typical Linux filesystem.
        if self == Policy::Linux && code == "NORMALIZATION_COLLISION" {
            return Severity::Info;
        }
        // Windows trailing-dot/space collisions only bite where
        // Win32 strips those characters (extract --policy linux
        // likewise allows such pairs as distinct files).
        if self == Policy::Linux && code == "WINDOWS_NAME_COLLISION" {
            return Severity::Info;
        }
        sev
    }
}

/// Auditable encoding guess for ENCODING_LEGACY findings: the raw
/// name bytes, the guessed encoding, a heuristic confidence in
/// [0,1] (score-margin based, not a probability), and alternatives.
struct EncodingAudit {
    raw_hex: String,
    guess: Option<&'static str>,
    confidence: f64,
    alternatives: Vec<&'static str>,
}

struct Finding {
    severity: Severity,
    code: &'static str,
    entry: String,
    message: String,
    suggestion: String,
    preview: Option<String>,
    encoding: Option<EncodingAudit>,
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
            encoding: None,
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
    /// Link target could not be read/verified (ZIP data region
    /// unreadable, encrypted, unsupported method, oversize, or an
    /// empty TAR linkname): reported high, never assumed internal.
    link_target_unknown: bool,
    encrypted: bool,
    compressed: u64,
    uncompressed: u64,
    /// Unix mode bits (ZIP external attrs / TAR mode field); 0 if absent.
    mode: u64,
    /// Regular file (not dir/link/special/unknown type).
    is_regular: bool,
    /// ZIP central-directory facts for nested reading / extraction.
    zip_method: u16,
    zip_crc: u32,
    zip_flags: u16,
    zip_local_offset: u64,
    /// Captured body for nested-archive recursion (TAR/tar.gz/gzip
    /// entries whose name looks like an archive, size-capped).
    captured_body: Option<Vec<u8>>,
    /// Why a nested-looking body was not captured (too_large|budget).
    body_unavailable: Option<&'static str>,
}

/// What was actually checked, so `ok` cannot be misread as "safe
/// to extract". Values: checked | not_checked | outer_only |
/// declared_only | not_applicable | none.
#[derive(Clone, Copy)]
struct Coverage {
    structure: &'static str,
    contents: &'static str,
    crc: &'static str,
    nested_archives: &'static str,
    sizes: &'static str,
}

fn coverage_for(format: &str) -> Coverage {
    match format {
        "zip" => Coverage {
            structure: "checked",
            contents: "not_checked",
            crc: "not_checked",
            nested_archives: "not_checked",
            sizes: "declared_only",
        },
        "tar" => Coverage {
            structure: "checked",
            contents: "not_checked",
            crc: "not_applicable",
            nested_archives: "not_checked",
            sizes: "declared_only",
        },
        "tar.gz" => Coverage {
            structure: "checked",
            contents: "not_checked",
            crc: "checked",
            nested_archives: "not_checked",
            sizes: "measured_stream",
        },
        "tar.bz2" => Coverage {
            structure: "checked",
            contents: "not_checked",
            crc: "checked",
            nested_archives: "not_checked",
            sizes: "measured_stream",
        },
        "bzip2" => Coverage {
            structure: "outer_only",
            contents: "not_checked",
            crc: "checked",
            nested_archives: "not_checked",
            sizes: "measured_stream",
        },
        "gzip" => Coverage {
            // Whole stream decompressed in memory to tell tar from
            // non-tar and to verify CRC/ISIZE; inner contents are
            // still not inspected.
            structure: "outer_only",
            contents: "not_checked",
            crc: "checked",
            nested_archives: "not_checked",
            sizes: "measured_stream",
        },
        _ => Coverage {
            structure: "none",
            contents: "not_checked",
            crc: "not_checked",
            nested_archives: "not_checked",
            sizes: "none",
        },
    }
}

/// Recursive nested-archive checking options (check + extract gate).
/// Default on: depth 3 nested levels, each nested archive body at
/// most 64 MiB, 256 MiB total inspected, at most 128 nested
/// archives — a recursion bomb hits the budget and is reported
/// unchecked (NESTED_LIMIT), never silently passed.
#[derive(Clone, Copy)]
pub(crate) struct NestedOpts {
    pub enabled: bool,
    pub max_depth: u32,
}
impl Default for NestedOpts {
    fn default() -> Self {
        NestedOpts {
            enabled: true,
            max_depth: 3,
        }
    }
}
pub(crate) const NESTED_PER_ARCHIVE_CAP: u64 = 64 * 1024 * 1024;
pub(crate) const NESTED_TOTAL_BUDGET: u64 = 256 * 1024 * 1024;
pub(crate) const NESTED_MAX_ARCHIVES: u32 = 128;
/// Memory bound for bodies captured while streaming tar/tar.gz.
pub(crate) const NESTED_CAPTURE_BUDGET: usize = 128 * 1024 * 1024;

pub(crate) struct NestedBudget {
    remaining_bytes: u64,
    remaining_archives: u32,
}
impl NestedBudget {
    pub(crate) fn new() -> Self {
        NestedBudget {
            remaining_bytes: NESTED_TOTAL_BUDGET,
            remaining_archives: NESTED_MAX_ARCHIVES,
        }
    }
}

/// Resource budget for one check run: hard ceilings so a hostile
/// archive cannot make the gate itself burn unbounded CPU, memory
/// or output. Exceeding any ceiling is a high BUDGET_EXCEEDED
/// finding (never a silent ok). Defaults follow the policy preset;
/// every ceiling has a CLI override. A time limit of 0 disables
/// the wall-clock ceiling (the other ceilings still apply).
#[derive(Clone, Copy)]
pub(crate) struct Budget {
    pub max_input_bytes: u64,
    pub max_entries: u64,
    pub max_depth: u32,
    pub max_links: u64,
    pub max_findings: u64,
    pub max_report_bytes: u64,
    pub time_limit_ms: u64,
    pub max_verify_output: u64,
}

impl Budget {
    pub(crate) fn for_policy(policy: Policy) -> Budget {
        match policy {
            Policy::Strict | Policy::StrictCi | Policy::Agent => Budget {
                max_input_bytes: MAX_FILE_BYTES,
                max_entries: 100_000,
                max_depth: 32,
                max_links: 10_000,
                max_findings: 2_000,
                max_report_bytes: 4 * 1024 * 1024,
                time_limit_ms: 30_000,
                max_verify_output: 1024 * 1024 * 1024,
            },
            Policy::Release => Budget {
                max_input_bytes: MAX_FILE_BYTES,
                max_entries: 200_000,
                max_depth: 32,
                max_links: 10_000,
                max_findings: 2_000,
                max_report_bytes: 4 * 1024 * 1024,
                time_limit_ms: 60_000,
                max_verify_output: 2 * 1024 * 1024 * 1024,
            },
            _ => Budget {
                max_input_bytes: MAX_FILE_BYTES,
                max_entries: MAX_ENTRIES,
                max_depth: 64,
                max_links: 100_000,
                max_findings: 10_000,
                max_report_bytes: 16 * 1024 * 1024,
                time_limit_ms: 120_000,
                max_verify_output: 4 * 1024 * 1024 * 1024,
            },
        }
    }
    /// Effectively unbounded (extract's own limits govern there;
    /// the gate inside extract must not change behaviour).
    pub(crate) fn permissive() -> Budget {
        Budget {
            max_input_bytes: MAX_FILE_BYTES,
            max_entries: MAX_ENTRIES,
            max_depth: u32::MAX,
            max_links: u64::MAX,
            max_findings: u64::MAX,
            max_report_bytes: u64::MAX,
            time_limit_ms: 0,
            max_verify_output: u64::MAX,
        }
    }
}

/// Options threaded through inspection (top level + nested).
#[derive(Clone, Copy)]
pub(crate) struct InspectOpts {
    pub nested: NestedOpts,
    /// Deep mode: read entry data, verify local/central agreement,
    /// actual decompressed size and CRC32 (ZIP), stream sizes
    /// (TAR/tar.gz/gzip). Default off; default check is unchanged.
    pub verify_data: bool,
    pub budget: Budget,
}

impl InspectOpts {
    pub(crate) fn new(nested: NestedOpts, policy: Policy) -> InspectOpts {
        InspectOpts {
            nested,
            verify_data: false,
            budget: Budget::for_policy(policy),
        }
    }
}

/// Mutable per-run state shared across nesting levels: nested
/// budget, wall-clock deadline and cumulative verify-data totals,
/// so recursion cannot reset the ceilings.
pub(crate) struct RunState {
    nested: NestedBudget,
    deadline: Option<Instant>,
    verify_output_used: u64,
    time_exceeded_reported: bool,
}

impl RunState {
    pub(crate) fn new(budget: &Budget) -> RunState {
        RunState {
            nested: NestedBudget::new(),
            deadline: if budget.time_limit_ms > 0 {
                Some(Instant::now() + Duration::from_millis(budget.time_limit_ms))
            } else {
                None
            },
            verify_output_used: 0,
            time_exceeded_reported: false,
        }
    }
    fn over_time(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }
}

/// What `--verify-data` actually read and verified, so the report
/// records real bytes instead of declared numbers.
#[derive(Clone, Copy, Default)]
pub(crate) struct VerifyStats {
    pub entries_verified: u64,
    pub entries_unverified: u64,
    /// Compressed bytes actually read from entry data regions
    /// (whole-archive bytes for TAR/tar.gz/gzip streams).
    pub bytes_read: u64,
    /// Decompressed bytes actually produced and CRC/size-checked.
    pub decompressed_bytes: u64,
}

pub(crate) struct Report {
    file: String,
    format: &'static str, // zip | tar | tar.gz | gzip | unsupported | unknown
    entries: u64,
    total_uncompressed: u64,
    total_compressed: u64,
    findings: Vec<Finding>,
    /// 不支持的格式：有 finding，但退出码按解析错误走 2。
    exit_override: Option<u8>,
    coverage: Coverage,
    /// Severity at/above which the gate fails (exit 1). Default
    /// high; --fail-on / MCP fail_on may move it.
    fail_on: Severity,
    policy: &'static str,
    /// Nested archives recursively checked / left unchecked.
    nested_checked: u64,
    nested_unchecked: u64,
    /// Deep-mode (--verify-data) accounting; None in default mode.
    verify: Option<VerifyStats>,
    /// External content-scan accounting (not_requested by default).
    content_scan: scan::ContentScan,
}

impl Report {
    /// Apply a policy preset: record it, adjust finding severities,
    /// and set the gate threshold (explicit --fail-on wins).
    pub(crate) fn apply_policy(&mut self, policy: Policy, explicit_fail_on: Option<Severity>) {
        self.policy = policy.as_str();
        self.fail_on = explicit_fail_on.unwrap_or_else(|| policy.fail_on());
        for f in &mut self.findings {
            f.severity = policy.adjust(f.code, f.severity);
        }
        self.findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    }
    fn verdict(&self) -> &'static str {
        if self.findings.iter().any(|f| f.severity >= self.fail_on) {
            "block"
        } else if self.findings.iter().any(|f| f.severity >= Severity::Warn) {
            "warn"
        } else {
            "ok"
        }
    }
    /// Explicit status that cannot be misread as "safe".
    fn status(&self) -> &'static str {
        if self.exit_override.is_some() || matches!(self.format, "unsupported" | "unknown") {
            "not_checked"
        } else if self.findings.iter().all(|f| f.severity == Severity::Info) {
            "no_structural_findings"
        } else if self
            .findings
            .iter()
            .filter(|f| f.severity > Severity::Info)
            .all(|f| {
                matches!(
                    f.code,
                    "MALWARE_DETECTED"
                        | "YARA_MATCH"
                        | "CONTENT_SCAN_MATCH"
                        | "CONTENT_NOT_SCANNED"
                        | "CONTENT_SCAN_ERROR"
                        | "CONTENT_SCAN_UNAVAILABLE"
                )
            })
        {
            "content_findings_present"
        } else {
            "structural_findings_present"
        }
    }
    pub(crate) fn exit_code(&self) -> u8 {
        if let Some(c) = self.exit_override {
            return c;
        }
        if self.findings.iter().any(|f| f.severity >= self.fail_on) {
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
unpackvet — 解压前体检 + 受控安全解压（Archive preflight & safe extract）

用法:
  unpackvet check <文件> [--json|--sarif] [--policy 预设] [--verify-data] [--content-scan clamav|yara|both] [--max-ratio N] [--fail-on 级别] [--no-nested] [--nested-depth N] [预算上限…] [--lang zh|en]
  unpackvet extract <文件> --to <目录> [--policy strict] [--overwrite] [--json] [--content-scan clamav|yara|both] [--max-files N] [--max-total-size 大小] [--max-file-size 大小] [--max-depth N] [--no-nested] [--lang zh|en]
  unpackvet mcp [--lang zh|en]   MCP 服务器（stdio，只读工具 check_archive）
  unpackvet --help [--lang zh|en]
  unpackvet --version

语言:
  --lang zh|en 显式优先（可放在任意位置，含 --help 与报错时）；
  未指定时跟随 locale（LC_ALL > LC_MESSAGES > LANG，首个非空值含 zh
  为中文，否则英文）。JSON 字段名始终为英文，值随语言。

check（默认，只读）:
  在解压之前只读检查 ZIP / TAR / .tar.gz / .tar.bz2 / 单文件
  gzip/bzip2，永不解压落盘、默认永不写文件。.tar.gz/.tar.bz2 流式
  解压只在内存里过一遍（不落盘），校验流 CRC（gzip 逐成员
  CRC/ISIZE，bzip2 块 CRC+组合 CRC）后按 TAR 全量体检条目；
  单文件 gzip/bzip2 同样整流校验。
  嵌套压缩包默认递归体检（深度 3 层、单包 64 MiB、总量 256 MiB、
  最多 128 个，超限报 NESTED_LIMIT 未查；--no-nested 关闭），
  内层问题以「外层!内层路径」报告。
  检查项: 路径穿越、绝对路径、符号/硬链接、链接写穿、设备/FIFO 等
  特殊文件、setuid/setgid、解压炸弹比例、嵌套包、双扩展名伪装、
  双向文本伪装、控制字符、大小写冲突、Windows 保留名/超长路径、
  重复条目、加密条目、老式编码文件名乱码（GBK/Big5/Shift_JIS/EUC-KR 推断预览）。

extract（显式 opt-in，受控安全解压）:
  自己先体检（同 check，含嵌套递归）再解压。同一文件句柄单次读入，
  体检与解压用同一份字节，报告 SHA-256，解压后复读句柄校验哈希；
  解压期间原地篡改会被发现并清理已写文件。
  硬拒绝（任何策略/--fail-on 都不能放行）: 路径穿越、绝对路径、
  符号/硬链接恢复、设备/FIFO/socket、setuid/setgid、加密条目、
  未知条目类型、包内重名。限条目数/总大小/单文件/路径深度
  （声明值预检 + 实际字节写入时强制）。不覆盖已有文件
  （--overwrite 才覆盖；符号链接目标/父目录永远拒绝）。
  ZIP 只支持 stored/deflate 且逐条校验 CRC32；失败清理本次已写
  文件与新建目录（--overwrite 已替换的原文件无法恢复，会明说）。
  推荐: unpackvet extract 包.zip --to ./out --policy strict

选项:
  --json          输出 JSON（给脚本/agent 用）
  --sarif         输出 SARIF 2.1.0（仅 check，给 GitHub code scanning 等用）
  --format 格式   human|json|sarif（与 --json/--sarif 等价，仅 check）
  --policy 预设   策略预设：default|strict|strict-ci|windows|linux|agent|release
                  （打包门禁阈值/膨胀比/个别发现级别；strict 最严：
                  警告即拦截，extract 限额更紧且剥可执行位；
                  显式 --fail-on/--max-ratio 优先于预设）
  --max-ratio N   解压膨胀比上限，超过视为疑似解压炸弹（默认随预设，default 为 100，strict 为 50）
  --fail-on 级别  达到该级别即未通过/退出码 1：info|warn|high|critical（默认随预设，default 为 high，strict 为 warn）
  --verify-data   深度校验：逐条核对 ZIP 本地头与中央目录一致性、实际
                  解压大小与 CRC32（stored/deflate 流式解压、不落盘），
                  TAR/tar.gz/gzip 记录真实读取/解压字节；coverage 与
                  verify_data 字段明示验了什么、没验什么。默认不开启，
                  默认模式不变（ZIP 只看中央目录声明值）
  --max-input-size 大小  输入预算（默认 2GiB；超限不读入、报 BUDGET_EXCEEDED）
  --max-entries N 条目数预算（默认 1000000，strict 100000）
  --max-depth N   check 路径深度预算（默认 64，strict/release 32）
  --max-links N   链接条目数预算（默认 100000，strict 10000）
  --max-findings N 发现数量预算（默认 10000，strict 2000；超限截断并阻断）
  --max-report-size 大小 报告大小预算（默认 16MiB，strict 4MiB；超限截断并阻断）
  --time-limit 秒 / --time-limit-ms 毫秒  时间预算（默认 120 秒，strict 30 秒；
                  0 = 不限时，其余预算仍生效）
  --max-verify-output 大小 深度校验解压输出预算（默认 4GiB，strict 1GiB）
                  以上预算超限一律报高级别 BUDGET_EXCEEDED 并阻断，绝不假 ok；
                  ZIP 符号链接目标会真读数据区解析：逃逸或读不出/无法验证
                  均为高级别（SYMLINK / SYMLINK_UNVERIFIED），默认阻断
  --no-nested     关闭嵌套压缩包递归体检（内层只报警告未查）
  --nested-depth N 嵌套递归深度上限 0-10（默认 3）
  --content-scan clamav|yara|both
                  可选内容扫描联动（默认关；unpackvet 本身不是杀毒
                  软件）：把条目内容写进私有临时目录（0700，生成名、
                  扫完删除——这是 check 唯一写文件的例外，且只在你
                  显式要求时）交给外部 clamscan/yara，结果并入报告与
                  门禁。扫描器缺失/规则缺失报 CONTENT_SCAN_UNAVAILABLE
                  并退出 2，绝不假装干净；加密/超限/内层未单独扫描的
                  条目报 CONTENT_NOT_SCANNED 并阻断（coverage.contents
                  为 partial）；命中报 MALWARE_DETECTED（ClamAV，
                  严重）/ YARA_MATCH（高）。单条目扫描上限 256MiB、
                  总量 512MiB。extract 同样支持：扫描未完成/有命中
                  一律拒绝解压（不写任何文件）
  --yara-rules 文件  YARA 规则文件（--content-scan yara/both 必填）
  --clamscan-path 路径 / --yara-path 路径  指定扫描器程序位置
                  （不在 PATH 时用；默认 clamscan / yara）
  --scan-timeout 秒  单个扫描器超时（默认 300）
  --to 目录       extract 目标目录（必须显式指定，不默认当前目录）
  --overwrite     extract 允许覆盖已有普通文件（符号链接仍拒绝）
  --max-files N   extract 条目数上限（默认随预设：strict/agent 10000，default 100000）
  --max-total-size 大小  extract 解压总大小上限，如 512MiB（默认 strict 512MiB，default 2GiB）
  --max-file-size 大小   extract 单文件上限（默认 strict 256MiB，default 1GiB）
  --max-depth N   extract 路径深度上限（默认 strict 16，default 32）
  --lang zh|en    界面语言（默认跟随 locale）

严重程度: 严重 critical > 高 high > 警告 warn > 提示 info。
结论: 通过（ok）/ 警告（warn）/ 未通过（block）。ok 不等于安全：
默认不扫描文件内容查恶意软件（--content-scan 是外部工具联动，
结论来自外部扫描器），extract 也不是杀毒软件。

退出码:
  0  check 通过或只有警告；extract 已解压
  1  check 未通过（有达到 --fail-on 的问题）；extract 拒绝解压（没写任何文件）
  2  用法错误、文件无法解析、格式不支持；extract 失败（已清理本次写入）

支持: ZIP、未压缩 TAR、.tar.gz/.tgz、.tar.bz2/.tbz2、单文件
gzip/bzip2（check 与 extract 均可；bzip2 块 CRC+组合 CRC 全校验，
拼接多流按序解、尾部垃圾拒绝；旧式随机化块明确拒绝）。
不支持: RAR、7z、xz/zstd 压缩 tar（明确报 UNSUPPORTED_FORMAT，不假装支持）
";

const HELP_EN: &str = "\
unpackvet — vet an archive before you extract it, or extract it under control

USAGE:
  unpackvet check <file> [--json|--sarif] [--policy PRESET] [--verify-data] [--content-scan clamav|yara|both] [--max-ratio N] [--fail-on LEVEL] [--no-nested] [--nested-depth N] [budget limits…] [--lang zh|en]
  unpackvet extract <file> --to <dir> [--policy strict] [--overwrite] [--json] [--content-scan clamav|yara|both] [--max-files N] [--max-total-size SIZE] [--max-file-size SIZE] [--max-depth N] [--no-nested] [--lang zh|en]
  unpackvet mcp [--lang zh|en]   MCP server over stdio (read-only tool: check_archive)
  unpackvet --help [--lang zh|en]
  unpackvet --version

LANGUAGE:
  --lang zh|en wins (any position, including --help and errors);
  without it the locale decides (LC_ALL > LC_MESSAGES > LANG, first
  non-empty value; containing zh means Chinese, otherwise English).
  JSON field names always stay English; values follow the language.

CHECK (default, read-only):
  Read-only check of ZIP / TAR / .tar.gz / .tar.bz2 / single-file
  gzip/bzip2 before extraction. Never extracts to disk and by
  default never writes files. A .tar.gz/.tar.bz2 is
  stream-decompressed in memory only (stream CRCs verified: gzip
  CRC/ISIZE per member, bzip2 block + combined CRC) and its entries
  are vetted as TAR; a single-file gzip/bzip2 is likewise fully
  stream-verified. Nested archives are checked
  recursively by default (depth 3, 64 MiB per archive, 256 MiB
  total, at most 128 archives; over-limit inners are reported
  NESTED_LIMIT unchecked; --no-nested turns recursion off), with
  inner findings reported as outer!inner paths. Checks: path
  traversal, absolute paths, symlinks/hardlinks, write-through-link
  entries, device/FIFO special files, setuid/setgid bits,
  decompression-bomb ratios, nested archives, double-extension
  disguises, bidirectional-text spoofing, control characters, case
  collisions, Windows reserved names and over-long paths, duplicate
  entries, encrypted entries, and legacy-encoding
  (GBK/Big5/Shift_JIS/EUC-KR) filename mojibake with a preview.

EXTRACT (explicit opt-in, controlled safe extraction):
  Vets the archive itself first (same rules as check, nested
  recursion included), then extracts. The archive is read once
  through one handle; checking and extraction use the identical
  bytes, the SHA-256 is reported, and the handle is re-read after
  writing to verify the hash — in-place tampering mid-extraction
  is detected and extracted files are removed.
  Hard refusals (no policy or --fail-on can waive them): path
  traversal, absolute paths, symlink/hardlink restoration,
  device/FIFO/socket entries, setuid/setgid, encrypted entries,
  unknown entry types, duplicate paths. Limits on entry count,
  total bytes, per-file bytes and path depth (declared sizes
  pre-checked, actual bytes enforced while writing). Existing
  files are not overwritten unless --overwrite; symlinked targets
  or parents are always refused. ZIP is stored/deflate only with
  per-entry CRC32 verification. On failure, files/directories this
  run created are removed (originals replaced under --overwrite
  cannot be restored and are named in the report).
  Recommended: unpackvet extract archive.zip --to ./out --policy strict

OPTIONS:
  --json          Emit JSON (for scripts/agents)
  --sarif         Emit SARIF 2.1.0 (check only; GitHub code scanning etc.)
  --format FMT    human|json|sarif (same as --json/--sarif; check only)
  --policy PRESET Policy preset: default|strict|strict-ci|windows|
                  linux|agent|release (bundles gate threshold, ratio
                  ceiling and per-code severity adjustments; strict
                  is the strictest: warnings block, extract limits
                  are tighter and executable bits are stripped;
                  explicit --fail-on/--max-ratio win over the preset)
  --max-ratio N   Decompression-ratio ceiling (default follows the
                  preset; 100 for default, 50 for strict)
  --fail-on LEVEL Fail (exit 1) at or above this severity:
                  info|warn|high|critical (default follows the
                  preset; high for default, warn for strict)
  --verify-data   Deep verification: per entry, ZIP local header vs
                  central directory agreement, actual decompressed
                  size and CRC32 (stored/deflate, streamed, never
                  written to disk); TAR/tar.gz/gzip record real bytes
                  read/decompressed. coverage and verify_data state
                  exactly what was and was not verified. Off by
                  default; default mode is unchanged (ZIP declared
                  values only)
  --max-input-size SIZE  Input budget (default 2GiB; over-limit input
                  is not read and reports BUDGET_EXCEEDED)
  --max-entries N Entry-count budget (default 1000000, strict 100000)
  --max-depth N   Check path-depth budget (default 64, strict/release 32)
  --max-links N   Link-entry budget (default 100000, strict 10000)
  --max-findings N Finding-count budget (default 10000, strict 2000;
                  over-limit truncates and blocks)
  --max-report-size SIZE Report-size budget (default 16MiB, strict
                  4MiB; over-limit truncates and blocks)
  --time-limit SEC / --time-limit-ms MS  Time budget (default 120s,
                  strict 30s; 0 disables the clock, other budgets stay)
  --max-verify-output SIZE Deep-verification output budget (default
                  4GiB, strict 1GiB). Any budget breach is a high
                  BUDGET_EXCEEDED and blocks — never a silent ok.
                  ZIP symlink targets are really read from the data
                  region: escaping or unreadable/unverifiable targets
                  are high (SYMLINK / SYMLINK_UNVERIFIED) and block
                  by default
  --no-nested     Turn off recursive nested-archive checking
                  (inners are reported as unchecked warnings)
  --nested-depth N Nested recursion depth limit 0-10 (default 3)
  --content-scan clamav|yara|both
                  Optional external content scanning (off by
                  default; unpackvet itself is not antivirus):
                  entry contents are written to a private temp
                  directory (0700, generated names, deleted after
                  scanning — the one documented exception to
                  check's no-write rule, only when you ask) and
                  handed to external clamscan/yara; results fold
                  into the report and gate. A missing scanner or
                  rules file is CONTENT_SCAN_UNAVAILABLE with exit
                  2, never a pretend-clean; encrypted/over-cap/
                  inner-not-separately-scanned entries are
                  CONTENT_NOT_SCANNED and block (coverage.contents
                  partial); matches are MALWARE_DETECTED (ClamAV,
                  critical) / YARA_MATCH (high). Scan caps:
                  256 MiB per entry, 512 MiB total. extract accepts
                  the same flags and refuses to extract on any
                  incomplete scan or match (nothing written)
  --yara-rules FILE  YARA rules file (required for yara/both)
  --clamscan-path PATH / --yara-path PATH  Scanner program location
                  (when not on PATH; defaults clamscan / yara)
  --scan-timeout SECS  Per-scanner timeout (default 300)
  --to DIR        Extract destination (required, explicit; never
                  defaults to the current directory)
  --overwrite     Extract may replace existing regular files
                  (symlinks are still refused)
  --max-files N   Extract entry-count limit (preset default:
                  strict/agent 10000, default 100000)
  --max-total-size SIZE  Extract total-size limit, e.g. 512MiB
                  (strict 512MiB, default 2GiB)
  --max-file-size SIZE   Extract per-file limit (strict 256MiB,
                  default 1GiB)
  --max-depth N   Extract path-depth limit (strict 16, default 32)
  --lang zh|en    Interface language (default: follow the locale)

SEVERITY: critical > high > warn > info.
Verdict: ok (pass) / warn / block. ok does not mean safe: contents
are not scanned for malware by default (--content-scan delegates to
an external scanner), and extract is not antivirus.

EXIT CODES:
  0  Check passed or warnings only; extract succeeded
  1  Check blocked (findings at/above --fail-on); extract refused
     (nothing was written)
  2  Usage error, unparseable file, or unsupported format; extract
     failed (this run's writes were cleaned up)

Supported: ZIP, uncompressed TAR, .tar.gz/.tgz, .tar.bz2/.tbz2,
single-file gzip/bzip2 (check and extract; bzip2 block + combined
CRCs fully verified, concatenated streams decoded in sequence,
trailing garbage rejected, legacy randomised blocks refused).
Not supported: RAR, 7z, xz/zstd-compressed tar (reported explicitly
as UNSUPPORTED_FORMAT, never pretended checked).
";

#[derive(Clone, Copy, PartialEq, Eq)]
enum OutFormat {
    Human,
    Json,
    Sarif,
}

struct Opts {
    file: String,
    format: OutFormat,
    max_ratio: Option<f64>,
    fail_on: Option<Severity>,
    policy: Policy,
    lang: Lang,
    nested: NestedOpts,
    verify_data: bool,
    budget: Budget,
    scan: scan::ScanOpts,
}

enum Cli {
    Run(Opts),
    Extract(extract::ExtractOpts),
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
        "extract" => return extract::parse_extract_cli(&args[1..], lang),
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
    // Normalise --flag=value for the budget/verify value flags.
    let args: Vec<String> = args
        .iter()
        .flat_map(|a| {
            const VALUE_FLAGS: &[&str] = &[
                "--max-input-size",
                "--max-entries",
                "--max-depth",
                "--max-links",
                "--max-findings",
                "--max-report-size",
                "--time-limit",
                "--time-limit-ms",
                "--max-verify-output",
                "--content-scan",
                "--yara-rules",
                "--clamscan-path",
                "--yara-path",
                "--scan-timeout",
            ];
            for f in VALUE_FLAGS {
                if let Some(v) = a.strip_prefix(&format!("{f}=")) {
                    return vec![f.to_string(), v.to_string()];
                }
            }
            vec![a.clone()]
        })
        .collect();
    let mut file: Option<String> = None;
    let mut format: Option<OutFormat> = None;
    let mut verify_data = false;
    let mut budget_over: Vec<(&'static str, u64)> = Vec::new();
    let mut max_ratio: Option<f64> = None;
    let mut fail_on: Option<Severity> = None;
    let mut policy = Policy::Default;
    let mut nested = NestedOpts::default();
    let mut scan_opts = scan::ScanOpts::default();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--json" | "--sarif" => {
                let want = if args[i] == "--json" {
                    OutFormat::Json
                } else {
                    OutFormat::Sarif
                };
                if format.is_some_and(|f| f != want) {
                    return Cli::Error(
                        pick(
                            lang,
                            "--json 与 --sarif 不能同时用，选一种输出格式",
                            "--json and --sarif cannot be combined; pick one output format",
                        )
                        .into(),
                        lang,
                    );
                }
                format = Some(want);
            }
            "--format" => {
                i += 1;
                let parsed = args
                    .get(i)
                    .and_then(|v| match v.to_ascii_lowercase().as_str() {
                        "human" => Some(OutFormat::Human),
                        "json" => Some(OutFormat::Json),
                        "sarif" => Some(OutFormat::Sarif),
                        _ => None,
                    });
                match parsed {
                    Some(f) => format = Some(f),
                    None => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--format 只接受 human|json|sarif",
                                "--format expects human|json|sarif",
                            )
                            .into(),
                            lang,
                        )
                    }
                }
            }
            s if s.starts_with("--format=") => {
                match s["--format=".len()..].to_ascii_lowercase().as_str() {
                    "human" => format = Some(OutFormat::Human),
                    "json" => format = Some(OutFormat::Json),
                    "sarif" => format = Some(OutFormat::Sarif),
                    _ => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--format 只接受 human|json|sarif",
                                "--format expects human|json|sarif",
                            )
                            .into(),
                            lang,
                        )
                    }
                }
            }
            "--policy" => {
                i += 1;
                match args.get(i).and_then(|v| Policy::parse(v)) {
                    Some(v) => policy = v,
                    None => return Cli::Error(
                        pick(
                            lang,
                            "--policy 只接受 default|strict|strict-ci|windows|linux|agent|release",
                            "--policy expects default|strict|strict-ci|windows|linux|agent|release",
                        )
                        .into(),
                        lang,
                    ),
                }
            }
            s if s.starts_with("--policy=") => {
                match Policy::parse(&s["--policy=".len()..]) {
                    Some(v) => policy = v,
                    None => return Cli::Error(
                        pick(
                            lang,
                            "--policy 只接受 default|strict|strict-ci|windows|linux|agent|release",
                            "--policy expects default|strict|strict-ci|windows|linux|agent|release",
                        )
                        .into(),
                        lang,
                    ),
                }
            }
            "--no-nested" => nested.enabled = false,
            "--nested" => nested.enabled = true,
            "--nested-depth" => {
                i += 1;
                match args
                    .get(i)
                    .and_then(|v| v.parse::<u32>().ok())
                    .filter(|n| *n <= 10)
                {
                    Some(n) => nested.max_depth = n,
                    None => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--nested-depth 只接受 0-10 的整数",
                                "--nested-depth expects an integer 0-10",
                            )
                            .into(),
                            lang,
                        )
                    }
                }
            }
            s if s.starts_with("--nested-depth=") => {
                match s["--nested-depth=".len()..]
                    .parse::<u32>()
                    .ok()
                    .filter(|n| *n <= 10)
                {
                    Some(n) => nested.max_depth = n,
                    None => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--nested-depth 只接受 0-10 的整数",
                                "--nested-depth expects an integer 0-10",
                            )
                            .into(),
                            lang,
                        )
                    }
                }
            }
            "--verify-data" => verify_data = true,
            flag @ ("--max-input-size"
            | "--max-entries"
            | "--max-depth"
            | "--max-links"
            | "--max-findings"
            | "--max-report-size"
            | "--time-limit"
            | "--time-limit-ms"
            | "--max-verify-output") => {
                let flag: &'static str = match flag {
                    "--max-input-size" => "--max-input-size",
                    "--max-entries" => "--max-entries",
                    "--max-depth" => "--max-depth",
                    "--max-links" => "--max-links",
                    "--max-findings" => "--max-findings",
                    "--max-report-size" => "--max-report-size",
                    "--time-limit" => "--time-limit",
                    "--time-limit-ms" => "--time-limit-ms",
                    _ => "--max-verify-output",
                };
                i += 1;
                let raw = args.get(i).cloned();
                let parsed = raw.as_deref().and_then(|v| {
                    if matches!(
                        flag,
                        "--max-input-size" | "--max-report-size" | "--max-verify-output"
                    ) {
                        extract::parse_size(v)
                    } else {
                        v.parse::<u64>().ok()
                    }
                });
                match parsed {
                    Some(n) => budget_over.push((flag, n)),
                    None => {
                        return Cli::Error(
                            if lang.is_zh() {
                                format!("{flag} 需要一个非负整数或大小（如 512MiB）")
                            } else {
                                format!("{flag} needs a non-negative integer or size (e.g. 512MiB)")
                            },
                            lang,
                        )
                    }
                }
            }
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
                    Ok(n) if n > 0.0 && n.is_finite() => max_ratio = Some(n),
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
                    Ok(n) if n > 0.0 && n.is_finite() => max_ratio = Some(n),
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
            "--fail-on" => {
                i += 1;
                match args.get(i).and_then(|v| Severity::parse(v)) {
                    Some(v) => fail_on = Some(v),
                    None => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--fail-on 只接受 info|warn|high|critical",
                                "--fail-on expects info|warn|high|critical",
                            )
                            .into(),
                            lang,
                        )
                    }
                }
            }
            s if s.starts_with("--fail-on=") => match Severity::parse(&s["--fail-on=".len()..]) {
                Some(v) => fail_on = Some(v),
                None => {
                    return Cli::Error(
                        pick(
                            lang,
                            "--fail-on 只接受 info|warn|high|critical",
                            "--fail-on expects info|warn|high|critical",
                        )
                        .into(),
                        lang,
                    )
                }
            },
            "--content-scan" => {
                i += 1;
                match args.get(i).and_then(|v| scan::ScanKind::parse(v)) {
                    Some(k) => scan_opts.kind = Some(k),
                    None => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--content-scan 只接受 clamav|yara|both（外部扫描器联动，默认不扫描）",
                                "--content-scan expects clamav|yara|both (external scanner integration; off by default)",
                            )
                            .into(),
                            lang,
                        )
                    }
                }
            }
            "--yara-rules" => {
                i += 1;
                match args.get(i) {
                    Some(v) => scan_opts.yara_rules = Some(v.clone()),
                    None => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--yara-rules 后面需要规则文件路径",
                                "--yara-rules needs a rules file path",
                            )
                            .into(),
                            lang,
                        )
                    }
                }
            }
            "--clamscan-path" => {
                i += 1;
                match args.get(i) {
                    Some(v) => scan_opts.clamscan_path = Some(v.clone()),
                    None => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--clamscan-path 后面需要 clamscan 路径",
                                "--clamscan-path needs the clamscan path",
                            )
                            .into(),
                            lang,
                        )
                    }
                }
            }
            "--yara-path" => {
                i += 1;
                match args.get(i) {
                    Some(v) => scan_opts.yara_path = Some(v.clone()),
                    None => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--yara-path 后面需要 yara 路径",
                                "--yara-path needs the yara path",
                            )
                            .into(),
                            lang,
                        )
                    }
                }
            }
            "--scan-timeout" => {
                i += 1;
                match args
                    .get(i)
                    .and_then(|v| v.parse::<u64>().ok())
                    .filter(|n| (1..=86400).contains(n))
                {
                    Some(n) => scan_opts.timeout_secs = n,
                    None => {
                        return Cli::Error(
                            pick(
                                lang,
                                "--scan-timeout 只接受 1-86400 的秒数",
                                "--scan-timeout expects seconds in 1-86400",
                            )
                            .into(),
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
    if let Err(msg) = scan_opts.validate(lang) {
        return Cli::Error(msg, lang);
    }
    match file {
        Some(file) => {
            let mut budget = Budget::for_policy(policy);
            for (flag, n) in budget_over {
                match flag {
                    "--max-input-size" => budget.max_input_bytes = n,
                    "--max-entries" => budget.max_entries = n,
                    "--max-depth" => budget.max_depth = n.min(u32::MAX as u64) as u32,
                    "--max-links" => budget.max_links = n,
                    "--max-findings" => budget.max_findings = n.max(1),
                    "--max-report-size" => budget.max_report_bytes = n,
                    "--time-limit" => budget.time_limit_ms = n.saturating_mul(1000),
                    "--time-limit-ms" => budget.time_limit_ms = n,
                    "--max-verify-output" => budget.max_verify_output = n,
                    _ => {}
                }
            }
            Cli::Run(Opts {
                file,
                format: format.unwrap_or(OutFormat::Human),
                max_ratio,
                fail_on,
                policy,
                lang,
                nested,
                verify_data,
                budget,
                scan: scan_opts,
            })
        }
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
            eprintln!(
                "{}: {}",
                pick(lang, "用法错误", "usage error"),
                sanitize_terminal(&msg)
            );
            ExitCode::from(2)
        }
        Cli::Run(opts) => ExitCode::from(run(&opts)),
        Cli::Extract(opts) => ExitCode::from(extract::run_extract(&opts)),
        Cli::Mcp(lang) => ExitCode::from(mcp::serve(lang)),
    }
}

fn run(opts: &Opts) -> u8 {
    let max_ratio = opts.max_ratio.unwrap_or_else(|| opts.policy.max_ratio());
    let inspect = InspectOpts {
        nested: opts.nested,
        verify_data: opts.verify_data,
        budget: opts.budget,
    };
    match check_path_full_entries(&opts.file, max_ratio, opts.lang, &inspect) {
        Ok((mut report, entries, data)) => {
            if opts.scan.requested() {
                scan::apply_content_scan(
                    &mut report,
                    &entries,
                    &data,
                    &opts.scan,
                    opts.nested,
                    opts.lang,
                );
            }
            report.apply_policy(opts.policy, opts.fail_on);
            let render = |r: &Report| match opts.format {
                OutFormat::Json => report_json(r),
                OutFormat::Sarif => report_sarif(r),
                OutFormat::Human => report_human(r, opts.lang),
            };
            let mut rendered = render(&report);
            // Report-size budget: drop lowest-severity findings
            // (keeping a BUDGET_EXCEEDED marker) until the rendered
            // report fits; never emit an over-budget report silently.
            if (rendered.len() as u64) > opts.budget.max_report_bytes {
                report
                    .findings
                    .sort_by_key(|f| std::cmp::Reverse(f.severity));
                if !report.findings.iter().any(|f| f.code == "BUDGET_EXCEEDED") {
                    report.findings.insert(
                        0,
                        budget_finding(
                            opts.lang,
                            pick(
                                opts.lang,
                                "报告大小超过预算上限，已截断低级别发现（结论按未通过处理）",
                                "report size exceeds the budget limit; lower-severity findings were truncated (verdict blocked)",
                            )
                            .into(),
                        ),
                    );
                }
                while (rendered.len() as u64) > opts.budget.max_report_bytes
                    && report.findings.len() > 1
                {
                    let keep = (report.findings.len() / 2).max(1);
                    report.findings.truncate(keep);
                    rendered = render(&report);
                }
                if (rendered.len() as u64) > opts.budget.max_report_bytes {
                    // Cap below a minimal full report: emit a minimal
                    // valid block report in the requested shape.
                    rendered = match opts.format {
                        OutFormat::Json => "{\"tool\":\"unpackvet\",\"verdict\":\"block\",\"status\":\"not_checked\",\"code\":\"BUDGET_EXCEEDED\",\"message\":\"report size budget exceeded\"}".into(),
                        OutFormat::Sarif => report_sarif(&report),
                        OutFormat::Human => pick(
                            opts.lang,
                            "结论: 未通过——报告大小超过预算上限（BUDGET_EXCEEDED）。\n",
                            "Verdict: BLOCK — report size budget exceeded (BUDGET_EXCEEDED).\n",
                        )
                        .into(),
                    };
                    if opts.format == OutFormat::Sarif
                        && (rendered.len() as u64) > opts.budget.max_report_bytes
                    {
                        report.findings.truncate(1);
                        rendered = render(&report);
                    }
                }
            }
            match opts.format {
                OutFormat::Human => print!("{rendered}"),
                _ => println!("{rendered}"),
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
pub(crate) fn check_path_opts(
    file: &str,
    max_ratio: f64,
    lang: Lang,
    nested: NestedOpts,
) -> Result<Report, String> {
    check_path_full(
        file,
        max_ratio,
        lang,
        &InspectOpts::new(nested, Policy::Default),
    )
}

/// Full check entry: enforces the input-size budget before reading
/// (over-limit input is a BUDGET_EXCEEDED block report, not a read),
/// then inspects under the shared run state (deadline, nested and
/// verify budgets).
pub(crate) fn check_path_full(
    file: &str,
    max_ratio: f64,
    lang: Lang,
    opts: &InspectOpts,
) -> Result<Report, String> {
    Ok(check_path_full_entries(file, max_ratio, lang, opts)?.0)
}

/// Like `check_path_full`, also returning the parsed entries and
/// the exact archive bytes (content scanning materialises entry
/// bodies from the same bytes that were checked).
pub(crate) fn check_path_full_entries(
    file: &str,
    max_ratio: f64,
    lang: Lang,
    opts: &InspectOpts,
) -> Result<(Report, Vec<Entry>, Vec<u8>), String> {
    if let Ok(meta) = fs::metadata(file) {
        if meta.is_file() && meta.len() > opts.budget.max_input_bytes {
            let mut report = Report {
                file: file.to_string(),
                format: "unknown",
                entries: 0,
                total_uncompressed: 0,
                total_compressed: meta.len(),
                findings: vec![budget_finding(
                    lang,
                    if lang.is_zh() {
                        format!(
                            "压缩包输入 {} 超过预算上限 {}，没有读入体检（超限不假装通过）",
                            human_size(meta.len()),
                            human_size(opts.budget.max_input_bytes)
                        )
                    } else {
                        format!(
                            "archive input {} exceeds the budget limit {}; it was not read or checked (over-limit never passes silently)",
                            human_size(meta.len()),
                            human_size(opts.budget.max_input_bytes)
                        )
                    },
                )],
                exit_override: None,
                coverage: coverage_for("unknown"),
                fail_on: Severity::High,
                policy: "default",
                nested_checked: 0,
                nested_unchecked: 0,
                verify: None,
                content_scan: scan::ContentScan::default(),
            };
            report.coverage.structure = "not_checked";
            return Ok((report, Vec::new(), Vec::new()));
        }
    }
    let (_handle, data) = read_archive_once(file, lang)?;
    let mut state = RunState::new(&opts.budget);
    let (report, entries) = inspect_full(file, &data, max_ratio, lang, opts, 0, &mut state)?;
    Ok((report, entries, data))
}

/// Open the archive once and read it fully through that one handle.
/// `extract` keeps the handle and re-reads through it after writing
/// to prove the bytes it extracted are the bytes it checked (an
/// in-place modification mid-extraction changes the hash; a rename
/// replacement cannot affect the already-open handle or the bytes
/// in memory). Returns (handle, bytes).
pub(crate) fn read_archive_once(file: &str, lang: Lang) -> Result<(fs::File, Vec<u8>), String> {
    let path = Path::new(file);
    let mut handle = fs::File::open(path).map_err(|e| {
        if lang.is_zh() {
            format!("打不开这个文件: {e}")
        } else {
            format!("cannot open this file: {e}")
        }
    })?;
    let meta = handle.metadata().map_err(|e| {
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
                "文件太大（{}），unpackvet 只处理 2 GiB 以内的包",
                human_size(meta.len())
            )
        } else {
            format!(
                "file too large ({}); unpackvet only handles archives up to 2 GiB",
                human_size(meta.len())
            )
        });
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    handle
        .by_ref()
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| {
            if lang.is_zh() {
                format!("读不了这个文件: {e}")
            } else {
                format!("cannot read this file: {e}")
            }
        })?;
    if data.len() as u64 > MAX_FILE_BYTES {
        return Err(pick(
            lang,
            "文件太大，unpackvet 只处理 2 GiB 以内的包",
            "file too large; unpackvet only handles archives up to 2 GiB",
        )
        .into());
    }
    if data.is_empty() {
        return Err(pick(
            lang,
            "文件是空的（0 字节），不是压缩包",
            "the file is empty (0 bytes), not an archive",
        )
        .into());
    }
    Ok((handle, data))
}

/// Re-read through the same handle (for the extract TOCTOU check).
pub(crate) fn reread_handle(handle: &mut fs::File) -> Result<Vec<u8>, String> {
    handle.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
    let mut data = Vec::new();
    handle
        .by_ref()
        .take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut data)
        .map_err(|e| e.to_string())?;
    Ok(data)
}

/// Exit-2 JSON payload (CLI `--json` and MCP `isError` share it):
/// a block-verdict report skeleton plus an `error` field.
pub(crate) fn error_report_json(file: &str, msg: &str, policy: Policy) -> String {
    let report = Report {
        file: file.to_string(),
        format: "unknown",
        entries: 0,
        total_uncompressed: 0,
        total_compressed: 0,
        findings: Vec::new(),
        exit_override: Some(2),
        coverage: coverage_for("unknown"),
        fail_on: policy.fail_on(),
        policy: policy.as_str(),
        nested_checked: 0,
        nested_unchecked: 0,
        verify: None,
        content_scan: scan::ContentScan::default(),
    };
    let mut s = report_json(&report);
    s = s.replace("\"verdict\":\"ok\"", "\"verdict\":\"block\"");
    s = s.replace(
        "\"status\":\"no_structural_findings\"",
        "\"status\":\"not_checked\"",
    );
    s.pop();
    s.push_str(&format!(",\"error\":{}}}", json_str(msg)));
    s
}

/// 解析错误：退出码 2。--json 时仍输出合法 JSON，方便 agent 处理。
fn parse_error(opts: &Opts, msg: &str) -> u8 {
    match opts.format {
        OutFormat::Json => {
            println!("{}", error_report_json(&opts.file, msg, opts.policy));
        }
        OutFormat::Sarif => {
            println!("{}", error_report_sarif(&opts.file, msg, opts.policy));
        }
        OutFormat::Human => {
            eprintln!(
                "{}: {}",
                pick(opts.lang, "没法检查", "cannot check"),
                sanitize_terminal(msg)
            );
            eprintln!(
                "{}",
                pick(
                    opts.lang,
                    "（unpackvet 支持 ZIP、TAR、.tar.gz、.tar.bz2 与单文件 gzip/bzip2；RAR/7z/xz/zstd 等会明确报不支持）",
                    "(unpackvet supports ZIP, TAR, .tar.gz, .tar.bz2 and single-file gzip/bzip2; RAR/7z/xz/zstd etc. are reported as unsupported)"
                )
            );
        }
    }
    2
}

// ---------------------------------------------------------------------------
// 格式识别
// ---------------------------------------------------------------------------

/// Full inspection returning the parsed entries too (extract needs
/// them; nested recursion needs their bodies). `depth` is the
/// nesting level of this archive (0 = the file the user named).
pub(crate) fn inspect_full(
    file: &str,
    data: &[u8],
    max_ratio: f64,
    lang: Lang,
    opts: &InspectOpts,
    depth: u32,
    state: &mut RunState,
) -> Result<(Report, Vec<Entry>), String> {
    let (mut report, entries) = inspect_inner(file, data, max_ratio, lang, opts, depth, state)?;
    apply_budget(&mut report, &entries, opts, state, lang);
    Ok((report, entries))
}

fn inspect_inner(
    file: &str,
    data: &[u8],
    max_ratio: f64,
    lang: Lang,
    opts: &InspectOpts,
    depth: u32,
    state: &mut RunState,
) -> Result<(Report, Vec<Entry>), String> {
    let nested = opts.nested;
    if data.starts_with(&[0x1f, 0x8b]) {
        return inspect_gzip(file, data, max_ratio, lang, opts, depth, state);
    }
    if data.starts_with(b"BZh") {
        return inspect_bzip2(file, data, max_ratio, lang, opts, depth, state);
    }
    if let Some((kind_zh, kind_en)) = unsupported_kind(data, file) {
        return Ok((Report {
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
            coverage: coverage_for("unsupported"),
            fail_on: Severity::High,
            policy: "default",
            nested_checked: 0,
            nested_unchecked: 0,
            verify: None,
            content_scan: scan::ContentScan::default(),
        }, Vec::new()));
    }
    if is_zip(data) {
        let entries = parse_zip(data, lang)?;
        let mut report = build_report(file, "zip", &entries, None, max_ratio, lang);
        if opts.verify_data {
            verify_zip_data(&mut report, &entries, data, lang, opts, state);
        }
        process_nested(
            &mut report,
            &entries,
            data,
            max_ratio,
            lang,
            opts,
            depth,
            state,
        );
        return Ok((report, entries));
    }
    if is_tar(data) {
        let capture = nested.enabled && depth < nested.max_depth;
        let entries = parse_tar_capture(data, lang, capture)?;
        let mut report = build_report(
            file,
            "tar",
            &entries,
            Some(data.len() as u64),
            max_ratio,
            lang,
        );
        if opts.verify_data {
            verify_tar_data(&mut report, &entries, data, lang, opts, state);
        }
        process_nested(
            &mut report,
            &entries,
            data,
            max_ratio,
            lang,
            opts,
            depth,
            state,
        );
        return Ok((report, entries));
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
                "名为 .tar.gz 但内容不是 gzip 的文件",
                "a file named .tar.gz whose content is not gzip",
            ),
        ),
        (
            ".tgz",
            (
                "名为 .tgz 但内容不是 gzip 的文件",
                "a file named .tgz whose content is not gzip",
            ),
        ),
        (
            ".tar.bz2",
            (
                "名为 .tar.bz2 但内容不是 bzip2 的文件",
                "a file named .tar.bz2 whose content is not bzip2",
            ),
        ),
        (
            ".tbz2",
            (
                "名为 .tbz2 但内容不是 bzip2 的文件",
                "a file named .tbz2 whose content is not bzip2",
            ),
        ),
        (
            ".bz2",
            (
                "名为 .bz2 但内容不是 bzip2 的文件",
                "a file named .bz2 whose content is not bzip2",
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
        need(pos, 2)?; // FHCRC 占位；真校验在 inflate::gzip_header 里做
    }
    Ok(fname.filter(|n| !n.is_empty()))
}

/// gzip 入口：流式解压（手写 inflate，不落盘、输出有上限、CRC/ISIZE
/// 校验）喂给 tar 流式解析器。内层是 tar -> 按 tar.gz 全量体检条目；
/// 内层不是 tar -> 回到单文件 gzip 外层体检（只报头尾声明值，并
/// 明说内层未检查）。文件名/FNAME 明确是 .tar.gz 却解不出 tar 时
/// 报错退出 2，不降级假装单文件。
/// Decompress a gzip or bzip2 stream into `sink`, returning
/// (decompressed_bytes, stopped_early). Both codecs verify their
/// stream CRCs before reporting success.
fn decompress_stream<F: FnMut(&[u8]) -> inflate::Flow>(
    kind: &str,
    data: &[u8],
    max_out: u64,
    sink: F,
) -> Result<(u64, bool), String> {
    if kind == "gzip" {
        inflate::gunzip(data, max_out, sink).map(|s| (s.decompressed, s.stopped_early))
    } else {
        bzip2::bunzip2(data, max_out, sink).map(|s| (s.decompressed, s.stopped_early))
    }
}

fn inspect_gzip(
    file: &str,
    data: &[u8],
    max_ratio: f64,
    lang: Lang,
    opts: &InspectOpts,
    depth: u32,
    state: &mut RunState,
) -> Result<(Report, Vec<Entry>), String> {
    inspect_stream_tar("gzip", file, data, max_ratio, lang, opts, depth, state)
}

fn inspect_bzip2(
    file: &str,
    data: &[u8],
    max_ratio: f64,
    lang: Lang,
    opts: &InspectOpts,
    depth: u32,
    state: &mut RunState,
) -> Result<(Report, Vec<Entry>), String> {
    inspect_stream_tar("bzip2", file, data, max_ratio, lang, opts, depth, state)
}

/// Shared tar.gz / tar.bz2 / single-file gzip / single-file bzip2
/// inspection: the whole stream is decompressed in memory (CRC
/// verified: gzip CRC/ISIZE per member, bzip2 block + combined
/// CRC), tar content gets full entry vetting, non-tar content gets
/// an outer-layer report with the measured real size.
#[allow(clippy::too_many_arguments)]
fn inspect_stream_tar(
    kind: &str, // "gzip" | "bzip2"
    file: &str,
    data: &[u8],
    max_ratio: f64,
    lang: Lang,
    opts: &InspectOpts,
    depth: u32,
    state: &mut RunState,
) -> Result<(Report, Vec<Entry>), String> {
    let nested = opts.nested;
    let tar_format: &'static str = if kind == "gzip" { "tar.gz" } else { "tar.bz2" };
    let single_format: &'static str = if kind == "gzip" { "gzip" } else { "bzip2" };
    // Decompressed cap: streaming skips bodies, so this bounds CPU,
    // not memory. 4 GiB of tar stream is far beyond a preflight gate;
    // hitting it with a small input is itself bomb evidence.
    const MAX_DECOMPRESSED: u64 = 4 * 1024 * 1024 * 1024;
    let lower = file.to_ascii_lowercase();
    let named_tar = if kind == "gzip" {
        [".tar.gz", ".tgz", ".taz"]
            .iter()
            .any(|e| lower.ends_with(e))
    } else {
        [".tar.bz2", ".tbz2", ".tbz"]
            .iter()
            .any(|e| lower.ends_with(e))
    };
    let fname_tar = kind == "gzip"
        && gzip_fname(data, lang)
            .ok()
            .flatten()
            .map(|n| n.to_ascii_lowercase().ends_with(".tar"))
            .unwrap_or(false);

    let capture_nested = nested.enabled && depth < nested.max_depth;
    let mut parser = TarParser::with_capture(lang, capture_nested);
    // First bytes of the decompressed stream, to recognise a nested
    // archive inside a single-file stream even without a telling name.
    let mut sniff: Vec<u8> = Vec::new();
    // Ratio early-stop: decompressed bytes only grow and the
    // compressed size is the whole file, so once the measured stream
    // passes both the 10 MiB floor and max_ratio x file size, the
    // final ratio is already proven over the limit. Stop there
    // instead of inflating gigabytes just to confirm a bomb; the
    // report then says plainly that the rest was not checked and
    // CRC was not verified (coverage downgraded accordingly).
    let mut seen: u64 = 0;
    let mut bomb_early = false;
    // Never stop early just because the content is not a tar: the
    // whole stream (every member's/block's CRC, trailing bytes) must
    // be verified before a single-file stream may pass, otherwise a
    // corrupt tail or a smuggled later member/stream would false-ok.
    // Stopping is only safe once the parser has an error, because
    // that path already blocks with exit 2.
    let result = decompress_stream(kind, data, MAX_DECOMPRESSED, |chunk| {
        seen += chunk.len() as u64;
        if sniff.len() < 512 {
            let take = (512 - sniff.len()).min(chunk.len());
            sniff.extend_from_slice(&chunk[..take]);
        }
        parser.feed(chunk);
        if parser.error.is_some() {
            inflate::Flow::Stop
        } else if seen >= 10 * 1024 * 1024 && seen as f64 > max_ratio * data.len() as f64 {
            bomb_early = true;
            inflate::Flow::Stop
        } else {
            inflate::Flow::Continue
        }
    });
    match result {
        Ok((decompressed, stopped_early)) => {
            if bomb_early {
                return partial_bomb_report(
                    kind,
                    file,
                    data,
                    &mut parser,
                    seen,
                    max_ratio,
                    lang,
                    true,
                );
            }
            if stopped_early && parser.error.is_none() {
                // Defensive: an unverified tail must never pass.
                return Err(if lang.is_zh() {
                    format!("{kind} 流未完整校验（提前停止），拒绝按已体检处理")
                } else {
                    format!(
                        "the {kind} stream was not fully verified (stopped early); refusing to treat it as checked"
                    )
                });
            }
            if parser.not_tar
                || (parser.entries.is_empty() && parser.zero_blocks == 0 && !parser.saw_any)
            {
                if named_tar || fname_tar {
                    return Err(if lang.is_zh() {
                        format!(
                            "文件名说是 .{tar_format}，但解压后内层不是 tar，文件可能已损坏或被改名"
                        )
                    } else {
                        format!(
                            "the name says .{tar_format} but the decompressed content is not a tar; the file may be corrupt or renamed"
                        )
                    });
                }
                // Single-file stream: outer-layer check only. The
                // stream was fully decompressed in memory (CRC
                // verified) solely to tell tar from non-tar and to
                // measure the real size; the inner contents
                // themselves are not inspected.
                let (mut entry, mut inner_known) = if kind == "gzip" {
                    parse_gzip(file, data, lang)?
                } else {
                    parse_bzip2_entry(file, data)
                };
                entry.uncompressed = decompressed;
                // Nested archive inside a single-file stream (by name
                // or by content magic): capture the inner bytes with
                // a second pass over the same in-memory stream so
                // recursion can vet them. Bounded by the per-archive
                // cap; larger inners are reported unchecked.
                if capture_nested && (is_archive_name(&entry.name) || archive_magic(&sniff)) {
                    if decompressed <= NESTED_PER_ARCHIVE_CAP {
                        let mut body: Vec<u8> = Vec::with_capacity(decompressed as usize);
                        let again =
                            decompress_stream(kind, data, NESTED_PER_ARCHIVE_CAP, |chunk| {
                                body.extend_from_slice(chunk);
                                inflate::Flow::Continue
                            });
                        if again.is_ok() && body.len() as u64 == decompressed {
                            entry.captured_body = Some(body);
                            inner_known = true;
                        } else {
                            entry.body_unavailable = Some("unreadable");
                        }
                    } else {
                        entry.body_unavailable = Some("too_large");
                    }
                }
                let entries = vec![entry];
                let mut report = build_report(
                    file,
                    single_format,
                    &entries,
                    Some(data.len() as u64),
                    max_ratio,
                    lang,
                );
                if !inner_known {
                    report.findings.push(Finding::new(
                        Severity::Warn,
                        if kind == "gzip" {
                            "GZIP_INNER_UNKNOWN"
                        } else {
                            "BZIP2_INNER_UNKNOWN"
                        },
                        "",
                        if lang.is_zh() {
                            format!("这是单文件 {kind}：整条流已校验 CRC 并量出真实解压大小，但只体检了外层（原文件名与大小）；里面到底是什么类型看不出来，内层内容这次没检查到")
                        } else {
                            format!("this is a single-file {kind}: the whole stream was CRC-verified and its real decompressed size measured, but only the outer layer (original name and size) was checked; the inner type is unknown and its contents were not checked")
                        },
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
                if opts.verify_data {
                    report.verify = Some(VerifyStats {
                        entries_verified: 1,
                        entries_unverified: 0,
                        bytes_read: data.len() as u64,
                        decompressed_bytes: decompressed,
                    });
                    report.coverage.sizes = "measured";
                }
                process_nested(
                    &mut report,
                    &entries,
                    data,
                    max_ratio,
                    lang,
                    opts,
                    depth,
                    state,
                );
                return Ok((report, entries));
            }
            if let Some(e) = parser.error.clone() {
                return Err(e);
            }
            let entries = parser.finish()?;
            let mut report = build_report(
                file,
                tar_format,
                &entries,
                Some(data.len() as u64),
                max_ratio,
                lang,
            );
            // Whole-archive ratio from the measured stream (headers
            // and padding included), not just summed entry sizes.
            if decompressed >= 10 * 1024 * 1024
                && (decompressed as f64 / data.len() as f64) > max_ratio
                && !report.findings.iter().any(|f| f.code == "BOMB_RATIO")
            {
                report.findings.push(Finding::new(
                    Severity::High,
                    "BOMB_RATIO",
                    "",
                    if lang.is_zh() {
                        format!(
                            "整个包解压后膨胀约 {:.0} 倍（{} → {}），像解压炸弹",
                            decompressed as f64 / data.len() as f64,
                            human_size(data.len() as u64),
                            human_size(decompressed)
                        )
                    } else {
                        format!(
                            "the whole archive expands about {:.0}x on extraction ({} -> {}), like a decompression bomb",
                            decompressed as f64 / data.len() as f64,
                            human_size(data.len() as u64),
                            human_size(decompressed)
                        )
                    },
                    pick(
                        lang,
                        "不要解压；确认来源和磁盘空间都万无一失再说",
                        "do not extract; only reconsider once the source and free disk space are beyond doubt",
                    ),
                ));
                report
                    .findings
                    .sort_by_key(|f| std::cmp::Reverse(f.severity));
            }
            if opts.verify_data {
                report.verify = Some(VerifyStats {
                    entries_verified: entries.len() as u64,
                    entries_unverified: 0,
                    bytes_read: data.len() as u64,
                    decompressed_bytes: decompressed,
                });
                report.coverage.sizes = "measured";
            }
            process_nested(
                &mut report,
                &entries,
                data,
                max_ratio,
                lang,
                opts,
                depth,
                state,
            );
            Ok((report, entries))
        }
        Err(msg) => {
            if msg.contains("safety cap") {
                return partial_bomb_report(
                    kind,
                    file,
                    data,
                    &mut parser,
                    MAX_DECOMPRESSED,
                    max_ratio,
                    lang,
                    false,
                );
            }
            if parser.not_tar && !named_tar && !fname_tar {
                return Err(if lang.is_zh() {
                    format!("{kind} 解压流损坏：{msg}")
                } else {
                    format!("{kind} stream is corrupt: {msg}")
                });
            }
            Err(if lang.is_zh() {
                format!("{kind}/{tar_format} 解析失败：{msg}")
            } else {
                format!("{kind}/{tar_format} parse failed: {msg}")
            })
        }
    }
}

/// Single-file bzip2 outer entry: bzip2 stores no original filename,
/// so the entry name is the file name minus its .bz2 suffix. The
/// decompressed size is overwritten by the caller with the measured
/// stream size. Returns (entry, inner type known).
fn parse_bzip2_entry(file: &str, data: &[u8]) -> (Entry, bool) {
    let base = file.rsplit(['/', '\\']).next().unwrap_or(file);
    let stem = base
        .strip_suffix(".bz2")
        .or_else(|| base.strip_suffix(".BZ2"))
        .or_else(|| base.strip_suffix(".tbz2"))
        .unwrap_or(base);
    let known = stem.contains('.');
    (
        Entry {
            raw_name: stem.as_bytes().to_vec(),
            is_dir: false,
            is_symlink: false,
            is_hardlink: false,
            special_file: None,
            setuid: false,
            link_target: None,
            link_target_unknown: false,
            encrypted: false,
            compressed: data.len() as u64,
            uncompressed: 0,
            utf8_flag: true,
            name: stem.to_string(),
            mode: 0o644,
            is_regular: true,
            zip_method: 0,
            zip_crc: 0,
            zip_flags: 0,
            zip_local_offset: 0,
            captured_body: None,
            body_unavailable: None,
        },
        known,
    )
}

/// Report for a gzip/bzip2 stream stopped early (proven bomb ratio
/// or the decompressed-size safety cap): only the part seen so far
/// was checked, stream CRCs were not verified, and coverage says so
/// instead of claiming a full check.
#[allow(clippy::too_many_arguments)]
fn partial_bomb_report(
    kind: &str,
    file: &str,
    data: &[u8],
    parser: &mut TarParser,
    seen: u64,
    max_ratio: f64,
    lang: Lang,
    ratio_proven: bool,
) -> Result<(Report, Vec<Entry>), String> {
    let (format, entries) = if parser.not_tar {
        let (mut entry, _) = if kind == "gzip" {
            parse_gzip(file, data, lang)?
        } else {
            parse_bzip2_entry(file, data)
        };
        entry.uncompressed = seen;
        (if kind == "gzip" { "gzip" } else { "bzip2" }, vec![entry])
    } else {
        (
            if kind == "gzip" { "tar.gz" } else { "tar.bz2" },
            std::mem::take(&mut parser.entries),
        )
    };
    let mut report = build_report(
        file,
        format,
        &entries,
        Some(data.len() as u64),
        max_ratio,
        lang,
    );
    report.coverage.crc = "not_checked";
    report.coverage.nested_archives = "partial";
    report.coverage.sizes = "measured_partial";
    if matches!(format, "tar.gz" | "tar.bz2") {
        report.coverage.structure = "partial";
    }
    let message = if ratio_proven {
        if lang.is_zh() {
            format!(
                "解压流已膨胀超过上限 {:.0} 倍（压缩后 {}，已解出 {} 仍未结束），像解压炸弹；已提前停止，只检查到停止处，CRC 未校验，未检查部分不等于没问题",
                max_ratio,
                human_size(data.len() as u64),
                human_size(seen)
            )
        } else {
            format!(
                "the decompressed stream already expands past the {:.0}x limit ({} compressed, {} out and still going), like a decompression bomb; stopped early — only the part up to the stop was checked, CRC was not verified, and the rest is not cleared",
                max_ratio,
                human_size(data.len() as u64),
                human_size(seen)
            )
        }
    } else if lang.is_zh() {
        format!(
            "解压流超过 {} 安全上限仍未结束（压缩后仅 {}），像解压炸弹；只检查到截断处，CRC 未校验，未检查部分不等于没问题",
            human_size(seen),
            human_size(data.len() as u64)
        )
    } else {
        format!(
            "the decompressed stream passed the {} safety cap without ending (compressed size only {}), like a decompression bomb; only the part up to the cut-off was checked, CRC was not verified — the rest is not cleared",
            human_size(seen),
            human_size(data.len() as u64)
        )
    };
    report.findings.retain(|f| f.code != "BOMB_RATIO");
    report.findings.push(Finding::new(
        Severity::Critical,
        "BOMB_RATIO",
        "",
        message,
        pick(
            lang,
            "不要解压；确认来源和磁盘空间都万无一失再说",
            "do not extract; only reconsider once the source and free disk space are beyond doubt",
        ),
    ));
    report
        .findings
        .sort_by_key(|f| std::cmp::Reverse(f.severity));
    Ok((report, entries))
}

/// 单文件 gzip 外层条目：条目名取 FNAME（没有则取文件名的去 .gz
/// 部分）。解压大小由调用方用整流实测值覆盖（ISIZE 声明值只作
/// inflate 校验用，不再当大小来源——伪造 ISIZE 会在校验时报错）。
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
            link_target_unknown: false,
            encrypted: false,
            compressed: data.len() as u64,
            uncompressed: isize,
            utf8_flag: true,
            name,
            mode: 0o644,
            is_regular: true,
            zip_method: 0,
            zip_crc: 0,
            zip_flags: 0,
            zip_local_offset: 0,
            captured_body: None,
            body_unavailable: None,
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
        let method = u16le(data, pos + 10).unwrap_or(0);
        let crc = u32le(data, pos + 16).unwrap_or(0);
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

        let utf8_flag = flags & 0x0800 != 0;
        let (name, _, _, _) = decode_zip_name(&raw_name, utf8_flag);
        let unix_mode = ext_attrs >> 16;
        let is_symlink = unix_mode & 0o170000 == 0o120000;
        let special_file = match unix_mode & 0o170000 {
            0o020000 => Some("char"),
            0o060000 => Some("block"),
            0o010000 => Some("fifo"),
            0o140000 => Some("socket"),
            _ => None,
        };
        let is_dir =
            name.ends_with('/') || name.ends_with('\\') || unix_mode & 0o170000 == 0o040000;
        let is_regular = !is_dir && !is_symlink && special_file.is_none();

        entries.push(Entry {
            name,
            raw_name,
            utf8_flag,
            is_dir,
            is_symlink,
            is_hardlink: false,
            special_file,
            setuid: unix_mode & 0o6000 != 0,
            link_target: None, // filled by resolve_zip_symlink_targets below
            link_target_unknown: false,
            encrypted: flags & 0x0001 != 0,
            compressed,
            uncompressed,
            mode: (unix_mode & 0o7777) as u64,
            is_regular,
            zip_method: method,
            zip_crc: crc,
            zip_flags: flags,
            zip_local_offset: local_offset,
            captured_body: None,
            body_unavailable: None,
        });
        pos = next;
    }
    resolve_zip_symlink_targets(data, &mut entries, lang);
    Ok(entries)
}

/// Read ZIP symlink targets from their data region (stored/deflate,
/// CRC-verified via zip_entry_body) so the escape judgement uses
/// the real target instead of guessing. Anything that cannot be
/// read and verified — encrypted, unsupported method, oversize,
/// corrupt/local-header mismatch, empty, or past the aggregate
/// read cap — is marked unknown and reported high
/// (SYMLINK_UNVERIFIED): an unverifiable target is never assumed
/// to stay inside the archive.
fn resolve_zip_symlink_targets(data: &[u8], entries: &mut [Entry], lang: Lang) {
    const MAX_TARGET_BYTES: u64 = MAX_NAME_BYTES as u64;
    const MAX_TOTAL_TARGET_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_RESOLVED_LINKS: u64 = 100_000;
    let mut total: u64 = 0;
    let mut resolved: u64 = 0;
    for e in entries.iter_mut() {
        if !e.is_symlink {
            continue;
        }
        let readable = !e.encrypted
            && matches!(e.zip_method, 0 | 8)
            && e.uncompressed <= MAX_TARGET_BYTES
            && resolved < MAX_RESOLVED_LINKS
            && total.saturating_add(e.uncompressed) <= MAX_TOTAL_TARGET_BYTES;
        if !readable {
            e.link_target_unknown = true;
            continue;
        }
        resolved += 1;
        total = total.saturating_add(e.uncompressed);
        match zip_entry_body(data, e, MAX_TARGET_BYTES, lang) {
            Ok(body) if !body.is_empty() && !body.contains(&0) => {
                e.link_target = Some(String::from_utf8_lossy(&body).into_owned());
            }
            _ => e.link_target_unknown = true,
        }
    }
}

/// Does a symlink target escape the archive root, resolving `..`
/// against the link's own directory? `dir/link -> ../file` stays
/// inside; `link -> ../file` and absolute targets escape. A target
/// that dips out and back in (`../x/../y` from the root) still
/// escapes at the dip, so the running depth is checked per step.
fn symlink_escapes(entry_name: &str, target: &str) -> bool {
    if is_absolute_path(target) {
        return true;
    }
    let parent = entry_name.replace('\\', "/");
    let parent = parent.trim_end_matches('/');
    let mut depth: i64 = match parent.rfind('/') {
        Some(i) => parent[..i]
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .count() as i64,
        None => 0,
    };
    for comp in target.replace('\\', "/").split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return true;
                }
            }
            _ => depth += 1,
        }
    }
    false
}

/// Hardlink targets name another archive member (root-relative):
/// escape iff absolute or normalising from the root dips below it.
fn hardlink_escapes(target: &str) -> bool {
    symlink_escapes("", target)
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

/// 解码 ZIP 文件名。返回 (展示名, 是否疑似 legacy 编码, 推测编码名,
/// 可审计细节)。无 UTF-8 flag 且含非 ASCII：先看是不是其实是 UTF-8，
/// 否则在 GBK / Big5 / Shift_JIS / EUC-KR 里启发式推断（见
/// legacy_score）。推断只是预览：纯汉字名在几种编码间可能长得一样，
/// 猜错时 preview 会是错的解码，finding 里会明说「推测」，且带原始
/// 字节 hex / 置信度 / 备选编码供审计。置信度由最佳与次佳分数差
/// 映射（启发式，不是概率）。
fn decode_zip_name(
    raw: &[u8],
    utf8_flag: bool,
) -> (String, bool, Option<&'static str>, Option<EncodingAudit>) {
    let raw_hex: String = raw.iter().map(|b| format!("{b:02X}")).collect();
    if raw.iter().all(|b| b.is_ascii()) {
        return (String::from_utf8_lossy(raw).into_owned(), false, None, None);
    }
    if utf8_flag {
        return match std::str::from_utf8(raw) {
            Ok(s) => (s.to_string(), false, None, None),
            // 标了 UTF-8 却不是合法 UTF-8：编码名未知，单独措辞。
            Err(_) => (
                String::from_utf8_lossy(raw).into_owned(),
                true,
                None,
                Some(EncodingAudit {
                    raw_hex,
                    guess: None,
                    confidence: 0.0,
                    alternatives: vec!["GBK", "Big5", "Shift_JIS", "EUC-KR"],
                }),
            ),
        };
    }
    if let Ok(s) = std::str::from_utf8(raw) {
        // 没打 UTF-8 flag 但字节本身是合法 UTF-8：多半是现代工具漏打 flag。
        return (
            s.to_string(),
            true,
            Some("UTF-8"),
            Some(EncodingAudit {
                raw_hex,
                guess: Some("UTF-8"),
                confidence: 0.9,
                alternatives: Vec::new(),
            }),
        );
    }
    // 平局时靠前者胜：GBK 是既有行为与主要用户群，保持优先。
    let candidates: [(&'static str, &'static encoding_rs::Encoding); 4] = [
        ("GBK", encoding_rs::GBK),
        ("Big5", encoding_rs::BIG5),
        ("Shift_JIS", encoding_rs::SHIFT_JIS),
        ("EUC-KR", encoding_rs::EUC_KR),
    ];
    let mut scored: Vec<(&'static str, String, i32)> = candidates
        .iter()
        .map(|(label, enc)| {
            let (decoded, _, had_errors) = enc.decode(raw);
            let score = legacy_score(label, &decoded, had_errors, raw);
            (*label, decoded.into_owned(), score)
        })
        .collect();
    // Stable sort keeps GBK priority on ties.
    scored.sort_by_key(|a| std::cmp::Reverse(a.2));
    let (label, decoded, best) = scored[0].clone();
    let second = scored[1].2;
    let margin = (best - second).max(0) as f64;
    // Margin 0 -> 0.50 (coin flip), grows toward ~0.95. Heuristic.
    let confidence = (0.5 + 0.45 * (1.0 - (-margin / 12.0).exp())).min(0.95);
    let alternatives: Vec<&'static str> = scored[1..]
        .iter()
        .filter(|(_, _, sc)| best - sc <= 12)
        .map(|(l, _, _)| *l)
        .collect();
    (
        decoded,
        true,
        Some(label),
        Some(EncodingAudit {
            raw_hex,
            guess: Some(label),
            confidence,
            alternatives,
        }),
    )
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

/// Streaming tar parser: feed decompressed chunks (tar.gz) or one
/// whole slice (plain tar). Only headers, small pax/longname bodies
/// and (when nested recursion is on) size-capped bodies of entries
/// whose name looks like an archive are retained; other file bodies
/// are counted and skipped, never written to disk by `check`.
struct TarParser {
    lang: Lang,
    entries: Vec<Entry>,
    pending_pax: HashMap<String, String>,
    /// Total key+value bytes held in pending_pax (bounded).
    pending_pax_bytes: usize,
    /// Every non-zero header seen, pax/longname included, so a flood
    /// of extension headers cannot bypass the entry cap.
    headers_seen: u64,
    pending_long_name: Option<String>,
    pending_long_link: Option<String>,
    zero_blocks: u32,
    finished: bool,
    /// First block seen was not a tar header at all (tar.gz probe).
    not_tar: bool,
    saw_any: bool,
    state: TarState,
    error: Option<String>,
    capture_nested: bool,
    capture_budget: usize,
    /// Content-scan pass: capture every regular body (bounded by
    /// capture_per_entry and capture_budget), not just nested
    /// archives. Over-cap bodies are marked body_unavailable so the
    /// scan reports them not scanned.
    capture_all: bool,
    capture_per_entry: u64,
}

enum TarState {
    Header(Vec<u8>),
    Body {
        remaining: u64,           // padded body bytes still to consume
        capture: Option<Vec<u8>>, // pax/longname body (size-capped)
        capture_len: usize,
        header: Box<TarHeader>,
    },
    Done,
}

struct TarHeader {
    name: String,
    size: u64,
    mode: u64,
    typeflag: u8,
    link_target: Option<String>,
    capture_body: bool,
    body_unavailable: Option<&'static str>,
}

impl TarParser {
    fn with_capture(lang: Lang, capture_nested: bool) -> Self {
        TarParser {
            lang,
            entries: Vec::new(),
            pending_pax: HashMap::new(),
            pending_pax_bytes: 0,
            headers_seen: 0,
            pending_long_name: None,
            pending_long_link: None,
            zero_blocks: 0,
            finished: false,
            not_tar: false,
            saw_any: false,
            state: TarState::Header(Vec::with_capacity(512)),
            error: None,
            capture_nested,
            capture_budget: NESTED_CAPTURE_BUDGET,
            capture_all: false,
            capture_per_entry: 0,
        }
    }
    fn with_capture_all(lang: Lang, per_entry_cap: u64, total_budget: usize) -> Self {
        let mut p = TarParser::with_capture(lang, false);
        p.capture_all = true;
        p.capture_per_entry = per_entry_cap;
        p.capture_budget = total_budget;
        p
    }

    fn feed(&mut self, mut data: &[u8]) {
        while !data.is_empty() && self.error.is_none() && !self.not_tar {
            match &mut self.state {
                TarState::Done => {
                    // Zero padding after the EOF blocks is normal
                    // (block-size rounding); any non-zero byte is a
                    // second archive or garbage glued after the end
                    // and must not be silently ignored.
                    if data.iter().any(|&b| b != 0) {
                        self.error = Some(
                            pick(
                                self.lang,
                                "TAR 结束标记之后还有非零数据（疑似拼接的第二个归档或尾部垃圾），拒绝按已体检通过处理",
                                "non-zero data after the TAR end-of-archive marker (a glued-on second archive or trailing garbage); refusing to treat this as checked",
                            )
                            .into(),
                        );
                    }
                    return;
                }
                TarState::Header(buf) => {
                    let take = (512 - buf.len()).min(data.len());
                    buf.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if buf.len() == 512 {
                        let block = std::mem::replace(buf, Vec::with_capacity(512));
                        self.on_header(&block);
                    }
                }
                TarState::Body {
                    remaining,
                    capture,
                    capture_len,
                    ..
                } => {
                    let take = (*remaining).min(data.len() as u64) as usize;
                    if let Some(cap) = capture {
                        let want = (*capture_len).saturating_sub(cap.len()).min(take);
                        cap.extend_from_slice(&data[..want]);
                    }
                    *remaining -= take as u64;
                    data = &data[take..];
                    if *remaining == 0 {
                        let old = std::mem::replace(
                            &mut self.state,
                            TarState::Header(Vec::with_capacity(512)),
                        );
                        if let TarState::Body {
                            capture, header, ..
                        } = old
                        {
                            self.on_body_done(*header, capture.unwrap_or_default());
                        }
                    }
                }
            }
        }
    }

    fn on_header(&mut self, block: &[u8]) {
        let lang = self.lang;
        if block.iter().all(|&b| b == 0) {
            self.saw_any = true;
            self.zero_blocks += 1;
            if self.zero_blocks >= 2 {
                self.finished = true;
                self.state = TarState::Done;
            }
            return;
        }
        if !tar_checksum_ok(block) {
            if !self.saw_any && self.entries.is_empty() {
                // Probe case (gzip content sniffing): not a tar.
                self.not_tar = true;
            } else {
                self.error = Some(if lang.is_zh() {
                    format!(
                        "TAR 第 {} 个头部校验和不对，文件可能已损坏",
                        self.entries.len() + 1
                    )
                } else {
                    format!(
                        "TAR header {} has a bad checksum; the file may be corrupt",
                        self.entries.len() + 1
                    )
                });
            }
            return;
        }
        self.saw_any = true;
        self.zero_blocks = 0;
        self.headers_seen += 1;
        if self.headers_seen > MAX_ENTRIES || self.entries.len() as u64 >= MAX_ENTRIES {
            self.error = Some(if lang.is_zh() {
                format!("TAR 条目数超过安全上限 {MAX_ENTRIES}，拒绝解析")
            } else {
                format!(
                    "TAR entry count exceeds the safety limit of {MAX_ENTRIES}; refusing to parse"
                )
            });
            return;
        }
        let name_raw = tar_field(block, 0, 100);
        let prefix_raw = tar_field(block, 345, 155);
        let name = if !prefix_raw.is_empty() && &block[257..262] == b"ustar" {
            format!(
                "{}/{}",
                String::from_utf8_lossy(prefix_raw),
                String::from_utf8_lossy(name_raw)
            )
        } else {
            String::from_utf8_lossy(name_raw).into_owned()
        };
        let size = match tar_octal(block, 124, 12, lang) {
            Ok(v) => v,
            Err(e) => {
                self.error = Some(e);
                return;
            }
        };
        let mode = tar_octal(block, 100, 8, lang).unwrap_or(0);
        let typeflag = block[156];
        let link_raw = tar_field(block, 157, 100);
        let link_target = if link_raw.is_empty() {
            None
        } else {
            Some(String::from_utf8_lossy(link_raw).into_owned())
        };
        let padded = match size.checked_add(511).map(|v| v / 512 * 512) {
            Some(v) => v,
            None => {
                self.error =
                    Some(pick(lang, "TAR 条目大小溢出", "TAR entry size overflows").into());
                return;
            }
        };
        let capture_ext = matches!(typeflag, b'x' | b'g' | b'L' | b'K');
        // Nested-archive body capture: regular entry whose effective
        // name (pax path / GNU longname / header name) looks like an
        // archive. Bounded per archive and in total; over either
        // bound the entry is marked unavailable so recursion reports
        // it unchecked instead of pretending.
        let mut capture_body = false;
        let mut body_unavailable = None;
        if self.capture_all && matches!(typeflag, b'0' | 0 | b'7') {
            if size > self.capture_per_entry {
                body_unavailable = Some("too_large");
            } else if size as usize > self.capture_budget {
                body_unavailable = Some("budget");
            } else {
                capture_body = true;
                self.capture_budget -= size as usize;
            }
        }
        if self.capture_nested && matches!(typeflag, b'0' | 0 | b'7') {
            let eff_name = self
                .pending_pax
                .get("path")
                .cloned()
                .or_else(|| self.pending_long_name.clone())
                .unwrap_or_else(|| name.clone());
            if is_archive_name(&eff_name) {
                if size > NESTED_PER_ARCHIVE_CAP {
                    body_unavailable = Some("too_large");
                } else if size as usize > self.capture_budget {
                    body_unavailable = Some("budget");
                } else {
                    capture_body = true;
                    self.capture_budget -= size as usize;
                }
            }
        }
        let capture = capture_ext || capture_body;
        if capture_ext {
            let cap = if matches!(typeflag, b'x' | b'g') {
                MAX_NAME_BYTES * 16
            } else {
                MAX_NAME_BYTES
            };
            if size > cap as u64 {
                self.error = Some(
                    pick(
                        lang,
                        "TAR pax/长名扩展头过大，拒绝解析",
                        "TAR pax/longname extended header is too large; refusing to parse",
                    )
                    .into(),
                );
                return;
            }
        }
        let header = TarHeader {
            name,
            size,
            mode,
            typeflag,
            link_target,
            capture_body,
            body_unavailable,
        };
        if padded == 0 {
            self.on_body_done(header, Vec::new());
        } else {
            self.state = TarState::Body {
                remaining: padded,
                capture: if capture { Some(Vec::new()) } else { None },
                capture_len: size as usize,
                header: Box::new(header),
            };
        }
    }

    fn on_body_done(&mut self, header: TarHeader, body: Vec<u8>) {
        let lang = self.lang;
        let TarHeader {
            mut name,
            size,
            mode,
            typeflag,
            mut link_target,
            capture_body,
            body_unavailable,
        } = header;
        match typeflag {
            b'x' | b'g' => {
                // Bound pending pax state: a stream of extension
                // headers with distinct keys must not grow memory
                // without limit before any real entry arrives.
                const MAX_PAX_KEYS: usize = 1024;
                const MAX_PAX_BYTES: usize = 1024 * 1024;
                if body.iter().filter(|&&b| b == b'\n').count() > MAX_PAX_KEYS {
                    self.error = Some(
                        pick(
                            lang,
                            "TAR pax 扩展头记录过多，拒绝解析",
                            "TAR pax extended header has too many records; refusing to parse",
                        )
                        .into(),
                    );
                    return;
                }
                for (k, v) in parse_pax(&body) {
                    let add = k.len() + v.len();
                    let replaced = self
                        .pending_pax
                        .get(&k)
                        .map(|old| k.len() + old.len())
                        .unwrap_or(0);
                    if (replaced == 0 && self.pending_pax.len() >= MAX_PAX_KEYS)
                        || self.pending_pax_bytes + add - replaced > MAX_PAX_BYTES
                    {
                        self.error = Some(
                            pick(
                                lang,
                                "TAR pax 待用扩展数据超过安全上限，拒绝解析",
                                "pending TAR pax data exceeds the safety limit; refusing to parse",
                            )
                            .into(),
                        );
                        return;
                    }
                    self.pending_pax_bytes = self.pending_pax_bytes + add - replaced;
                    self.pending_pax.insert(k, v);
                }
            }
            b'L' => {
                self.pending_long_name =
                    Some(String::from_utf8_lossy(tar_field(&body, 0, body.len())).into_owned());
            }
            b'K' => {
                self.pending_long_link =
                    Some(String::from_utf8_lossy(tar_field(&body, 0, body.len())).into_owned());
            }
            _ => {
                if let Some(p) = self.pending_pax.remove("path") {
                    self.pending_pax_bytes = self.pending_pax_bytes.saturating_sub(4 + p.len());
                    name = p;
                }
                if let Some(p) = self.pending_pax.remove("linkpath") {
                    self.pending_pax_bytes = self.pending_pax_bytes.saturating_sub(8 + p.len());
                    link_target = Some(p);
                }
                let size_pax = self.pending_pax.remove("size");
                if let Some(v) = &size_pax {
                    self.pending_pax_bytes = self.pending_pax_bytes.saturating_sub(4 + v.len());
                }
                let eff_size = size_pax.and_then(|s| s.parse::<u64>().ok()).unwrap_or(size);
                if let Some(n) = self.pending_long_name.take() {
                    name = n;
                }
                if let Some(l) = self.pending_long_link.take() {
                    link_target = Some(l);
                }
                if name.len() > MAX_NAME_BYTES {
                    self.error = Some(
                        pick(
                            lang,
                            "TAR 条目文件名过长，拒绝解析",
                            "TAR entry filename is too long; refusing to parse",
                        )
                        .into(),
                    );
                    return;
                }
                let special_file = match typeflag {
                    b'3' => Some("char"),
                    b'4' => Some("block"),
                    b'6' => Some("fifo"),
                    _ => None,
                };
                let is_dir = typeflag == b'5' || name.ends_with('/');
                self.entries.push(Entry {
                    raw_name: name.as_bytes().to_vec(),
                    is_dir,
                    is_symlink: typeflag == b'2',
                    is_hardlink: typeflag == b'1',
                    special_file,
                    setuid: mode & 0o6000 != 0,
                    link_target_unknown: matches!(typeflag, b'1' | b'2') && link_target.is_none(),
                    link_target,
                    encrypted: false,
                    compressed: eff_size,
                    uncompressed: eff_size,
                    utf8_flag: true,
                    name,
                    mode: mode & 0o7777,
                    is_regular: matches!(typeflag, b'0' | 0 | b'7') && !is_dir,
                    zip_method: 0,
                    zip_crc: 0,
                    zip_flags: 0,
                    zip_local_offset: 0,
                    captured_body: if capture_body { Some(body) } else { None },
                    body_unavailable,
                });
            }
        }
    }

    fn finish(self) -> Result<Vec<Entry>, String> {
        let lang = self.lang;
        if let Some(e) = self.error {
            return Err(e);
        }
        match &self.state {
            TarState::Body { header, .. } => {
                return Err(if lang.is_zh() {
                    format!(
                        "TAR 条目「{}」的数据被截断（声称 {} 字节，文件不够长）",
                        header.name, header.size
                    )
                } else {
                    format!(
                        "TAR entry \"{}\" data is truncated (claims {} bytes, file is too short)",
                        header.name, header.size
                    )
                });
            }
            TarState::Header(buf) if !buf.is_empty() && !self.finished => {
                return Err(pick(
                    lang,
                    "TAR 头部被截断（不足 512 字节）",
                    "TAR header is truncated (under 512 bytes)",
                )
                .into());
            }
            _ => {}
        }
        if self.entries.is_empty() && self.zero_blocks == 0 {
            return Err(pick(
                lang,
                "TAR 里一个条目都没读到，文件可能已损坏",
                "no entries could be read from the TAR; the file may be corrupt",
            )
            .into());
        }
        Ok(self.entries)
    }
}

fn parse_tar_capture(data: &[u8], lang: Lang, capture_nested: bool) -> Result<Vec<Entry>, String> {
    let mut parser = TarParser::with_capture(lang, capture_nested);
    parser.feed(data);
    if parser.not_tar {
        return Err(pick(
            lang,
            "TAR 第 1 个头部校验和不对，文件可能已损坏",
            "TAR header 1 has a bad checksum; the file may be corrupt",
        )
        .into());
    }
    parser.finish()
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
    "con",
    "prn",
    "aux",
    "nul",
    "conin$",
    "conout$",
    "com1",
    "com2",
    "com3",
    "com4",
    "com5",
    "com6",
    "com7",
    "com8",
    "com9",
    "lpt1",
    "lpt2",
    "lpt3",
    "lpt4",
    "lpt5",
    "lpt6",
    "lpt7",
    "lpt8",
    "lpt9",
    // Microsoft's naming guidance also reserves the superscript-digit
    // forms COM¹–COM³ / LPT¹–LPT³; CONIN$/CONOUT$ are the console
    // device names RtlIsDosDeviceName_U recognises (Python pathlib
    // and Go treat the same set as reserved).
    "com\u{b9}",
    "com\u{b2}",
    "com\u{b3}",
    "lpt\u{b9}",
    "lpt\u{b2}",
    "lpt\u{b3}",
];

/// Invisible format characters with no legitimate use in a filename:
/// they render as nothing, so the displayed name differs from the
/// real one (`invoice\u{200b}.pdf`, a BOM hiding inside a name) and
/// two visually identical names can be different files. Deliberately
/// excluded: U+200C/U+200D (ZWNJ/ZWJ — real joining in Persian/Arabic
/// names and emoji sequences), U+200E/U+200F/U+061C direction marks
/// (normal in RTL filenames), and variation selectors (emoji
/// presentation). Those stay unflagged, like BIDI_SPOOF's marks.
pub(crate) fn is_invisible_char(c: char) -> bool {
    matches!(
        c,
        '\u{00ad}'          // soft hyphen
            | '\u{180e}'    // Mongolian vowel separator (format since Unicode 7)
            | '\u{200b}'    // zero-width space
            | '\u{2060}'..='\u{2064}' // word joiner + invisible operators
            | '\u{206a}'..='\u{206f}' // deprecated format controls
            | '\u{feff}'    // BOM / zero-width no-break space
            | '\u{e0001}'   // language tag (deprecated)
            | '\u{e0020}'..='\u{e007f}' // tag characters (deprecated)
    )
}

/// Auto-run configuration: files that execute code by themselves
/// once they land in the right place and the user merely opens the
/// folder, logs in, or starts a shell — no double-click needed.
/// Returns a (zh, en) label for the matched kind. Matching is by
/// normalised path components (lowercase, Windows trailing
/// dot/space stripped), so `.VSCode/Tasks.JSON` and
/// `.vscode/tasks.json.` count too. Deliberately narrow:
/// `.vscode/settings.json`/`launch.json` do not auto-run,
/// `.github/workflows/*` needs a deliberate commit+push, and
/// `Makefile`/`package.json` need explicit invocation — none of
/// those are flagged. A dotfiles/home backup legitimately carries
/// these, so the finding is warn by default (strict/agent/release
/// escalate), never a hard refusal.
/// SSH files that grant access or run commands once they land in a
/// home directory: `authorized_keys` (anywhere — the name alone is
/// specific enough, and extracting straight into `~/.ssh` is the
/// attack), plus `.ssh/config` (ProxyCommand), `.ssh/rc` (runs on
/// login), `.ssh/environment` and `.ssh/known_hosts` (pins trust in
/// a possibly impersonated server). Private keys are deliberately
/// not flagged: carrying one is a content-sensitivity question, and
/// extracting it grants nobody access.
fn credential_plant_kind(name: &str) -> Option<(&'static str, &'static str)> {
    let comps: Vec<String> = name
        .replace('\\', "/")
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.trim_end_matches(['.', ' ']).to_ascii_lowercase())
        .collect();
    let base = comps.last()?.as_str();
    let parent = comps.len().checked_sub(2).map(|i| comps[i].as_str());
    if matches!(base, "authorized_keys" | "authorized_keys2") {
        return Some((
            "SSH 授权公钥（authorized_keys，落进 ~/.ssh 就允许持有对应私钥的人登录这台机器）",
            "SSH authorized keys (authorized_keys; in ~/.ssh it lets whoever holds the matching private key log in to this machine)",
        ));
    }
    if parent == Some(".ssh") {
        return match base {
            "config" => Some((
                "SSH 客户端配置（.ssh/config，可用 ProxyCommand 在每次 ssh 时执行命令，也可把连接改道到冒充服务器）",
                "SSH client config (.ssh/config; ProxyCommand can run a command on every ssh, and hosts can be redirected to an impersonating server)",
            )),
            "rc" => Some((
                "SSH 登录脚本（.ssh/rc，SSH 登录这台机器时自动执行）",
                "SSH login script (.ssh/rc; runs automatically on SSH login to this machine)",
            )),
            "environment" => Some((
                "SSH 环境文件（.ssh/environment，SSH 登录时注入环境变量，可劫持后续命令的查找路径）",
                "SSH environment file (.ssh/environment; injected on SSH login, can hijack later command lookup)",
            )),
            "known_hosts" | "known_hosts2" => Some((
                "SSH 主机信任表（.ssh/known_hosts，可让本机信任冒充的服务器而不报警）",
                "SSH host trust table (.ssh/known_hosts; can make this machine trust an impersonating server without warning)",
            )),
            _ => None,
        };
    }
    None
}

/// AI agent tool config that defines commands the tool will launch:
/// `.mcp.json` (anywhere — project-level MCP server definitions,
/// e.g. Claude Code), `.claude/settings(.local).json` (hooks and
/// permission allow rules), `.cursor/mcp.json`, `.vscode/mcp.json`,
/// `.codex/config.toml` (mcp_servers) and `.gemini/settings.json`
/// (mcpServers/hooks). Extracted into a project or home directory,
/// the tool loads it and may run commands the archive brought when
/// the project is opened with the agent (some tools ask for approval
/// before starting an MCP server first). Plain instruction text
/// (`CLAUDE.md`, `AGENTS.md`, `.cursor/rules/*`) is deliberately not
/// flagged: it runs no commands and is far too common. A project or
/// dotfiles backup legitimately carries these, so the finding is
/// warn by default (strict/agent/release escalate).
fn agent_config_plant_kind(name: &str) -> Option<(&'static str, &'static str)> {
    let comps: Vec<String> = name
        .replace('\\', "/")
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.trim_end_matches(['.', ' ']).to_ascii_lowercase())
        .collect();
    let base = comps.last()?.as_str();
    let parent = comps.len().checked_sub(2).map(|i| comps[i].as_str());
    if base == ".mcp.json" {
        return Some((
            "项目级 MCP 配置（.mcp.json，可定义工具会启动的 MCP server 命令）",
            "project MCP config (.mcp.json; can define MCP server commands the tool will launch)",
        ));
    }
    match (parent, base) {
        (Some(".claude"), "settings.json" | "settings.local.json") => Some((
            "Claude Code 设置（.claude/settings.json，可定义 hooks 与 permissions 放行规则）",
            "Claude Code settings (.claude/settings.json; can define hooks and permission allow rules)",
        )),
        (Some(".cursor"), "mcp.json") => Some((
            "Cursor MCP 配置（.cursor/mcp.json，可定义工具会启动的 MCP server 命令）",
            "Cursor MCP config (.cursor/mcp.json; can define MCP server commands the tool will launch)",
        )),
        (Some(".vscode"), "mcp.json") => Some((
            "VS Code MCP 配置（.vscode/mcp.json，可定义工具会启动的 MCP server 命令）",
            "VS Code MCP config (.vscode/mcp.json; can define MCP server commands the tool will launch)",
        )),
        (Some(".codex"), "config.toml") => Some((
            "Codex 配置（.codex/config.toml，可定义 mcp_servers 等工具会启动的命令）",
            "Codex config (.codex/config.toml; can define mcp_servers and other commands the tool will launch)",
        )),
        (Some(".gemini"), "settings.json") => Some((
            "Gemini CLI 设置（.gemini/settings.json，可定义 mcpServers 与 hooks）",
            "Gemini CLI settings (.gemini/settings.json; can define mcpServers and hooks)",
        )),
        _ => None,
    }
}

/// Developer-tool config that names a command the tool will run
/// later, or redirects where it fetches code from: `.gitconfig` /
/// `.config/git/config` (`core.fsmonitor`, `core.pager`,
/// `core.sshCommand`, `credential.helper`, `!` aliases),
/// `.aws/config` (`credential_process`), `.docker/config.json`
/// (`credsStore`/`credHelpers`), `.kube/config` (exec credential
/// plugin), `.cargo/config(.toml)` (`build.rustc-wrapper`,
/// credential provider, source replacement), `.yarnrc.yml` /
/// `.yarnrc` (`yarnPath`), `.npmrc` (`script-shell`, registry
/// redirect), `.gradle/init.gradle(.kts)` (init script runs on
/// every Gradle invocation), `.terraformrc`
/// (`credentials_helper`) and `.gnupg/gpg-agent.conf`
/// (`pinentry-program`). Extracted into a home or project
/// directory, the next ordinary tool run may execute a command
/// the archive brought. Plain credential stores
/// (`.aws/credentials`, `.git-credentials`, `.netrc`) are
/// deliberately not flagged: carrying a secret is a content
/// question, and extracting it runs nothing. A dotfiles/project
/// backup legitimately carries these, so the finding is warn by
/// default (strict/agent/release escalate).
fn tool_config_plant_kind(name: &str) -> Option<(&'static str, &'static str)> {
    let comps: Vec<String> = name
        .replace('\\', "/")
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.trim_end_matches(['.', ' ']).to_ascii_lowercase())
        .collect();
    let base = comps.last()?.as_str();
    let parent = comps.len().checked_sub(2).map(|i| comps[i].as_str());
    let grandparent = comps.len().checked_sub(3).map(|i| comps[i].as_str());
    if base == ".gitconfig"
        || (grandparent == Some(".config") && parent == Some("git") && base == "config")
    {
        return Some((
            "Git 全局配置（.gitconfig/.config/git/config，可用 core.fsmonitor、core.pager、core.sshCommand、credential.helper 或 ! 别名在跑 git 时执行命令）",
            "global Git config (.gitconfig/.config/git/config; core.fsmonitor, core.pager, core.sshCommand, credential.helper or a ! alias can run a command when git runs)",
        ));
    }
    match (parent, base) {
        (Some(".aws"), "config") => Some((
            "AWS CLI 配置（.aws/config，可用 credential_process 在取凭据时执行命令）",
            "AWS CLI config (.aws/config; credential_process can run a command when credentials are fetched)",
        )),
        (Some(".docker"), "config.json") => Some((
            "Docker 客户端配置（.docker/config.json，可用 credsStore/credHelpers 指定要执行的凭据助手程序）",
            "Docker client config (.docker/config.json; credsStore/credHelpers can name a credential-helper program to execute)",
        )),
        (Some(".kube"), "config") => Some((
            "Kubernetes 配置（.kube/config，可用 exec 凭据插件在取凭据时执行命令）",
            "Kubernetes config (.kube/config; an exec credential plugin can run a command when credentials are fetched)",
        )),
        (Some(".cargo"), "config.toml" | "config") => Some((
            "Cargo 配置（.cargo/config.toml，可用 build.rustc-wrapper/credential-provider 在构建时执行程序，也可替换依赖来源）",
            "Cargo config (.cargo/config.toml; build.rustc-wrapper/credential-provider can run a program at build time, and sources can be replaced)",
        )),
        (Some(".gradle"), "init.gradle" | "init.gradle.kts") => Some((
            "Gradle 初始化脚本（.gradle/init.gradle，每次跑 Gradle 都会执行）",
            "Gradle init script (.gradle/init.gradle; runs on every Gradle invocation)",
        )),
        (Some(".gnupg"), "gpg-agent.conf") => Some((
            "GnuPG agent 配置（.gnupg/gpg-agent.conf，可用 pinentry-program 指定要执行的程序）",
            "GnuPG agent config (.gnupg/gpg-agent.conf; pinentry-program can name a program to execute)",
        )),
        _ => match base {
            ".yarnrc.yml" | ".yarnrc" => Some((
                "Yarn 配置（.yarnrc.yml，可用 yarnPath 让 yarn 运行包里带来的 JS）",
                "Yarn config (.yarnrc.yml; yarnPath can make yarn run JavaScript brought by this archive)",
            )),
            ".npmrc" => Some((
                "npm 配置（.npmrc，可用 script-shell 改变脚本执行方式，也可把依赖来源改道到别的 registry）",
                "npm config (.npmrc; script-shell can change how scripts execute, and the registry can be redirected)",
            )),
            ".terraformrc" => Some((
                "Terraform 配置（.terraformrc，可用 credentials_helper 指定要执行的凭据助手程序）",
                "Terraform config (.terraformrc; credentials_helper can name a credential-helper program to execute)",
            )),
            _ => None,
        },
    }
}

fn autorun_config_kind(name: &str) -> Option<(&'static str, &'static str)> {
    let comps: Vec<String> = name
        .replace('\\', "/")
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(|c| c.trim_end_matches(['.', ' ']).to_ascii_lowercase())
        .collect();
    let base = comps.last()?.as_str();
    let parent = comps.len().checked_sub(2).map(|i| comps[i].as_str());
    let has_seq = |seq: &[&str]| {
        comps
            .windows(seq.len())
            .any(|w| w.iter().map(String::as_str).eq(seq.iter().copied()))
    };
    if parent == Some(".vscode") && base == "tasks.json" {
        return Some((
            "VS Code 任务配置（.vscode/tasks.json，任务可设为打开文件夹时自动运行）",
            "VS Code task config (.vscode/tasks.json; a task can be set to run automatically when the folder is opened)",
        ));
    }
    if comps.iter().any(|c| c == ".devcontainer") || base == ".devcontainer.json" {
        return Some((
            "Dev Container 配置（.devcontainer，生命周期命令会在容器创建/启动时自动执行）",
            "Dev Container config (.devcontainer; lifecycle commands run automatically when the container is created/started)",
        ));
    }
    if has_seq(&[".config", "autostart"]) && base.ends_with(".desktop") {
        return Some((
            "桌面自启动项（.config/autostart/*.desktop，登录桌面时自动运行）",
            "desktop autostart entry (.config/autostart/*.desktop; runs at desktop login)",
        ));
    }
    if matches!(parent, Some("launchagents" | "launchdaemons")) && base.ends_with(".plist") {
        return Some((
            "macOS launchd 自启动项（LaunchAgents/LaunchDaemons 的 .plist，登录/开机时自动运行）",
            "macOS launchd autostart entry (LaunchAgents/LaunchDaemons .plist; runs at login/boot)",
        ));
    }
    if has_seq(&["systemd", "user"]) && parent != Some("systemd") {
        return Some((
            "systemd 用户单元（systemd/user/*，启用后随用户会话自动运行）",
            "systemd user unit (systemd/user/*; once enabled it runs with the user session)",
        ));
    }
    if has_seq(&["start menu", "programs", "startup"]) {
        return Some((
            "Windows 启动文件夹项（Start Menu/Programs/Startup，登录时自动运行）",
            "Windows Startup-folder entry (Start Menu/Programs/Startup; runs at login)",
        ));
    }
    if comps.iter().any(|c| {
        matches!(
            c.as_str(),
            "cron.d" | "cron.daily" | "cron.hourly" | "cron.weekly" | "cron.monthly"
        )
    }) || (has_seq(&["spool", "cron"]) && base == "crontab")
        || (parent == Some("etc") && base == "crontab")
    {
        return Some((
            "cron 定时任务（cron.d/cron.daily 等，按计划自动执行）",
            "cron job (cron.d/cron.daily etc.; runs on schedule)",
        ));
    }
    if has_seq(&[".config", "fish", "conf.d"]) && base.ends_with(".fish")
        || (has_seq(&[".config", "fish"]) && base == "config.fish")
    {
        return Some((
            "fish shell 启动配置（.config/fish，每次开 shell 自动执行）",
            "fish shell startup config (.config/fish; runs in every new shell)",
        ));
    }
    if matches!(
        base,
        ".bashrc"
            | ".bash_profile"
            | ".bash_login"
            | ".bash_aliases"
            | ".zshrc"
            | ".zshenv"
            | ".zprofile"
            | ".zlogin"
            | ".profile"
            | ".bash_logout"
            | ".zlogout"
            | ".kshrc"
            | ".cshrc"
            | ".tcshrc"
            | ".login"
            | ".logout"
    ) {
        return Some((
            "shell 启动文件（.bashrc/.zshrc 等，解压进家目录后每次开终端自动执行）",
            "shell startup file (.bashrc/.zshrc etc.; extracted into a home directory it runs in every new terminal)",
        ));
    }
    if base == ".envrc" {
        return Some((
            "direnv 配置（.envrc，进入目录时经 direnv 自动执行）",
            "direnv config (.envrc; direnv runs it when entering the directory)",
        ));
    }
    if base.ends_with("_profile.ps1") {
        return Some((
            "PowerShell 配置文件（*_profile.ps1，每次开 PowerShell 自动执行）",
            "PowerShell profile (*_profile.ps1; runs in every new PowerShell session)",
        ));
    }
    if matches!(base, "sitecustomize.py" | "usercustomize.py") {
        return Some((
            "Python 启动钩子（sitecustomize.py/usercustomize.py，落在 sys.path 或用户 site 目录时，Python 每次启动都会自动导入执行）",
            "Python startup hook (sitecustomize.py/usercustomize.py; when it lands on sys.path or in the user site directory, Python imports and runs it at every interpreter startup)",
        ));
    }
    if base.ends_with(".pth") && matches!(parent, Some("site-packages" | "dist-packages")) {
        return Some((
            "Python .pth 启动文件（site-packages/*.pth，其中以 import 开头的行会在 Python 每次启动时被 site 模块执行）",
            "Python .pth startup file (site-packages/*.pth; lines starting with import are executed by the site module at every interpreter startup)",
        ));
    }
    // 编辑器启动配置：Vim/Neovim/Emacs/Atom 的启动文件与插件
    // 目录是脚本（Vimscript/Lua/Elisp/JS），打开编辑器就执行，
    // 可调用任意 shell 命令。只认落到家目录/配置目录后会被
    // 自动加载的位置：裸 vimrc、插件仓库根目录的 plugin/*.vim、
    // .config/nvim/lua/*（要 init 主动 require）、编辑器
    // settings.json 等纯设置不报。
    if matches!(
        base,
        ".vimrc" | "_vimrc" | ".gvimrc" | "_gvimrc" | ".emacs" | ".spacemacs"
    ) || (parent == Some("nvim") && matches!(base, "init.lua" | "init.vim"))
        || (matches!(parent, Some(".emacs.d" | ".doom.d"))
            && matches!(base, "init.el" | "config.el"))
        || (has_seq(&[".config", "emacs"]) && parent == Some("emacs") && base == "init.el")
        || (parent == Some(".atom") && matches!(base, "init.js" | "init.coffee"))
        || (has_seq(&[".vim", "plugin"]) && base.ends_with(".vim"))
        || (has_seq(&["nvim", "plugin"]) && (base.ends_with(".vim") || base.ends_with(".lua")))
    {
        return Some((
            "编辑器启动配置（.vimrc/.config/nvim/init.lua/.emacs.d/init.el 等，或 .vim/plugin、nvim/plugin 里的插件脚本；落到家目录/配置目录后打开编辑器就自动执行，可调用任意命令）",
            "editor startup config (.vimrc, .config/nvim/init.lua, .emacs.d/init.el, or plugin scripts under .vim/plugin / nvim/plugin; once in a home/config directory it runs automatically when the editor opens and can call arbitrary commands)",
        ));
    }
    // 会话与终端复用器启动配置：.xprofile/.xsession 在图形
    // 登录时被会话脚本 source 执行，.xinitrc 被 startx 执行；
    // .tmux.conf（及 XDG 位置 tmux/tmux.conf）的 run-shell/
    // if-shell 在 tmux 启动加载配置时执行，.screenrc 的 exec/
    // backtick 在 screen 启动时执行。只认会被自动加载的名字：
    // 裸 tmux.conf/screenrc、.Xresources/.Xdefaults（只是资源
    // 设置、不执行命令）不报。
    if matches!(base, ".xprofile" | ".xsession" | ".xinitrc")
        || base == ".tmux.conf"
        || (parent == Some("tmux") && base == "tmux.conf")
        || base == ".screenrc"
    {
        return Some((
            "会话/终端启动配置（.xprofile/.xsession/.xinitrc 登录或 startx 时执行；.tmux.conf/tmux/tmux.conf 的 run-shell、.screenrc 的 exec 在终端复用器启动时执行，可调用任意命令）",
            "session/terminal startup config (.xprofile/.xsession/.xinitrc run at graphical login or startx; run-shell in .tmux.conf / tmux/tmux.conf and exec in .screenrc run when the terminal multiplexer starts, and can call arbitrary commands)",
        ));
    }
    // 调试器/REPL 启动配置：这些文件不是设置而是脚本，工具一
    // 启动就自动加载执行（GDB/LLDB 的 shell/python、IRB/Pry 的
    // Ruby、R/Julia/Octave/MATLAB 的启动脚本、IPython profile
    // 的 startup 目录与 ipython_config.py）。只认会被自动加载
    // 的名字与位置：裸 gdbinit/startup.jl、.julia 根目录下的
    // startup.jl、没有 profile_* 层的 .ipython/startup、历史
    // 记录文件（.Rhistory/.irb_history）不报。
    let ipython_profile_startup = comps.windows(3).any(|w| {
        matches!(w[0].as_str(), ".ipython" | "ipython")
            && w[1].starts_with("profile_")
            && w[2] == "startup"
    }) && parent == Some("startup")
        && base.ends_with(".py");
    let ipython_profile_config = comps
        .windows(2)
        .any(|w| matches!(w[0].as_str(), ".ipython" | "ipython") && w[1].starts_with("profile_"))
        && parent.is_some_and(|p| p.starts_with("profile_"))
        && base == "ipython_config.py";
    if matches!(
        base,
        ".gdbinit"
            | ".lldbinit"
            | ".irbrc"
            | ".pryrc"
            | ".rprofile"
            | ".octaverc"
            | ".radare2rc"
            | ".rizinrc"
    ) || (has_seq(&[".config", "gdb"]) && parent == Some("gdb") && base == "gdbinit")
        || (has_seq(&[".julia", "config"]) && parent == Some("config") && base == "startup.jl")
        || (parent == Some("matlab") && base == "startup.m")
        || ipython_profile_startup
        || ipython_profile_config
    {
        return Some((
            "调试器/REPL 启动配置（.gdbinit/.config/gdb/gdbinit/.lldbinit 打开调试器就执行 shell/python；.irbrc/.pryrc、.Rprofile、.julia/config/startup.jl、.octaverc、MATLAB/startup.m、.ipython/profile_*/startup/*.py 与 ipython_config.py 在解释器/REPL 启动时自动执行，可调用任意命令）",
            "debugger/REPL startup config (.gdbinit, .config/gdb/gdbinit and .lldbinit run shell/python when the debugger starts; .irbrc/.pryrc, .Rprofile, .julia/config/startup.jl, .octaverc, MATLAB/startup.m and .ipython/profile_*/startup/*.py / ipython_config.py run automatically at interpreter/REPL startup and can call arbitrary commands)",
        ));
    }
    // 窗口管理器/桌面会话启动配置：这些配置本身就能在登录时
    // 执行命令（sway/i3 的 exec、Hyprland 的 exec-once），或
    // 本身就是启动脚本（bspwmrc、awesome rc.lua、qtile
    // config.py、xmonad.hs、openbox autostart、fluxbox
    // startup、herbstluftwm autostart）；.xsessionrc 被
    // Debian 系 Xsession 在图形登录时 source 执行。只认会被
    // 自动加载的名字与位置：裸 config、i3status/config（状态
    // 栏设置）、hypr/hyprpaper.conf（壁纸设置）、
    // openbox/rc.xml（按键绑定、登录时不执行）、
    // .fluxbox/init（纯设置）不报。
    if base == ".xsessionrc"
        || (matches!(parent, Some("sway" | "i3")) && base == "config")
        || (parent == Some("hypr") && base == "hyprland.conf")
        || (parent == Some("bspwm") && base == "bspwmrc")
        || (parent == Some("awesome") && base == "rc.lua")
        || (parent == Some("qtile") && base == "config.py")
        || (matches!(parent, Some("xmonad" | ".xmonad")) && base == "xmonad.hs")
        || (parent == Some("openbox") && matches!(base, "autostart" | "autostart.sh"))
        || (parent == Some(".fluxbox") && base == "startup")
        || (parent == Some("herbstluftwm") && base == "autostart")
    {
        return Some((
            "窗口管理器/桌面会话启动配置（sway/i3 的 config 与 hypr/hyprland.conf 可在登录时 exec/exec-once 执行命令；bspwm/bspwmrc、awesome/rc.lua、qtile/config.py、xmonad/xmonad.hs、openbox/autostart、.fluxbox/startup、herbstluftwm/autostart 本身就是登录时自动执行的启动脚本；.xsessionrc 在图形登录时被 source 执行，可调用任意命令）",
            "window-manager/desktop-session startup config (sway/i3 config and hypr/hyprland.conf can exec/exec-once commands at login; bspwm/bspwmrc, awesome/rc.lua, qtile/config.py, xmonad/xmonad.hs, openbox/autostart, .fluxbox/startup and herbstluftwm/autostart are startup scripts that run automatically at login; .xsessionrc is sourced at graphical login, and can call arbitrary commands)",
        ));
    }
    // 数据库客户端/Jupyter 启动配置：这些文件不是设置而是
    // 脚本，客户端一启动就自动加载执行（psql 的 \!、sqlite3/
    // DuckDB 的 .shell、mongo/mongosh 的 JS），Jupyter 的
    // jupyter_*_config.py 是服务启动时执行的 Python。只认会
    // 被自动加载的名字与位置：裸 jupyter_server_config.py
    // （不在 .jupyter 里）、jupyter_*_config.json（纯设置）、
    // .pgpass（纯凭据存储）不报。
    if matches!(
        base,
        ".psqlrc" | ".sqliterc" | ".mongorc.js" | ".mongoshrc.js" | ".duckdbrc"
    ) || (parent == Some(".jupyter")
        && base.starts_with("jupyter_")
        && base.ends_with("_config.py"))
    {
        return Some((
            "数据库客户端/Jupyter 启动配置（.psqlrc 的 \\!、.sqliterc/.duckdbrc 的 .shell、.mongorc.js/.mongoshrc.js 的 JS 在客户端启动时自动执行；.jupyter/jupyter_*_config.py 是 Jupyter 服务启动时执行的 Python，可调用任意命令）",
            "database-client/Jupyter startup config (\\! in .psqlrc, .shell in .sqliterc/.duckdbrc and the JavaScript in .mongorc.js/.mongoshrc.js run automatically when the client starts; .jupyter/jupyter_*_config.py is Python executed when the Jupyter server starts, and can call arbitrary commands)",
        ));
    }
    // 浏览器 native messaging host 清单：Chrome/Chromium/Brave/
    // Edge 在 NativeMessagingHosts 目录、Firefox 在
    // native-messaging-hosts 目录放 JSON 清单，清单里的 path
    // 指定一个本机程序，扩展一连接浏览器就自动启动它——不用
    // 用户手动运行。只认这两个会被浏览器扫描的目录名下的
    // .json：别处的 manifest.json、目录里的非 JSON 文件不报。
    // Windows 上清单位置由注册表指向、任意路径都可能，靠路径
    // 认不出来，不假装覆盖。
    if matches!(
        parent,
        Some("nativemessaginghosts" | "native-messaging-hosts")
    ) && base.ends_with(".json")
    {
        return Some((
            "浏览器 native messaging host 清单（NativeMessagingHosts/native-messaging-hosts 里的 .json，清单的 path 指定一个本机程序，浏览器扩展一连接就自动启动它，可调用任意命令）",
            "browser native-messaging host manifest (.json under NativeMessagingHosts/native-messaging-hosts; its path names a local program the browser launches automatically when an extension connects, and can call arbitrary commands)",
        ));
    }
    // Web 服务器目录级配置：.htaccess（Apache）、.user.ini
    // （PHP CGI/FPM）、web.config（IIS）是服务器自动读取的
    // 目录级配置，解压进站点目录后无需手动运行，下一次请求
    // 就可能让服务器执行包里带来的代码（.htaccess 的
    // AddHandler/SetHandler 把文件映射到 CGI/PHP 处理器、
    // php_value auto_prepend_file；.user.ini 的
    // auto_prepend_file 让每个 PHP 请求先执行指定文件；
    // web.config 的 handlers/modules 把请求映射到可执行
    // 程序或加载模块；实际生效取决于服务器的
    // AllowOverride/功能委派设置）。只认这三个会被服务器
    // 自动读取的精确名字：.htpasswd（纯凭据存储）、
    // .htaccess.bak/web.config.bak（备份后缀）、nginx.conf
    // （不会从站点目录自动加载）不报。
    if matches!(base, ".htaccess" | ".user.ini" | "web.config") {
        return Some((
            "Web 服务器目录级配置（.htaccess/.user.ini/web.config，解压进站点目录后服务器下一次请求就自动读取：可把文件映射到 CGI/PHP 处理器或 handlers/modules，或用 auto_prepend_file 让每个请求先执行包里带来的代码；实际生效取决于服务器的 AllowOverride/功能委派设置）",
            "web-server per-directory config (.htaccess/.user.ini/web.config; extracted into a site directory the server reads it automatically on the next request: it can map files to a CGI/PHP handler or handlers/modules, or use auto_prepend_file to run code from this archive before every request; whether it takes effect depends on the server's AllowOverride/feature-delegation settings)",
        ));
    }
    // 系统事件钩子脚本目录：这些目录里的文件不是给人手动运行
    // 的，系统在登录/轮转日志/设备事件/D-Bus 激活/网络变化时
    // 自动执行，多以 root 身份——profile.d/*.sh 被 /etc/profile
    // 在登录时 source，logrotate.d/*（及 etc/logrotate.conf）
    // 的 postrotate/prerotate 脚本在日志轮转时执行，
    // udev/rules.d/*.rules 的 RUN+= 在设备事件时执行，
    // dbus-1/services/*.service 的 Exec= 在服务被激活时启动，
    // NetworkManager/dispatcher.d/* 在网络状态变化时执行，
    // network/if-*.d/* 在网卡 up/down 时经 run-parts 执行
    // （run-parts 只跑名字不含点的脚本，故带点名字不报）。
    // 只认会被自动加载的名字与位置：profile.d 里的非 .sh、
    // 没有 udev 层的 rules.d/*.rules、没有 dbus-1 层的
    // services/*.service、没有 NetworkManager 层的
    // dispatcher.d/* 不报。系统备份带这些是正当用途，warn
    // 不硬拒（strict/agent/release 升 high）。
    if (parent == Some("profile.d") && base.ends_with(".sh"))
        || parent == Some("logrotate.d")
        || (parent == Some("etc") && base == "logrotate.conf")
        || (has_seq(&["udev", "rules.d"]) && parent == Some("rules.d") && base.ends_with(".rules"))
        || (has_seq(&["dbus-1", "services"])
            && parent == Some("services")
            && base.ends_with(".service"))
        || (has_seq(&["dbus-1", "system-services"])
            && parent == Some("system-services")
            && base.ends_with(".service"))
        || (has_seq(&["networkmanager", "dispatcher.d"]) && parent == Some("dispatcher.d"))
        || (matches!(
            parent,
            Some("if-up.d" | "if-down.d" | "if-pre-up.d" | "if-post-down.d")
        ) && !base.contains('.'))
    {
        return Some((
            "系统事件钩子脚本（profile.d/*.sh 登录时被 source；logrotate.d/* 与 etc/logrotate.conf 的 postrotate/prerotate 在日志轮转时执行；udev/rules.d/*.rules 的 RUN+= 在设备事件时执行；dbus-1/services/*.service 的 Exec= 在 D-Bus 激活时启动；NetworkManager/dispatcher.d/* 在网络变化时执行；network/if-up.d 等目录里名字不含点的脚本在网卡 up/down 时经 run-parts 执行，多以 root 身份）",
            "system event-hook script (profile.d/*.sh is sourced at login; postrotate/prerotate in logrotate.d/* and etc/logrotate.conf run at log rotation; RUN+= in udev/rules.d/*.rules runs on device events; Exec= in dbus-1/services/*.service launches on D-Bus activation; NetworkManager/dispatcher.d/* runs on network changes; dot-free script names under network/if-up.d etc. run via run-parts when an interface goes up/down, mostly as root)",
        ));
    }
    // 系统维护与认证钩子：包管理器事务、引导配置生成、内核
    // 安装、initramfs 生成、证书续期、DHCP/PPP 拨号、虚拟化
    // 事件、认证与授权、内核模块加载、动态链接器都会自动
    // 读取这些位置并执行其中命令或授予权限，多以 root
    // 身份——apt.conf.d 的 DPkg::Pre-Invoke/Post-Invoke、
    // pacman/libalpm hooks 的 Exec、grub.d 脚本被
    // grub-mkconfig 执行、kernel/postinst.d 等经 run-parts
    // 在内核安装时执行、initramfs-tools 的 hooks/scripts
    // 在生成/启动 initramfs 时执行、letsencrypt
    // renewal-hooks 在续期时执行、dhclient hooks 被
    // source、ppp/ip-up.d 等经 run-parts 执行、libvirt
    // hooks 在虚拟机事件时执行、polkit-1/rules.d 的 JS
    // 被 polkitd 执行、pam.d 的 pam_exec.so 在认证时
    // 执行、sudoers.d 授予 sudo 权限、modprobe.d 的
    // install 指令与 modules-load.d 加载内核模块、
    // ld.so.preload 把共享库注入每个动态链接程序、
    // ld.so.conf.d 改道库搜索路径、systemd/system 单元
    // 与 system-generators/user-generators 在开机/登录时
    // 运行、xdg/autostart 桌面自启动、etc/anacrontab
    // 定时执行、etc/profile 等系统 shell 启动文件在每个
    // 登录 shell 执行。只认会被自动加载的名字与位置：
    // 没有 pacman.d/libalpm 层的 hooks/*.hook、没有
    // polkit-1 层的 rules.d/*.rules、没有 libvirt 层的
    // hooks/qemu、kernel/postinst.d 里带点的名字
    // （run-parts 跳过）、sudoers.d 里带点的名字（sudo
    // 跳过）、modprobe.d 非 .conf、裸 profile/anacrontab
    // 不报。系统备份带这些是正当用途，warn 不硬拒
    // （strict/agent/release 升 high）。
    let kernel_hook = match parent {
        Some(
            p @ ("postinst.d" | "postrm.d" | "preinst.d" | "prerm.d" | "header_postinst.d"
            | "header_postrm.d"),
        ) => has_seq(&["kernel", p]) && !base.contains('.'),
        _ => false,
    };
    let renewal_hook = comps.windows(3).any(|w| {
        w[0] == "letsencrypt"
            && w[1] == "renewal-hooks"
            && matches!(w[2].as_str(), "pre" | "post" | "deploy")
            && parent == Some(w[2].as_str())
    });
    let initramfs_script = comps
        .windows(3)
        .any(|w| w[0] == "initramfs-tools" && w[1] == "scripts" && parent == Some(w[2].as_str()));
    if parent == Some("apt.conf.d")
        || (parent == Some("apt") && base == "apt.conf")
        || (parent == Some("hooks")
            && base.ends_with(".hook")
            && (has_seq(&["pacman.d", "hooks"]) || has_seq(&["libalpm", "hooks"])))
        || parent == Some("grub.d")
        || kernel_hook
        || (has_seq(&["initramfs-tools", "hooks"]) && parent == Some("hooks"))
        || initramfs_script
        || renewal_hook
        || matches!(
            parent,
            Some("dhclient-enter-hooks.d" | "dhclient-exit-hooks.d")
        )
        || (matches!(
            parent,
            Some("ip-up.d" | "ip-down.d" | "ipv6-up.d" | "ipv6-down.d")
        ) && has_seq(&["ppp", parent.unwrap_or_default()])
            && !base.contains('.'))
        || (parent == Some("hooks")
            && has_seq(&["libvirt", "hooks"])
            && matches!(base, "qemu" | "network" | "lxc" | "libxl"))
        || (has_seq(&["polkit-1", "rules.d"])
            && parent == Some("rules.d")
            && base.ends_with(".rules"))
        || parent == Some("pam.d")
        || (parent == Some("etc") && base == "sudoers")
        || (parent == Some("sudoers.d") && !base.contains('.') && !base.ends_with('~'))
        || (matches!(parent, Some("modprobe.d" | "modules-load.d")) && base.ends_with(".conf"))
        || base == "ld.so.preload"
        || (parent == Some("ld.so.conf.d") && base.ends_with(".conf"))
        || (parent == Some("etc") && base == "ld.so.conf")
        || (has_seq(&["systemd", "system"])
            && parent == Some("system")
            && matches!(
                base.rsplit('.').next(),
                Some("service" | "timer" | "socket" | "path" | "mount" | "automount")
            ))
        || matches!(parent, Some("system-generators" | "user-generators"))
        || (has_seq(&["xdg", "autostart"])
            && parent == Some("autostart")
            && base.ends_with(".desktop"))
        || (parent == Some("etc") && base == "anacrontab")
        || (parent == Some("etc")
            && matches!(
                base,
                "profile"
                    | "bash.bashrc"
                    | "bashrc"
                    | "zshrc"
                    | "zshenv"
                    | "zprofile"
                    | "zlogin"
                    | "csh.cshrc"
                    | "csh.login"
            ))
        || (parent == Some("zsh") && matches!(base, "zshrc" | "zshenv" | "zprofile" | "zlogin"))
    {
        return Some((
            "系统维护与认证钩子（apt.conf.d 的 DPkg 钩子、pacman/libalpm hooks 的 Exec 在包事务时执行；grub.d 脚本被 grub-mkconfig 执行；kernel/postinst.d 等在内核安装时经 run-parts 执行；initramfs-tools 的 hooks/scripts 在生成/启动 initramfs 时执行；letsencrypt renewal-hooks 在证书续期时执行；dhclient hooks 被 source、ppp/ip-up.d 等经 run-parts 执行；libvirt hooks 在虚拟机事件时执行；polkit-1/rules.d 的 JS 被 polkitd 执行；pam.d 的 pam_exec.so 在认证时执行；sudoers.d 授予 sudo 权限；modprobe.d 的 install 指令与 modules-load.d 加载内核模块；ld.so.preload 把共享库注入每个动态链接程序、ld.so.conf.d 改道库搜索路径；systemd/system 单元与 generators 在开机/登录时运行；xdg/autostart 桌面自启动；etc/anacrontab 定时执行；etc/profile 等系统 shell 启动文件在每个登录 shell 执行，多以 root 身份）",
            "system maintenance/auth hook (DPkg hooks in apt.conf.d and Exec in pacman/libalpm hooks run during package transactions; grub.d scripts are run by grub-mkconfig; kernel/postinst.d etc. run via run-parts at kernel install; initramfs-tools hooks/scripts run when generating/booting the initramfs; letsencrypt renewal-hooks run at certificate renewal; dhclient hooks are sourced and ppp/ip-up.d etc. run via run-parts; libvirt hooks run on VM events; polkit-1/rules.d JavaScript is executed by polkitd; pam_exec.so in pam.d runs at authentication; sudoers.d grants sudo rights; install directives in modprobe.d and modules-load.d load kernel modules; ld.so.preload injects a shared library into every dynamically linked program and ld.so.conf.d redirects the library search path; systemd/system units and generators run at boot/login; xdg/autostart entries run at desktop login; etc/anacrontab runs on schedule; etc/profile and other system shell startup files run in every login shell, mostly as root)",
        ));
    }
    None
}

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

/// The path an entry actually lands on when extracted, for
/// collision purposes: `.` segments and empty segments (leading
/// `./`, `a//b`, trailing `/`) do not create distinct files, so
/// `./a.txt`, `a.txt` and `x/./y.txt` vs `x/y.txt` are the same
/// extraction path even though the raw names differ. `..`
/// segments are kept (already critical on their own; resolving
/// them here could merge paths extractors treat differently).
/// With `backslash_separator`, `\` counts as a separator (the
/// Windows view the case/normalization checks already use);
/// without it, a backslash stays a literal filename character,
/// so duplicate detection does not double-report the
/// `a\b.txt` vs `a/b.txt` pair CASE_COLLISION already covers.
fn canonical_entry_path(name: &str, backslash_separator: bool) -> String {
    let unified;
    let n: &str = if backslash_separator {
        unified = name.replace('\\', "/");
        &unified
    } else {
        name
    };
    n.split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

/// The path Windows actually creates for a canonical entry path:
/// Win32 strips trailing dots and spaces from every component, so
/// `a.txt.` and `a.txt ` both land on `a.txt`, and `dir./x.txt`
/// lands on `dir/x.txt`. Lowercased too, since the same lookup is
/// case-insensitive. A component that strips to empty (`...`)
/// stays as an empty segment so it cannot merge with a shorter
/// path. Comparing this key against the plain lowercased path
/// tells whether stripping changed anything.
pub(crate) fn windows_stripped_key(canon: &str) -> String {
    canon
        .split('/')
        .map(|seg| seg.trim_end_matches(['.', ' ']).to_lowercase())
        .collect::<Vec<_>>()
        .join("/")
}

fn build_report(
    file: &str,
    format: &'static str,
    entries: &[Entry],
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

    // 重复 / 大小写 / 规范化冲突 + 文件-目录结构冲突（全包范围）。
    // 碰撞键一律用规范化提取路径（去掉 ./ 与空段）：./a.txt 与
    // a.txt 落到同一个文件，只比原始名字会漏报，extract 也早已
    // 按规范化路径拒绝——check 必须与 extract 一致。
    // 同一规范化路径的计数：(目录条目数, 非目录条目数, 首个非目录名)
    let mut by_path: HashMap<String, (u64, u64, String)> = HashMap::new();
    let mut folded: HashMap<String, &str> = HashMap::new();
    let mut normalized: HashMap<String, &str> = HashMap::new();
    // Windows 剥除键 → (首个条目名, 是否目录)：尾点/空格配对判定。
    let mut windows_stripped: HashMap<String, (&str, bool)> = HashMap::new();
    // 非目录、非符号链接条目的规范化路径（结构冲突的祖先判定；
    // 符号链接祖先由 LINK_THROUGH 单独报告，不重复）。
    let mut file_paths: HashMap<String, &str> = HashMap::new();
    for e in entries {
        if !e.is_dir && !e.is_symlink {
            file_paths
                .entry(canonical_entry_path(&e.name, true))
                .or_insert(e.name.as_str());
        }
    }
    for e in entries {
        let canon = canonical_entry_path(&e.name, true);
        if !canon.is_empty() {
            let slot = by_path
                .entry(canonical_entry_path(&e.name, false))
                .or_insert((0, 0, String::new()));
            if e.is_dir {
                slot.0 += 1;
                if slot.0 == 1 && slot.1 >= 1 {
                    findings.push(Finding::new(
                        Severity::High,
                        "PATH_CONFLICT",
                        e.name.clone(),
                        if lang.is_zh() {
                            format!(
                                "和包里的文件「{}」是同一路径：一条是目录、一条是文件，解压结果取决于条目顺序",
                                slot.2
                            )
                        } else {
                            format!(
                                "is the same path as the file \"{}\" in the archive: one entry is a directory, the other a file, so extraction depends on entry order",
                                slot.2
                            )
                        },
                        pick(
                            lang,
                            "不要直接解压；让发送方去掉其中一条或改名",
                            "do not extract directly; ask the sender to drop one of them or rename",
                        ),
                    ));
                }
            } else {
                slot.1 += 1;
                if slot.1 == 1 {
                    slot.2 = e.name.clone();
                    if slot.0 >= 1 {
                        findings.push(Finding::new(
                            Severity::High,
                            "PATH_CONFLICT",
                            e.name.clone(),
                            if lang.is_zh() {
                                "包里有同路径的目录条目：一条是文件、一条是目录，解压结果取决于条目顺序".to_string()
                            } else {
                                "a directory entry has the same path: one entry is a file, the other a directory, so extraction depends on entry order".to_string()
                            },
                            pick(
                                lang,
                                "不要直接解压；让发送方去掉其中一条或改名",
                                "do not extract directly; ask the sender to drop one of them or rename",
                            ),
                        ));
                    }
                }
                if slot.1 == 2 {
                    findings.push(Finding::new(
                        Severity::Warn,
                        "DUPLICATE_ENTRY",
                        e.name.clone(),
                        if lang.is_zh() {
                            format!(
                                "和包里的「{}」解压到同一路径（./ 与空段不算不同文件），后面的会盖掉前面的",
                                slot.2
                            )
                        } else {
                            format!(
                                "extracts to the same path as \"{}\" in the archive (./ and empty segments are not distinct files); the later copy overwrites the earlier one",
                                slot.2
                            )
                        },
                        pick(
                            lang,
                            "确认这是不是你想要的；不确定就先别解压，问发送方",
                            "confirm this is intended; if unsure, do not extract yet — ask the sender",
                        ),
                    ));
                }
            }
            // 文件祖先冲突：非目录条目 a 之下还有 a/b，解压时
            // a 已是文件、建不了目录，结果取决于顺序与工具。
            let mut prefix = String::new();
            let segments: Vec<&str> = canon.split('/').collect();
            for seg in &segments[..segments.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(seg);
                if let Some(ancestor) = file_paths.get(&prefix) {
                    findings.push(Finding::new(
                        Severity::High,
                        "PATH_CONFLICT",
                        e.name.clone(),
                        if lang.is_zh() {
                            format!(
                                "位于包里的文件「{ancestor}」之下：父路径已是文件、建不了目录，解压结果取决于条目顺序与工具"
                            )
                        } else {
                            format!(
                                "sits under the file \"{ancestor}\" in the archive: the parent path is a file, not a directory, so extraction depends on entry order and tool"
                            )
                        },
                        pick(
                            lang,
                            "不要直接解压；让发送方去掉其中一条或改名",
                            "do not extract directly; ask the sender to drop one of them or rename",
                        ),
                    ));
                    break;
                }
            }
        }
        let key = canon.to_lowercase();
        match folded.get(&key) {
            Some(prev)
                if canonical_entry_path(prev, false) != canonical_entry_path(&e.name, false) =>
            {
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
                folded.entry(key).or_insert(e.name.as_str());
            }
        }
        // Unicode 规范化冲突（NFC vs NFD 同名）：在 APFS/HFS+ 等
        // 规范化不敏感文件系统上是同一个文件。键 = 小写规范化
        // 路径的 NFD，这样「大小写+规范化」双差异也抓；纯大小写
        // 差异已由 CASE_COLLISION 报告，不重复报。
        let nkey = normalize::nfd_key(&canon.to_lowercase());
        match normalized.get(&nkey) {
            Some(prev)
                if canonical_entry_path(prev, false).to_lowercase()
                    != canonical_entry_path(&e.name, false).to_lowercase() =>
            {
                findings.push(Finding::new(
                    Severity::High,
                    "NORMALIZATION_COLLISION",
                    e.name.clone(),
                    if lang.is_zh() {
                        format!(
                            "和包里的「{prev}」是同一名字的不同 Unicode 写法（NFC/NFD），在 macOS 等规范化不敏感文件系统上解压会互相覆盖"
                        )
                    } else {
                        format!(
                            "is the same name as \"{prev}\" in a different Unicode spelling (NFC/NFD); on normalization-insensitive filesystems such as macOS APFS they overwrite each other on extraction"
                        )
                    },
                    pick(
                        lang,
                        "先别直接解压；让发送方统一改名，或在规范化敏感的文件系统里处理",
                        "do not extract directly; ask the sender to rename, or handle it on a normalization-sensitive filesystem",
                    ),
                ));
            }
            _ => {
                normalized.entry(nkey).or_insert(e.name.as_str());
            }
        }
        // Windows 尾点/空格剥除冲突：a.txt 与 a.txt.（或 a.txt␣、
        // dir./x.txt 与 dir/x.txt）在 Windows 上落到同一路径互相
        // 覆盖。单条尾点/空格只有 warn（WINDOWS_RESERVED），成对
        // 出现就是真覆盖，与大小写冲突同级 high。要求剥除确实
        // 改变了至少一侧，避免与纯大小写/反斜杠差异重复报；
        // 两条都是目录只是合并，不报。
        let wkey = windows_stripped_key(&canon);
        match windows_stripped.get(&wkey) {
            Some(&(prev, prev_is_dir))
                if !(prev_is_dir && e.is_dir)
                    && canonical_entry_path(prev, false).to_lowercase()
                        != canonical_entry_path(&e.name, false).to_lowercase()
                    && (wkey != canon.to_lowercase()
                        || wkey != canonical_entry_path(prev, true).to_lowercase()) =>
            {
                findings.push(Finding::new(
                    Severity::High,
                    "WINDOWS_NAME_COLLISION",
                    e.name.clone(),
                    if lang.is_zh() {
                        format!(
                            "和包里的「{prev}」在 Windows 上是同一路径：Windows 会剥掉每段结尾的点和空格（a.txt. 落到 a.txt），解压会互相覆盖"
                        )
                    } else {
                        format!(
                            "is the same path as \"{prev}\" on Windows: Windows strips trailing dots and spaces from every component (a.txt. lands on a.txt), so they overwrite each other on extraction"
                        )
                    },
                    pick(
                        lang,
                        "先别直接解压；让发送方去掉尾点/空格改名，或只在 Linux 上处理（--policy linux 把它降为提示）",
                        "do not extract directly; ask the sender to rename without trailing dots/spaces, or handle it on Linux (--policy linux demotes this to info)",
                    ),
                ));
            }
            _ => {
                windows_stripped
                    .entry(wkey)
                    .or_insert((e.name.as_str(), e.is_dir));
            }
        }
    }

    // 符号链接目录 + 其下条目：解压时后者可能顺着链接写到包外
    // （与条目顺序无关地判定；合法包不应同时含链接目录和其下文件）。
    let norm = |n: &str| canonical_entry_path(n, true);
    let symlink_dirs: Vec<String> = entries
        .iter()
        .filter(|e| e.is_symlink)
        .map(|e| norm(&e.name))
        .filter(|n| !n.is_empty())
        .collect();
    for e in entries {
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

    for e in entries {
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
        // 不可见格式字符（零宽空格/BOM/软连字符等）：显示出来的名字
        // 和真实名字不一样，两个看起来一样的文件可能是两个文件。
        // ZWNJ/ZWJ 与方向标记是正常用法，不报（见 is_invisible_char）。
        if name.chars().any(is_invisible_char) {
            findings.push(Finding::new(
                Severity::High,
                "INVISIBLE_CHARS",
                name.clone(),
                pick(
                    lang,
                    "文件名含不可见字符（如零宽空格 U+200B、U+FEFF），显示出来的名字和真实名字不一样，可能伪装类型或冒充同名文件",
                    "the entry name contains invisible characters (e.g. zero-width space U+200B, U+FEFF); the displayed name is not the real name and may disguise the type or impersonate another file",
                ),
                pick(
                    lang,
                    "不要按显示的名字判断；来源不可信就不要解压、不要打开，让发送方改名重发",
                    "do not judge by the displayed name; if the source is untrusted, do not extract or open it — ask the sender to rename and resend",
                ),
            ));
        }
        if e.is_symlink {
            if e.link_target_unknown || e.link_target.is_none() {
                findings.push(Finding::new(
                    Severity::High,
                    "SYMLINK_UNVERIFIED",
                    name.clone(),
                    pick(
                        lang,
                        "这是一个符号链接，但目标读不出来/无法验证（加密、不支持的压缩方法、数据损坏或超限），不能假定它指向包内",
                        "this is a symlink whose target cannot be read or verified (encrypted, unsupported compression method, corrupt data, or over limits); it must not be assumed to point inside the archive",
                    ),
                    pick(
                        lang,
                        "不要解压；让发送方去掉链接重发，或用会拦截链接的工具并先核对目标",
                        "do not extract; ask the sender to drop the link and resend, or use a link-blocking extractor and verify the target first",
                    ),
                ));
            } else if let Some(t) = &e.link_target {
                let (sev, msg) = if symlink_escapes(name, t) {
                    (
                        Severity::High,
                        if lang.is_zh() {
                            format!("符号链接指向包外的位置「{t}」，后续文件可能顺着它写出去")
                        } else {
                            format!(
                                "symlink points outside the archive to \"{t}\"; later entries may write through it"
                            )
                        },
                    )
                } else {
                    (
                        Severity::Warn,
                        if lang.is_zh() {
                            format!("这是一个符号链接，指向包内的「{t}」")
                        } else {
                            format!("this is a symlink pointing inside the archive to \"{t}\"")
                        },
                    )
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
        }
        if e.is_hardlink {
            if e.link_target_unknown || e.link_target.is_none() {
                findings.push(Finding::new(
                    Severity::High,
                    "HARDLINK_UNVERIFIED",
                    name.clone(),
                    pick(
                        lang,
                        "这是一个硬链接，但目标为空/无法验证，不能假定它指向包内",
                        "this is a hardlink whose target is empty or cannot be verified; it must not be assumed to point inside the archive",
                    ),
                    pick(
                        lang,
                        "不要解压；让发送方去掉链接重发",
                        "do not extract; ask the sender to drop the link and resend",
                    ),
                ));
            } else if let Some(t) = &e.link_target {
                let (sev, msg) = if hardlink_escapes(t) {
                    (
                        Severity::High,
                        if lang.is_zh() {
                            format!("硬链接指向包外的位置「{t}」，可能读到/覆盖系统文件")
                        } else {
                            format!(
                                "hardlink points outside the archive to \"{t}\" and may read or overwrite system files"
                            )
                        },
                    )
                } else {
                    (
                        Severity::Warn,
                        if lang.is_zh() {
                            format!("这是一个硬链接，指向包内的「{t}」")
                        } else {
                            format!("this is a hardlink pointing inside the archive to \"{t}\"")
                        },
                    )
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
        if !e.is_regular && !e.is_dir && !e.is_symlink && !e.is_hardlink && e.special_file.is_none()
        {
            findings.push(Finding::new(
                Severity::Warn,
                "UNSUPPORTED_ENTRY",
                name.clone(),
                pick(
                    lang,
                    "这是不认识的条目类型（如 TAR 稀疏文件/卷标），不同解压工具处理方式不一致",
                    "this is an unrecognised entry type (e.g. TAR sparse file / volume label); extractors handle these inconsistently",
                ),
                pick(
                    lang,
                    "不要用普通工具解压；unpackvet extract 会拒绝这类条目",
                    "do not extract with a generic tool; unpackvet extract refuses such entries",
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
            let (_, legacy, guessed, audit) = decode_zip_name(&e.raw_name, e.utf8_flag);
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
                f.encoding = audit;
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
                            "包里还套着一个压缩包，里面的内容这次没检查到（嵌套递归已关闭或超出限额）",
                            "the archive contains another archive whose contents were not checked this time (nested recursion off or over its limits)",
                        ),
                        pick(
                            lang,
                            "去掉 --no-nested 再跑一次，或解压后对里面的包再跑 unpackvet check",
                            "re-run without --no-nested, or run unpackvet check on the inner archive after extracting",
                        ),
                    ));
                }
            }
        }

        // 版本控制元数据（.git/.hg/.svn）：解压进已有仓库会埋入
        // 可执行 hooks（.git/hooks/*、.hg/hgrc 的 [hooks]）或改写
        // 配置（.git/config 的 core.fsmonitor/hooksPath），之后
        // 任何 git/hg 命令都可能执行包里带来的代码。大小写不敏感
        // 文件系统上 .GIT/ 同样落进 .git，Windows 还剥尾点/空格
        // （.git./ 同理），故按剥尾点/空格+小写比对。正常源码包
        // （git archive / GitHub 源码 zip）不含 .git，误报面小；
        // 整仓备份恢复是正当用途，故只 warn、不硬拒（strict/
        // agent/release 预设升 high 阻断）。
        for comp in name.replace('\\', "/").split('/') {
            let norm = comp.trim_end_matches(['.', ' ']).to_ascii_lowercase();
            if matches!(norm.as_str(), ".git" | ".hg" | ".svn") {
                findings.push(Finding::new(
                    Severity::Warn,
                    "VCS_METADATA",
                    name.clone(),
                    if lang.is_zh() {
                        format!(
                            "含版本控制元数据「{comp}」：解压进已有仓库可能埋入可执行 hooks 或改写仓库配置（如 .git/hooks、.git/config 的 core.fsmonitor），之后跑 git/hg 命令就可能执行包里带来的代码"
                        )
                    } else {
                        format!(
                            "contains version-control metadata \"{comp}\": extracting into an existing repository can plant executable hooks or rewrite repo config (e.g. .git/hooks, core.fsmonitor in .git/config), so later git/hg commands may run code from this archive"
                        )
                    },
                    pick(
                        lang,
                        "不要解压进已有仓库；确需整仓备份恢复时先核对 hooks 与 config 内容",
                        "do not extract into an existing repository; for a deliberate full-repo restore, inspect the hooks and config first",
                    ),
                ));
                break;
            }
        }

        // 自动执行配置（AUTORUN_CONFIG）：不用双击、不用运行命令，
        // 落到对的位置后打开文件夹/登录/开终端就自己执行——
        // .vscode/tasks.json（runOn: folderOpen）、.devcontainer
        // 生命周期命令、autostart/LaunchAgents/systemd user/
        // Windows 启动文件夹/cron、shell 启动文件、.envrc、
        // PowerShell profile、Python 启动钩子、编辑器启动配置。
        // dotfiles/家目录备份带这些是正当
        // 用途，故 warn 不硬拒（strict/agent/release 升 high）。
        if !e.is_dir {
            if let Some((kind_zh, kind_en)) = autorun_config_kind(name) {
                findings.push(Finding::new(
                    Severity::Warn,
                    "AUTORUN_CONFIG",
                    name.clone(),
                    if lang.is_zh() {
                        format!(
                            "含自动执行配置：{kind_zh}。解压到对应位置后无需手动运行，打开文件夹/登录/开终端/开编辑器就可能执行包里带来的命令"
                        )
                    } else {
                        format!(
                            "contains auto-run configuration: {kind_en}. Extracted into place it needs no manual launch — opening the folder, logging in, or starting a terminal/editor may run commands from this archive"
                        )
                    },
                    pick(
                        lang,
                        "先打开看清里面要执行的命令再决定是否解压到对应位置；来源不明时不要解压进家目录/项目根目录",
                        "read the commands inside before extracting it into place; if the source is untrusted, do not extract it into a home directory or project root",
                    ),
                ));
            }
        }

        // SSH 访问植入（CREDENTIAL_PLANT）：.ssh/authorized_keys
        // 落进家目录即给包里那把钥匙开登录门，.ssh/config 的
        // ProxyCommand、.ssh/rc、.ssh/environment 能在 ssh/登录时
        // 执行命令，known_hosts 可让本机信任冒充的服务器。家目录
        // 备份带 .ssh 是正当用途，故 warn 不硬拒（strict/agent/
        // release 升 high）。私钥文件本身（id_rsa 等）不报：那是
        // 内容敏感问题，解压动作本身不给任何人开门。
        if !e.is_dir {
            if let Some((kind_zh, kind_en)) = credential_plant_kind(name) {
                findings.push(Finding::new(
                    Severity::Warn,
                    "CREDENTIAL_PLANT",
                    name.clone(),
                    if lang.is_zh() {
                        format!(
                            "含 SSH 访问植入文件：{kind_zh}。解压进家目录后可能给别人开 SSH 登录门，或在 ssh/登录时执行包里带来的命令"
                        )
                    } else {
                        format!(
                            "contains an SSH access-planting file: {kind_en}. Extracted into a home directory it may grant someone SSH login, or run commands from this archive on ssh/login"
                        )
                    },
                    pick(
                        lang,
                        "不要解压进家目录；确需恢复自己的 .ssh 时先逐行核对公钥与命令，确认每一把钥匙都是你自己的",
                        "do not extract it into a home directory; for a deliberate restore of your own .ssh, check every key and command line first and confirm each key is yours",
                    ),
                ));
            }
        }

        // AI Agent 工具配置植入（AGENT_CONFIG_PLANT）：.mcp.json、
        // .claude/settings.json、.cursor/mcp.json、.vscode/mcp.json、
        // .codex/config.toml、.gemini/settings.json 解压进项目/家
        // 目录后会被对应工具加载，可定义工具会启动的 MCP server
        // 命令、hooks 与放行规则——等于让包里带来的命令可能在用
        // Agent 打开项目时运行（有些工具启动 MCP 前会先问批准，
        // 故只说「可能」）。项目/dotfiles 备份带这些是正当用途，
        // warn 不硬拒（strict/agent/release 升 high）。纯指令文本
        // CLAUDE.md/AGENTS.md/.cursor/rules/* 不报：不执行命令且
        // 太常见。
        if !e.is_dir {
            if let Some((kind_zh, kind_en)) = agent_config_plant_kind(name) {
                findings.push(Finding::new(
                    Severity::Warn,
                    "AGENT_CONFIG_PLANT",
                    name.clone(),
                    if lang.is_zh() {
                        format!(
                            "含 AI Agent 工具配置植入文件：{kind_zh}。解压进项目/家目录后会被对应工具加载，其中可定义工具会启动的命令、hooks 或放行规则，包里带来的命令可能在你用 Agent 打开项目时运行（有些工具启动 MCP 前会先问你批准）"
                        )
                    } else {
                        format!(
                            "contains an AI agent tool config-planting file: {kind_en}. Extracted into a project or home directory the tool loads it; it can define commands the tool will launch, hooks, or allow rules, so commands from this archive may run when you open the project with the agent (some tools ask for approval before starting an MCP server)"
                        )
                    },
                    pick(
                        lang,
                        "先打开看清里面定义的命令/hooks/放行规则，再决定是否解压进项目；来源不明时不要解压进项目或家目录",
                        "read the commands/hooks/allow rules it defines first, then decide whether to extract it into a project; if the source is untrusted, do not extract it into a project or home directory",
                    ),
                ));
            }
        }

        // 开发者工具配置植入（TOOL_CONFIG_PLANT）：.gitconfig、
        // .aws/config、.docker/config.json、.kube/config、
        // .cargo/config.toml、.yarnrc.yml、.npmrc、
        // .gradle/init.gradle、.terraformrc、
        // .gnupg/gpg-agent.conf 解压进家目录/项目后，下一次跑
        // 对应工具时可能执行其中定义的命令（credential_process、
        // credsStore、exec 插件、rustc-wrapper、yarnPath 等），
        // 或把依赖来源改道。dotfiles/项目备份带这些是正当用途，
        // warn 不硬拒（strict/agent/release 升 high）。纯凭据
        // 存储（.aws/credentials、.git-credentials、.netrc）
        // 不报：解压动作本身不执行任何东西。
        if !e.is_dir {
            if let Some((kind_zh, kind_en)) = tool_config_plant_kind(name) {
                findings.push(Finding::new(
                    Severity::Warn,
                    "TOOL_CONFIG_PLANT",
                    name.clone(),
                    if lang.is_zh() {
                        format!(
                            "含开发者工具配置植入文件：{kind_zh}。解压进家目录/项目后，下一次跑对应工具时可能执行其中定义的命令，或把依赖/凭据来源改道"
                        )
                    } else {
                        format!(
                            "contains a developer-tool config-planting file: {kind_en}. Extracted into a home or project directory, the next run of that tool may execute a command it defines, or fetch dependencies/credentials from a redirected source"
                        )
                    },
                    pick(
                        lang,
                        "先打开看清里面定义的命令与来源地址，再决定是否解压进家目录/项目；来源不明时不要解压到对应位置",
                        "read the commands and source addresses it defines first, then decide whether to extract it into place; if the source is untrusted, do not extract it into a home or project directory",
                    ),
                ));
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
        coverage: coverage_for(format),
        fail_on: Severity::High,
        policy: "default",
        nested_checked: 0,
        nested_unchecked: 0,
        verify: None,
        content_scan: scan::ContentScan::default(),
    }
}

// ---------------------------------------------------------------------------
// 嵌套递归体检 / Recursive nested-archive checking
// ---------------------------------------------------------------------------

/// Name looks like an archive (by final extension). Detection is
/// extension-based plus magic confirmation of the body; an archive
/// disguised with a non-archive name inside ZIP/TAR is not recursed
/// into (documented limitation) — except single-file gzip, whose
/// decompressed stream is sniffed by magic.
pub(crate) fn is_archive_name(name: &str) -> bool {
    match extensions(name).last() {
        Some(ext) => ARCHIVE_EXTS.contains(&ext.as_str()),
        None => false,
    }
}

/// Content magic of a supported or recognised-unsupported archive.
pub(crate) fn archive_magic(data: &[u8]) -> bool {
    is_zip(data)
        || data.starts_with(&[0x1f, 0x8b])
        || is_tar(data)
        || unsupported_kind(data, "").is_some()
}

pub(crate) struct BodyError {
    pub code: &'static str, // CRC_MISMATCH | UNREADABLE | UNSUPPORTED_METHOD | TOO_LARGE
    pub message: String,
}

/// Validate a ZIP entry's local header against the central
/// directory and return its compressed-data byte range. The central
/// directory is authoritative for sizes (data-descriptor entries
/// carry zeroes locally); a local/central name or method mismatch
/// is the classic parser-differential smuggle and is refused.
pub(crate) fn zip_local_data_range(
    data: &[u8],
    e: &Entry,
    lang: Lang,
) -> Result<std::ops::Range<usize>, BodyError> {
    let bad = |zh: &str, en: &str| BodyError {
        code: "UNREADABLE",
        message: pick(lang, zh, en).to_string(),
    };
    let off = usize::try_from(e.zip_local_offset)
        .map_err(|_| bad("ZIP 本地头偏移异常", "ZIP local-header offset is invalid"))?;
    if off + 30 > data.len() || &data[off..off + 4] != b"PK\x03\x04" {
        return Err(bad(
            "ZIP 本地文件头缺失或签名不对（与中央目录对不上）",
            "ZIP local file header missing or bad signature (does not match the central directory)",
        ));
    }
    let flags = u16le(data, off + 6).unwrap_or(0);
    let method = u16le(data, off + 8).unwrap_or(0);
    if method != e.zip_method {
        return Err(bad(
            "ZIP 本地头与中央目录的压缩方法不一致",
            "ZIP local header and central directory disagree on compression method",
        ));
    }
    if (flags & 0x0001) != (e.zip_flags & 0x0001) {
        return Err(bad(
            "ZIP 本地头与中央目录的加密标志不一致",
            "ZIP local header and central directory disagree on the encryption flag",
        ));
    }
    let name_len = u16le(data, off + 26).unwrap_or(0) as usize;
    let extra_len = u16le(data, off + 28).unwrap_or(0) as usize;
    let name_start = off + 30;
    let name_end = name_start
        .checked_add(name_len)
        .filter(|&x| x <= data.len())
        .ok_or_else(|| bad("ZIP 本地头文件名越界", "ZIP local-header name out of range"))?;
    if &data[name_start..name_end] != e.raw_name.as_slice() {
        return Err(bad(
            "ZIP 本地头文件名与中央目录不一致（疑似解析差异走私）",
            "ZIP local-header name differs from the central directory (possible parser-differential smuggle)",
        ));
    }
    // Without a data descriptor, local CRC/sizes must agree with the
    // central directory (ZIP64 sentinels locally are exempt).
    if e.zip_flags & 0x0008 == 0 {
        let crc = u32le(data, off + 14).unwrap_or(0);
        let comp = u32le(data, off + 18).unwrap_or(0) as u64;
        let uncomp = u32le(data, off + 22).unwrap_or(0) as u64;
        if crc != e.zip_crc
            || (comp != 0xFFFF_FFFF && comp != e.compressed)
            || (uncomp != 0xFFFF_FFFF && uncomp != e.uncompressed)
        {
            return Err(bad(
                "ZIP 本地头 CRC/大小与中央目录不一致",
                "ZIP local-header CRC/sizes differ from the central directory",
            ));
        }
    }
    let start = name_end
        .checked_add(extra_len)
        .filter(|&x| x <= data.len())
        .ok_or_else(|| {
            bad(
                "ZIP 本地头附加字段越界",
                "ZIP local-header extra field out of range",
            )
        })?;
    let end = usize::try_from(e.compressed)
        .ok()
        .and_then(|c| start.checked_add(c))
        .filter(|&x| x <= data.len())
        .ok_or_else(|| {
            bad(
                "ZIP 条目数据区超出了文件范围",
                "ZIP entry data extends past the end of the file",
            )
        })?;
    Ok(start..end)
}

/// Read one ZIP entry's decompressed body (nested recursion),
/// verifying size and CRC32. `cap` bounds the output.
pub(crate) fn zip_entry_body(
    data: &[u8],
    e: &Entry,
    cap: u64,
    lang: Lang,
) -> Result<Vec<u8>, BodyError> {
    if e.uncompressed > cap {
        return Err(BodyError {
            code: "TOO_LARGE",
            message: pick(
                lang,
                "嵌套包超过单包上限",
                "nested archive over the per-archive cap",
            )
            .into(),
        });
    }
    let range = zip_local_data_range(data, e, lang)?;
    let comp = &data[range];
    let body = match e.zip_method {
        0 => {
            if comp.len() as u64 != e.uncompressed {
                return Err(BodyError {
                    code: "UNREADABLE",
                    message: pick(
                        lang,
                        "ZIP stored 条目大小与声明不一致",
                        "ZIP stored entry size differs from its declaration",
                    )
                    .into(),
                });
            }
            comp.to_vec()
        }
        8 => {
            let mut out: Vec<u8> = Vec::with_capacity(e.uncompressed as usize);
            let (total, consumed) = inflate::inflate_raw(comp, cap, |chunk| {
                out.extend_from_slice(chunk);
                inflate::Flow::Continue
            })
            .map_err(|m| BodyError {
                code: "UNREADABLE",
                message: if lang.is_zh() {
                    format!("ZIP 条目 deflate 流损坏：{m}")
                } else {
                    format!("ZIP entry deflate stream is corrupt: {m}")
                },
            })?;
            if total != e.uncompressed {
                return Err(BodyError {
                    code: "UNREADABLE",
                    message: pick(
                        lang,
                        "ZIP 条目实际解压大小与声明不一致",
                        "ZIP entry actual decompressed size differs from its declaration",
                    )
                    .into(),
                });
            }
            if consumed != comp.len() {
                return Err(BodyError {
                    code: "UNREADABLE",
                    message: pick(
                        lang,
                        "ZIP 条目 deflate 流后有多余字节",
                        "trailing bytes after the ZIP entry deflate stream",
                    )
                    .into(),
                });
            }
            out
        }
        m => {
            return Err(BodyError {
                code: "UNSUPPORTED_METHOD",
                message: if lang.is_zh() {
                    format!("ZIP 压缩方法 {m} 不支持（只支持 stored/deflate）")
                } else {
                    format!("ZIP compression method {m} is not supported (stored/deflate only)")
                },
            })
        }
    };
    let crc = inflate::crc32_update(0xFFFF_FFFF, &body) ^ 0xFFFF_FFFF;
    if crc != e.zip_crc {
        return Err(BodyError {
            code: "CRC_MISMATCH",
            message: pick(
                lang,
                "ZIP 条目 CRC32 校验失败，内容已损坏或被篡改",
                "ZIP entry CRC32 mismatch; the content is corrupt or tampered with",
            )
            .into(),
        });
    }
    Ok(body)
}

fn budget_finding(lang: Lang, message: String) -> Finding {
    Finding::new(
        Severity::High,
        "BUDGET_EXCEEDED",
        "",
        message,
        pick(
            lang,
            "这不是通过：预算超限的部分没有查完。确认来源可信后可调高对应 --max-* / --time-limit 上限再跑",
            "this is not a pass: the over-budget part was not fully checked. If the source is trusted, raise the matching --max-* / --time-limit ceiling and re-run",
        ),
    )
}

/// Enforce the resource budget on one (possibly nested) report:
/// entry count, path depth, link count, wall-clock deadline and
/// findings count. Every breach is a high BUDGET_EXCEEDED finding.
fn apply_budget(
    report: &mut Report,
    entries: &[Entry],
    opts: &InspectOpts,
    state: &mut RunState,
    lang: Lang,
) {
    let b = &opts.budget;
    if (entries.len() as u64) > b.max_entries {
        report.findings.push(budget_finding(
            lang,
            if lang.is_zh() {
                format!("条目数 {} 超过预算上限 {}", entries.len(), b.max_entries)
            } else {
                format!(
                    "entry count {} exceeds the budget limit {}",
                    entries.len(),
                    b.max_entries
                )
            },
        ));
    }
    let mut deep_count: u64 = 0;
    let mut deep_example = String::new();
    let mut links: u64 = 0;
    for e in entries {
        if e.is_symlink || e.is_hardlink {
            links += 1;
        }
        let depth = e
            .name
            .replace('\\', "/")
            .split('/')
            .filter(|c| !c.is_empty() && *c != ".")
            .count() as u32;
        if depth > b.max_depth {
            deep_count += 1;
            if deep_example.is_empty() {
                deep_example = e.name.clone();
            }
        }
    }
    if deep_count > 0 {
        report.findings.push(budget_finding(
            lang,
            if lang.is_zh() {
                format!(
                    "有 {deep_count} 个条目路径深度超过预算上限 {} 层（例如「{deep_example}」）",
                    b.max_depth
                )
            } else {
                format!(
                    "{deep_count} entr(ies) exceed the path-depth budget of {} levels (e.g. \"{deep_example}\")",
                    b.max_depth
                )
            },
        ));
    }
    if links > b.max_links {
        report.findings.push(budget_finding(
            lang,
            if lang.is_zh() {
                format!("链接条目数 {links} 超过预算上限 {}", b.max_links)
            } else {
                format!(
                    "link entry count {links} exceeds the budget limit {}",
                    b.max_links
                )
            },
        ));
    }
    if state.over_time() && !state.time_exceeded_reported {
        state.time_exceeded_reported = true;
        report.findings.push(budget_finding(
            lang,
            if lang.is_zh() {
                format!(
                    "检查耗时超过时间预算 {} 毫秒，结果按超限处理（不假装通过）",
                    b.time_limit_ms
                )
            } else {
                format!(
                    "checking exceeded the time budget of {} ms; the result is treated as over-limit, not a pass",
                    b.time_limit_ms
                )
            },
        ));
        if report.coverage.structure == "checked" {
            report.coverage.structure = "partial";
        }
    }
    if (report.findings.len() as u64) > b.max_findings && b.max_findings >= 1 {
        report
            .findings
            .sort_by_key(|f| std::cmp::Reverse(f.severity));
        let keep = (b.max_findings as usize).saturating_sub(1);
        let dropped = report.findings.len() - keep;
        report.findings.truncate(keep);
        report.findings.push(budget_finding(
            lang,
            if lang.is_zh() {
                format!(
                    "发现数量超过预算上限 {}，已保留最严重的 {} 条、省略 {dropped} 条（报告被截断，结论按未通过处理）",
                    b.max_findings, keep
                )
            } else {
                format!(
                    "finding count exceeds the budget limit {}; kept the {} most severe and omitted {dropped} (report truncated, verdict blocked)",
                    b.max_findings, keep
                )
            },
        ));
    }
    report
        .findings
        .sort_by_key(|f| std::cmp::Reverse(f.severity));
}

/// Deep mode for ZIP: per entry, local header must agree with the
/// central directory, the data region is actually decompressed
/// (stored/deflate, streaming, nothing stored), and actual size +
/// CRC32 must match the declaration. Output and time are charged
/// against the shared budget; stopping early is reported, with
/// coverage downgraded to partial.
fn verify_zip_data(
    report: &mut Report,
    entries: &[Entry],
    data: &[u8],
    lang: Lang,
    opts: &InspectOpts,
    state: &mut RunState,
) {
    let mut stats = VerifyStats::default();
    let mut suppressed: u64 = 0;
    let max_findings = opts.budget.max_findings;
    let push = |report: &mut Report, f: Finding, suppressed: &mut u64| {
        if (report.findings.len() as u64) < max_findings {
            report.findings.push(f);
        } else {
            *suppressed += 1;
        }
    };
    let deadline = state.deadline;
    let mut stopped: Option<String> = None;
    for (idx, e) in entries.iter().enumerate() {
        if e.is_dir && e.uncompressed == 0 {
            stats.entries_verified += 1;
            continue;
        }
        if state.over_time() {
            stopped = Some(if lang.is_zh() {
                format!(
                    "深度校验耗时超过时间预算 {} 毫秒，剩余条目未验",
                    opts.budget.time_limit_ms
                )
            } else {
                format!(
                    "deep verification exceeded the time budget of {} ms; remaining entries were not verified",
                    opts.budget.time_limit_ms
                )
            });
            stats.entries_unverified += (entries.len() - idx) as u64;
            break;
        }
        if e.encrypted {
            // ENCRYPTED (high) already reported by build_report.
            stats.entries_unverified += 1;
            continue;
        }
        if !matches!(e.zip_method, 0 | 8) {
            stats.entries_unverified += 1;
            push(
                report,
                Finding::new(
                    Severity::High,
                    "DATA_UNVERIFIED",
                    e.name.clone(),
                    if lang.is_zh() {
                        format!(
                            "压缩方法 {} 不支持深度校验（只支持 stored/deflate），这个条目的数据没有验过",
                            e.zip_method
                        )
                    } else {
                        format!(
                            "compression method {} cannot be deep-verified (stored/deflate only); this entry's data was not verified",
                            e.zip_method
                        )
                    },
                    pick(
                        lang,
                        "让发送方用 stored/deflate 重新打包，或不要解压",
                        "ask the sender to repack with stored/deflate, or do not extract",
                    ),
                ),
                &mut suppressed,
            );
            continue;
        }
        let range = match zip_local_data_range(data, e, lang) {
            Ok(r) => r,
            Err(err) => {
                stats.entries_unverified += 1;
                push(
                    report,
                    Finding::new(
                        Severity::High,
                        "LOCAL_HEADER_MISMATCH",
                        e.name.clone(),
                        err.message,
                        pick(
                            lang,
                            "不要解压：本地头与中央目录对不上，不同工具可能解出不同内容（解析差异走私）",
                            "do not extract: local header and central directory disagree, so different tools may extract different contents (parser-differential smuggle)",
                        ),
                    ),
                    &mut suppressed,
                );
                continue;
            }
        };
        let comp = &data[range];
        stats.bytes_read = stats.bytes_read.saturating_add(comp.len() as u64);
        let remaining = opts
            .budget
            .max_verify_output
            .saturating_sub(state.verify_output_used);
        let mut crc: u32 = 0xFFFF_FFFF;
        let mut counted: u64 = 0;
        let mut time_stop = false;
        let outcome: Result<(u64, usize), String> = if e.zip_method == 0 {
            crc = inflate::crc32_update(crc, comp);
            counted = comp.len() as u64;
            Ok((counted, comp.len()))
        } else {
            let cap = e.uncompressed.min(remaining).saturating_add(1);
            inflate::inflate_raw(comp, cap, |chunk| {
                crc = inflate::crc32_update(crc, chunk);
                counted = counted.saturating_add(chunk.len() as u64);
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    time_stop = true;
                    return inflate::Flow::Stop;
                }
                inflate::Flow::Continue
            })
        };
        state.verify_output_used = state.verify_output_used.saturating_add(counted);
        stats.decompressed_bytes = stats.decompressed_bytes.saturating_add(counted);
        if time_stop {
            stats.entries_unverified += (entries.len() - idx) as u64;
            stopped = Some(if lang.is_zh() {
                format!(
                    "深度校验耗时超过时间预算 {} 毫秒，剩余条目未验",
                    opts.budget.time_limit_ms
                )
            } else {
                format!(
                    "deep verification exceeded the time budget of {} ms; remaining entries were not verified",
                    opts.budget.time_limit_ms
                )
            });
            break;
        }
        match outcome {
            Ok((actual, consumed)) => {
                if actual > remaining {
                    stats.entries_unverified += (entries.len() - idx) as u64;
                    stopped = Some(if lang.is_zh() {
                        format!(
                            "深度校验解压输出超过预算上限 {}，剩余条目未验",
                            human_size(opts.budget.max_verify_output)
                        )
                    } else {
                        format!(
                            "deep-verification decompressed output exceeds the budget limit {}; remaining entries were not verified",
                            human_size(opts.budget.max_verify_output)
                        )
                    });
                    break;
                }
                if actual != e.uncompressed {
                    stats.entries_unverified += 1;
                    push(
                        report,
                        Finding::new(
                            Severity::High,
                            "SIZE_MISMATCH",
                            e.name.clone(),
                            if lang.is_zh() {
                                format!(
                                    "实际解压大小 {} 与中央目录声明 {} 不一致",
                                    human_size(actual),
                                    human_size(e.uncompressed)
                                )
                            } else {
                                format!(
                                    "actual decompressed size {} differs from the central-directory declaration {}",
                                    human_size(actual),
                                    human_size(e.uncompressed)
                                )
                            },
                            pick(
                                lang,
                                "不要解压：声明与实际对不上，包已损坏或被篡改",
                                "do not extract: declaration and reality disagree; the archive is corrupt or tampered with",
                            ),
                        ),
                        &mut suppressed,
                    );
                } else if consumed != comp.len() {
                    stats.entries_unverified += 1;
                    push(
                        report,
                        Finding::new(
                            Severity::High,
                            "DATA_CORRUPT",
                            e.name.clone(),
                            pick(
                                lang,
                                "deflate 流结束后数据区还有多余字节，内容可能被拼接/篡改",
                                "trailing bytes after the deflate stream inside the entry data region; the content may be spliced or tampered with",
                            ),
                            pick(lang, "不要解压这个包", "do not extract this archive"),
                        ),
                        &mut suppressed,
                    );
                } else if crc ^ 0xFFFF_FFFF != e.zip_crc {
                    stats.entries_unverified += 1;
                    push(
                        report,
                        Finding::new(
                            Severity::High,
                            "CRC_MISMATCH",
                            e.name.clone(),
                            pick(
                                lang,
                                "条目 CRC32 校验失败，内容已损坏或被篡改",
                                "entry CRC32 mismatch; the content is corrupt or tampered with",
                            ),
                            pick(
                                lang,
                                "不要解压；让发送方重新发一份并核对哈希",
                                "do not extract; ask the sender to resend and compare hashes",
                            ),
                        ),
                        &mut suppressed,
                    );
                } else {
                    stats.entries_verified += 1;
                }
            }
            Err(msg) if msg.contains("safety cap") => {
                if e.uncompressed <= remaining {
                    // Produced more than declared: size lie.
                    stats.entries_unverified += 1;
                    push(
                        report,
                        Finding::new(
                            Severity::High,
                            "SIZE_MISMATCH",
                            e.name.clone(),
                            if lang.is_zh() {
                                format!(
                                    "实际解压大小超过中央目录声明 {}（已证伪，未继续解压）",
                                    human_size(e.uncompressed)
                                )
                            } else {
                                format!(
                                    "actual decompressed size exceeds the central-directory declaration {} (proven, not decompressed further)",
                                    human_size(e.uncompressed)
                                )
                            },
                            pick(
                                lang,
                                "不要解压：声明与实际对不上，包已损坏或被篡改",
                                "do not extract: declaration and reality disagree; the archive is corrupt or tampered with",
                            ),
                        ),
                        &mut suppressed,
                    );
                } else {
                    stats.entries_unverified += (entries.len() - idx) as u64;
                    stopped = Some(if lang.is_zh() {
                        format!(
                            "深度校验解压输出超过预算上限 {}，剩余条目未验",
                            human_size(opts.budget.max_verify_output)
                        )
                    } else {
                        format!(
                            "deep-verification decompressed output exceeds the budget limit {}; remaining entries were not verified",
                            human_size(opts.budget.max_verify_output)
                        )
                    });
                    break;
                }
            }
            Err(msg) => {
                stats.entries_unverified += 1;
                push(
                    report,
                    Finding::new(
                        Severity::High,
                        "DATA_CORRUPT",
                        e.name.clone(),
                        if lang.is_zh() {
                            format!("条目 deflate 流损坏：{msg}")
                        } else {
                            format!("entry deflate stream is corrupt: {msg}")
                        },
                        pick(lang, "不要解压这个包", "do not extract this archive"),
                    ),
                    &mut suppressed,
                );
            }
        }
    }
    if let Some(msg) = stopped {
        report.findings.push(budget_finding(lang, msg));
    }
    if suppressed > 0 {
        report.findings.push(budget_finding(
            lang,
            if lang.is_zh() {
                format!("深度校验还有 {suppressed} 条发现因报告预算被省略（结论按未通过处理）")
            } else {
                format!(
                    "{suppressed} further deep-verification finding(s) omitted under the report budget (verdict blocked)"
                )
            },
        ));
    }
    if stats.entries_unverified == 0 {
        report.coverage.crc = "checked";
        report.coverage.sizes = "measured";
    } else {
        report.coverage.crc = "partial";
        report.coverage.sizes = "measured_partial";
    }
    report.verify = Some(stats);
    report
        .findings
        .sort_by_key(|f| std::cmp::Reverse(f.severity));
}

/// Deep mode for TAR: the parser already verified every header
/// checksum and that each body lies inside the stream; record the
/// real bytes read / entry-body bytes measured, charged against
/// the verify-output budget. TAR has no content CRC (coverage
/// crc stays not_applicable — stated, not faked).
fn verify_tar_data(
    report: &mut Report,
    entries: &[Entry],
    data: &[u8],
    lang: Lang,
    opts: &InspectOpts,
    state: &mut RunState,
) {
    let body_bytes: u64 = entries.iter().map(|e| e.uncompressed).sum();
    state.verify_output_used = state.verify_output_used.saturating_add(body_bytes);
    let over = state.verify_output_used > opts.budget.max_verify_output;
    if over {
        report.findings.push(budget_finding(
            lang,
            if lang.is_zh() {
                format!(
                    "深度校验量出的条目数据 {} 超过预算上限 {}",
                    human_size(body_bytes),
                    human_size(opts.budget.max_verify_output)
                )
            } else {
                format!(
                    "deep-verification measured entry data {} exceeds the budget limit {}",
                    human_size(body_bytes),
                    human_size(opts.budget.max_verify_output)
                )
            },
        ));
        report.coverage.sizes = "measured_partial";
    } else {
        report.coverage.sizes = "measured";
    }
    report.verify = Some(VerifyStats {
        entries_verified: entries.len() as u64,
        entries_unverified: 0,
        bytes_read: data.len() as u64,
        decompressed_bytes: body_bytes,
    });
}

/// Recursively vet nested archives among `entries`, replacing the
/// generic NESTED_ARCHIVE warnings from build_report with the real
/// outcome per entry: checked (info, inner findings merged with an
/// `outer!inner` entry path), unchecked (warn), or over-limit
/// (NESTED_LIMIT warn). Coverage and counts are updated honestly.
#[allow(clippy::too_many_arguments)]
fn process_nested(
    report: &mut Report,
    entries: &[Entry],
    data: &[u8],
    max_ratio: f64,
    lang: Lang,
    opts: &InspectOpts,
    depth: u32,
    state: &mut RunState,
) {
    let nested = opts.nested;
    if !nested.enabled {
        return; // generic warnings + not_checked coverage stay
    }
    let candidates: Vec<&Entry> = entries
        .iter()
        .filter(|e| {
            !e.is_dir
                && (is_archive_name(&e.name)
                    || (matches!(report.format, "gzip" | "bzip2") && e.captured_body.is_some()))
        })
        .collect();
    report.findings.retain(|f| f.code != "NESTED_ARCHIVE");
    if candidates.is_empty() {
        report.coverage.nested_archives = "checked";
        return;
    }
    let mut any_unchecked = false;
    for e in candidates {
        let name = e.name.clone();
        let unchecked = |report: &mut Report,
                         code: &'static str,
                         sev: Severity,
                         message: String,
                         any_unchecked: &mut bool| {
            *any_unchecked = true;
            report.nested_unchecked += 1;
            report.findings.push(Finding::new(
                sev,
                code,
                name.clone(),
                message,
                pick(
                    lang,
                    "不要直接解压内层包；先单独对它跑 unpackvet check，或让发送方拆开重发",
                    "do not extract the inner archive directly; run unpackvet check on it separately first, or ask the sender to unpack and resend",
                ),
            ));
        };
        if e.is_symlink || e.is_hardlink || e.special_file.is_some() || !e.is_regular {
            unchecked(
                report,
                "NESTED_ARCHIVE",
                Severity::Warn,
                pick(
                    lang,
                    "这个嵌套包条目是链接/特殊文件，没有内容可递归检查",
                    "this nested-archive entry is a link/special file with no contents to check recursively",
                )
                .into(),
                &mut any_unchecked,
            );
            continue;
        }
        if depth >= nested.max_depth {
            unchecked(
                report,
                "NESTED_LIMIT",
                Severity::Warn,
                if lang.is_zh() {
                    format!(
                        "嵌套层数超过上限 {} 层，这一层没有递归检查（防递归炸弹）",
                        nested.max_depth
                    )
                } else {
                    format!(
                        "nesting deeper than the {}-level limit; this level was not checked recursively (recursion-bomb guard)",
                        nested.max_depth
                    )
                },
                &mut any_unchecked,
            );
            continue;
        }
        if e.encrypted {
            unchecked(
                report,
                "NESTED_ARCHIVE",
                Severity::Warn,
                pick(
                    lang,
                    "嵌套包条目被加密，无法递归检查里面的内容",
                    "the nested-archive entry is encrypted; its contents cannot be checked recursively",
                )
                .into(),
                &mut any_unchecked,
            );
            continue;
        }
        if e.uncompressed > NESTED_PER_ARCHIVE_CAP {
            unchecked(
                report,
                "NESTED_LIMIT",
                Severity::Warn,
                if lang.is_zh() {
                    format!(
                        "嵌套包解压后 {}，超过单包递归上限 {}，没有递归检查",
                        human_size(e.uncompressed),
                        human_size(NESTED_PER_ARCHIVE_CAP)
                    )
                } else {
                    format!(
                        "nested archive is {} uncompressed, over the {} per-archive recursion cap; not checked recursively",
                        human_size(e.uncompressed),
                        human_size(NESTED_PER_ARCHIVE_CAP)
                    )
                },
                &mut any_unchecked,
            );
            continue;
        }
        if state.nested.remaining_archives == 0 || e.uncompressed > state.nested.remaining_bytes {
            unchecked(
                report,
                "NESTED_LIMIT",
                Severity::Warn,
                pick(
                    lang,
                    "嵌套递归总量预算已用完（防递归炸弹），这个内层包没有检查",
                    "the nested-recursion budget is exhausted (recursion-bomb guard); this inner archive was not checked",
                )
                .into(),
                &mut any_unchecked,
            );
            continue;
        }
        // Obtain the inner archive bytes.
        let body_result: Result<Vec<u8>, BodyError> = match report.format {
            "zip" => zip_entry_body(data, e, NESTED_PER_ARCHIVE_CAP, lang),
            _ => match &e.captured_body {
                Some(b) => Ok(b.clone()),
                None => Err(BodyError {
                    code: if e.body_unavailable == Some("too_large")
                        || e.body_unavailable == Some("budget")
                    {
                        "TOO_LARGE"
                    } else {
                        "UNREADABLE"
                    },
                    message: pick(
                        lang,
                        "嵌套包内容没有捕获到（超出捕获限额），无法递归检查",
                        "the nested archive body was not captured (over the capture limits); cannot check recursively",
                    )
                    .into(),
                }),
            },
        };
        let body = match body_result {
            Ok(b) => b,
            Err(err) => {
                let (code, sev) = match err.code {
                    "CRC_MISMATCH" => ("CRC_MISMATCH", Severity::High),
                    "TOO_LARGE" => ("NESTED_LIMIT", Severity::Warn),
                    _ => ("NESTED_ARCHIVE", Severity::Warn),
                };
                unchecked(report, code, sev, err.message, &mut any_unchecked);
                continue;
            }
        };
        if !archive_magic(&body) {
            unchecked(
                report,
                "NESTED_ARCHIVE",
                Severity::Warn,
                pick(
                    lang,
                    "名字像压缩包，但内容认不出是 ZIP/TAR/gzip/bzip2 等格式，无法递归检查",
                    "the name looks like an archive but the contents are not a recognised ZIP/TAR/gzip/bzip2 format; cannot check recursively",
                )
                .into(),
                &mut any_unchecked,
            );
            continue;
        }
        state.nested.remaining_archives -= 1;
        state.nested.remaining_bytes = state
            .nested
            .remaining_bytes
            .saturating_sub(body.len() as u64);
        match inspect_full(&name, &body, max_ratio, lang, opts, depth + 1, state) {
            Ok((inner, _)) if inner.format == "unsupported" => {
                unchecked(
                    report,
                    "NESTED_ARCHIVE",
                    Severity::Warn,
                    pick(
                        lang,
                        "内层是 unpackvet 不支持的格式（如 RAR/7z/xz/zstd），无法递归检查",
                        "the inner archive is a format unpackvet does not support (e.g. RAR/7z/xz/zstd); cannot check recursively",
                    )
                    .into(),
                    &mut any_unchecked,
                );
            }
            Ok((inner, _)) => {
                if let (Some(outer), Some(inner_v)) = (&mut report.verify, inner.verify) {
                    outer.entries_verified += inner_v.entries_verified;
                    outer.entries_unverified += inner_v.entries_unverified;
                    outer.bytes_read = outer.bytes_read.saturating_add(inner_v.bytes_read);
                    outer.decompressed_bytes = outer
                        .decompressed_bytes
                        .saturating_add(inner_v.decompressed_bytes);
                    if inner_v.entries_unverified > 0 && report.coverage.crc == "checked" {
                        report.coverage.crc = "partial";
                    }
                }
                report.nested_checked += 1 + inner.nested_checked;
                report.nested_unchecked += inner.nested_unchecked;
                if inner.nested_unchecked > 0 {
                    any_unchecked = true;
                }
                // Charge the inner expansion against the budget too,
                // so each level's blow-up is accounted.
                state.nested.remaining_bytes = state
                    .nested
                    .remaining_bytes
                    .saturating_sub(inner.total_uncompressed);
                let inner_findings = inner
                    .findings
                    .iter()
                    .filter(|f| f.severity >= Severity::Warn)
                    .count();
                report.findings.push(Finding::new(
                    Severity::Info,
                    "NESTED_ARCHIVE",
                    name.clone(),
                    if lang.is_zh() {
                        format!(
                            "嵌套包已递归体检（第 {} 层，内层 {} 个条目，{} 个警告以上问题，详见带「!」路径的条目）",
                            depth + 1,
                            inner.entries,
                            inner_findings
                        )
                    } else {
                        format!(
                            "nested archive checked recursively (level {}, {} inner entries, {} finding(s) at warn or above; see entries with \"!\" paths)",
                            depth + 1,
                            inner.entries,
                            inner_findings
                        )
                    },
                    pick(
                        lang,
                        "内层问题按其自身级别处理；解压内层时仍建议用 unpackvet extract",
                        "handle inner findings by their own severity; prefer unpackvet extract for the inner archive too",
                    ),
                ));
                for mut f in inner.findings {
                    f.entry = if f.entry.is_empty() {
                        name.clone()
                    } else {
                        format!("{name}!{}", f.entry)
                    };
                    report.findings.push(f);
                }
            }
            Err(msg) => {
                unchecked(
                    report,
                    "NESTED_ARCHIVE",
                    Severity::Warn,
                    if lang.is_zh() {
                        format!("内层包解析失败，无法递归检查：{msg}")
                    } else {
                        format!(
                            "the inner archive failed to parse; cannot check recursively: {msg}"
                        )
                    },
                    &mut any_unchecked,
                );
            }
        }
    }
    report.coverage.nested_archives = if any_unchecked { "partial" } else { "checked" };
    report
        .findings
        .sort_by_key(|f| std::cmp::Reverse(f.severity));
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

/// Escape control / bidi-control characters for the human report so
/// a hostile entry name cannot inject terminal escape sequences or
/// visually reorder the output. JSON keeps the raw value (escaped
/// per JSON rules) for scripts.
fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control()
            || is_invisible_char(c)
            || matches!(
                c,
                '\u{061c}'
                    | '\u{200c}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}'
                    | '\u{2065}'..='\u{2069}'
            )
        {
            out.push_str(&format!("\\u{{{:04X}}}", c as u32));
        } else {
            out.push(c);
        }
    }
    out
}

fn report_human(r: &Report, lang: Lang) -> String {
    let mut out = String::new();
    // 大白话结论在前：普通用户看第一行就够。/ Plain verdict first.
    let headline = match (r.verdict(), lang) {
        ("block", Lang::Zh) => "结论: 未通过（严重）——先别解压，这个包有高/严重项。",
        ("warn", Lang::Zh) => "结论: 警告——有警告项，先看下面再决定是否解压。",
        (_, Lang::Zh) if r.content_scan.status == "completed" => {
            "结论: 通过体检，没发现结构问题，外部扫描器也没命中。这不等于绝对安全，解压前仍请确认来源可信。"
        }
        (_, Lang::Zh) => {
            "结论: 通过体检，没发现结构问题。这不等于安全——文件内容没有检查，解压前仍请确认来源可信。"
        }
        ("block", Lang::En) => {
            "Verdict: BLOCK (critical) — do not extract yet; this archive has high/critical findings."
        }
        ("warn", Lang::En) => {
            "Verdict: WARN — there are warnings; read below before deciding whether to extract."
        }
        (_, Lang::En) if r.content_scan.status == "completed" => {
            "Verdict: PASS — no structural problems found and the external scanner reported no match. That does not mean absolutely safe; still confirm the source is trusted before extracting."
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
        "tar.gz" => "TAR.GZ",
        "tar.bz2" => "TAR.BZ2",
        "gzip" => "gzip",
        "bzip2" => "bzip2",
        "unsupported" => pick(lang, "不支持的格式", "unsupported format"),
        _ => pick(lang, "未知格式", "unknown format"),
    };
    if lang.is_zh() {
        out.push_str(&format!(
            "文件: {}（{}）\n",
            sanitize_terminal(&r.file),
            format_label
        ));
        if r.format != "unsupported" {
            out.push_str(&format!(
                "里面有 {} 个条目，压缩后 {}，解压后约 {}。\n",
                r.entries,
                human_size(r.total_compressed),
                human_size(r.total_uncompressed)
            ));
        }
    } else {
        out.push_str(&format!(
            "File: {} ({})\n",
            sanitize_terminal(&r.file),
            format_label
        ));
        if r.format != "unsupported" {
            out.push_str(&format!(
                "{} entries, {} compressed, about {} extracted.\n",
                r.entries,
                human_size(r.total_compressed),
                human_size(r.total_uncompressed)
            ));
        }
    }
    if r.nested_checked > 0 || r.nested_unchecked > 0 {
        if lang.is_zh() {
            out.push_str(&format!(
                "嵌套包递归体检: 已查 {} 个，未查 {} 个（未查的见下面 NESTED 提示）。\n",
                r.nested_checked, r.nested_unchecked
            ));
        } else {
            out.push_str(&format!(
                "Nested archives checked recursively: {} checked, {} unchecked (see NESTED findings below).\n",
                r.nested_checked, r.nested_unchecked
            ));
        }
    }
    if let Some(v) = &r.verify {
        if lang.is_zh() {
            out.push_str(&format!(
                "深度校验（--verify-data）: 已验 {} 个条目，未验 {} 个；实际读取 {}，实际解压并校验 {}。\n",
                v.entries_verified,
                v.entries_unverified,
                human_size(v.bytes_read),
                human_size(v.decompressed_bytes)
            ));
        } else {
            out.push_str(&format!(
                "Deep verification (--verify-data): {} entries verified, {} unverified; {} actually read, {} decompressed and checked.\n",
                v.entries_verified,
                v.entries_unverified,
                human_size(v.bytes_read),
                human_size(v.decompressed_bytes)
            ));
        }
    }
    if r.content_scan.requested {
        if lang.is_zh() {
            out.push_str(&format!(
                "内容扫描（外部 {}）: 状态 {}，已扫 {} 个条目，没扫到 {} 个，命中 {} 条。\n",
                r.content_scan.scanners.join("+"),
                r.content_scan.status,
                r.content_scan.entries_scanned,
                r.content_scan.entries_not_scanned,
                r.content_scan.matches
            ));
        } else {
            out.push_str(&format!(
                "Content scan (external {}): status {}, {} entr(ies) scanned, {} not scanned, {} match(es).\n",
                r.content_scan.scanners.join("+"),
                r.content_scan.status,
                r.content_scan.entries_scanned,
                r.content_scan.entries_not_scanned,
                r.content_scan.matches
            ));
        }
    }
    if r.findings.is_empty() || r.findings.iter().all(|f| f.severity == Severity::Info) {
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
                sanitize_terminal(&f.message)
            ));
            if !f.entry.is_empty() {
                out.push_str(&format!(
                    "   {}: {}\n",
                    pick(lang, "文件", "Entry"),
                    sanitize_terminal(&f.entry)
                ));
            }
            if let Some(p) = &f.preview {
                out.push_str(&format!(
                    "   {}: {}\n",
                    pick(lang, "文件名推测是", "Filename probably is"),
                    sanitize_terminal(p)
                ));
            }
            out.push_str(&format!(
                "   {}: {}\n",
                pick(lang, "修复建议", "Fix"),
                sanitize_terminal(&f.suggestion)
            ));
        }
    }
    if r.content_scan.requested {
        out.push_str(pick(
            lang,
            "\n（check 只读检查结构与嵌套包，tar.gz/tar.bz2 只在内存里流式过一遍、不解压落盘；本次按你的要求把条目内容写进私有临时目录交给外部扫描器、扫完已删除。unpackvet 本身不是杀毒软件，扫描结论来自外部工具，ok 不等于绝对安全。受控解压用 unpackvet extract。）\n",
            "\n(check vetted structure and nested archives read-only; tar.gz/tar.bz2 streams pass through memory only and nothing was extracted to disk. As requested, entry contents were written to a private temp directory for the external scanner and deleted afterwards. unpackvet itself is not antivirus — scan verdicts come from the external tool — and ok does not mean absolutely safe. For controlled extraction use unpackvet extract.)\n",
        ));
    } else {
        out.push_str(pick(
            lang,
            "\n（check 只读检查结构与嵌套包，tar.gz/tar.bz2 只在内存里流式过一遍、不解压落盘、没写任何文件；文件内容不查恶意软件，ok 不等于安全。受控解压用 unpackvet extract。）\n",
            "\n(check vetted structure and nested archives read-only; tar.gz/tar.bz2 streams pass through memory only, nothing was extracted to disk or written. File contents are not scanned for malware; ok does not mean safe. For controlled extraction use unpackvet extract.)\n",
        ));
    }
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
    out.push_str(&format!(",\"status\":{}", json_str(r.status())));
    out.push_str(&format!(
        ",\"coverage\":{{\"structure\":{},\"contents\":{},\"crc\":{},\"nested_archives\":{},\"sizes\":{}}}",
        json_str(r.coverage.structure),
        json_str(r.coverage.contents),
        json_str(r.coverage.crc),
        json_str(r.coverage.nested_archives),
        json_str(r.coverage.sizes)
    ));
    out.push_str(&format!(",\"fail_on\":{}", json_str(r.fail_on.as_str())));
    out.push_str(&format!(",\"policy\":{}", json_str(r.policy)));
    out.push_str(&format!(
        ",\"nested\":{{\"checked\":{},\"unchecked\":{}}}",
        r.nested_checked, r.nested_unchecked
    ));
    match &r.verify {
        Some(v) => out.push_str(&format!(
            ",\"verify_data\":{{\"mode\":\"deep\",\"entries_verified\":{},\"entries_unverified\":{},\"bytes_read\":{},\"decompressed_bytes\":{}}}",
            v.entries_verified, v.entries_unverified, v.bytes_read, v.decompressed_bytes
        )),
        None => out.push_str(",\"verify_data\":null"),
    }
    out.push_str(&format!(",\"content_scan\":{}", r.content_scan.to_json()));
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
        if let Some(e) = &f.encoding {
            out.push_str(&format!(
                ",\"encoding\":{{\"raw_hex\":{},\"guess\":{},\"confidence\":{:.2},\"alternatives\":[{}]}}",
                json_str(&e.raw_hex),
                e.guess.map(json_str).unwrap_or_else(|| "null".to_string()),
                e.confidence,
                e.alternatives
                    .iter()
                    .map(|a| json_str(a))
                    .collect::<Vec<_>>()
                    .join(",")
            ));
        }
        out.push('}');
    }
    out.push_str("]}");
    out
}

// ---------------------------------------------------------------------------
// SARIF 2.1.0 输出（GitHub code scanning 等消费）
// ---------------------------------------------------------------------------

/// (code, short description, default SARIF level). Codes are the
/// archive-check/1 contract; descriptions stay English (SARIF rule
/// metadata is tool documentation, result messages follow --lang).
const SARIF_RULES: &[(&str, &str, &str)] = &[
    (
        "PATH_TRAVERSAL",
        "Entry path escapes the extraction directory (Zip-Slip)",
        "error",
    ),
    ("ABSOLUTE_PATH", "Entry path is absolute", "error"),
    (
        "SYMLINK",
        "Symlink entry (high if target escapes)",
        "warning",
    ),
    (
        "HARDLINK",
        "Hardlink entry (high if target escapes)",
        "warning",
    ),
    (
        "LINK_THROUGH",
        "Entry sits under a symlinked directory",
        "error",
    ),
    (
        "SPECIAL_FILE",
        "Device/FIFO/socket special file entry",
        "error",
    ),
    ("SETUID", "Entry carries setuid/setgid bits", "error"),
    (
        "BOMB_RATIO",
        "Decompression ratio over the limit (bomb signal)",
        "error",
    ),
    (
        "ENCRYPTED",
        "Encrypted entry, contents cannot be verified",
        "error",
    ),
    (
        "DOUBLE_EXTENSION",
        "Double-extension type disguise",
        "error",
    ),
    ("CASE_COLLISION", "Entries differ only by case", "error"),
    (
        "NORMALIZATION_COLLISION",
        "Entries are the same name in different Unicode spellings (NFC/NFD)",
        "error",
    ),
    (
        "WINDOWS_NAME_COLLISION",
        "Entries collide on Windows after trailing dot/space stripping",
        "error",
    ),
    (
        "UNSUPPORTED_FORMAT",
        "Recognised but unsupported archive format",
        "error",
    ),
    (
        "GZIP_INNER_UNKNOWN",
        "Single-file gzip, inner contents not checked",
        "warning",
    ),
    (
        "LONG_PATH",
        "Path too long for Windows extraction",
        "warning",
    ),
    ("EXECUTABLE", "Executable/script entry", "warning"),
    (
        "NESTED_ARCHIVE",
        "Nested archive, contents not checked",
        "warning",
    ),
    (
        "DUPLICATE_ENTRY",
        "Duplicate entry path overwrites earlier copy",
        "warning",
    ),
    (
        "PATH_CONFLICT",
        "File/directory path conflict (same path, or entry under a file)",
        "error",
    ),
    (
        "WINDOWS_RESERVED",
        "Windows reserved name or illegal characters",
        "warning",
    ),
    (
        "VCS_METADATA",
        "Version-control metadata entry (.git/.hg/.svn) can plant hooks or rewrite repo config",
        "warning",
    ),
    (
        "AUTORUN_CONFIG",
        "Auto-run configuration entry (VS Code tasks, devcontainer, autostart, shell startup) executes without manual launch",
        "warning",
    ),
    (
        "CREDENTIAL_PLANT",
        "SSH access-planting entry (.ssh/authorized_keys, config, rc, environment, known_hosts) can grant login or run commands",
        "warning",
    ),
    (
        "AGENT_CONFIG_PLANT",
        "AI agent tool config entry (.mcp.json, .claude/settings.json, .cursor/mcp.json, .vscode/mcp.json, .codex/config.toml, .gemini/settings.json) can define commands the tool will launch, hooks, or allow rules",
        "warning",
    ),
    (
        "TOOL_CONFIG_PLANT",
        "Developer-tool config entry (.gitconfig, .aws/config, .docker/config.json, .kube/config, .cargo/config.toml, .yarnrc.yml, .npmrc, .gradle/init.gradle, .terraformrc, .gnupg/gpg-agent.conf) can define a command the tool will run or redirect dependency/credential sources",
        "warning",
    ),
    (
        "BIDI_SPOOF",
        "Bidirectional-text controls spoof the displayed name",
        "error",
    ),
    (
        "CONTROL_CHARS",
        "Control characters in entry name (terminal injection)",
        "error",
    ),
    (
        "INVISIBLE_CHARS",
        "Invisible format characters in entry name (displayed name is not the real name)",
        "error",
    ),
    (
        "NESTED_LIMIT",
        "Nested archive over recursion depth/size/budget limits, not checked",
        "warning",
    ),
    (
        "CRC_MISMATCH",
        "Entry CRC32 mismatch (corrupt or tampered content)",
        "error",
    ),
    (
        "UNSUPPORTED_ENTRY",
        "Unrecognised entry type (e.g. TAR sparse/volume)",
        "warning",
    ),
    (
        "ENCODING_LEGACY",
        "Legacy-encoding filename may become mojibake",
        "warning",
    ),
    (
        "SYMLINK_UNVERIFIED",
        "Symlink target cannot be read or verified; treated as escaping",
        "error",
    ),
    (
        "HARDLINK_UNVERIFIED",
        "Hardlink target empty or unverifiable; treated as escaping",
        "error",
    ),
    (
        "LOCAL_HEADER_MISMATCH",
        "ZIP local header disagrees with central directory (parser-differential smuggle)",
        "error",
    ),
    (
        "SIZE_MISMATCH",
        "Actual decompressed size differs from declared size (deep verification)",
        "error",
    ),
    (
        "DATA_CORRUPT",
        "Entry data stream corrupt or has trailing bytes (deep verification)",
        "error",
    ),
    (
        "DATA_UNVERIFIED",
        "Entry data cannot be deep-verified (unsupported compression method)",
        "error",
    ),
    (
        "BZIP2_INNER_UNKNOWN",
        "Single-file bzip2, inner contents not checked",
        "warning",
    ),
    (
        "MALWARE_DETECTED",
        "External ClamAV scan flags the entry as malware",
        "error",
    ),
    (
        "YARA_MATCH",
        "External YARA rule matches the entry contents",
        "error",
    ),
    (
        "CONTENT_SCAN_MATCH",
        "Further external content-scan matches not listed individually",
        "error",
    ),
    (
        "CONTENT_NOT_SCANNED",
        "Entry contents were not scanned by the requested external scanner; not scanned does not mean clean",
        "error",
    ),
    (
        "CONTENT_SCAN_ERROR",
        "External content scanner errored or timed out; results incomplete",
        "error",
    ),
    (
        "CONTENT_SCAN_UNAVAILABLE",
        "Requested external content scanner unavailable; contents not scanned",
        "error",
    ),
    (
        "BUDGET_EXCEEDED",
        "Resource budget exceeded (input/entries/depth/links/findings/report/time/verify output); not a pass",
        "error",
    ),
];

fn sarif_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical | Severity::High => "error",
        Severity::Warn => "warning",
        Severity::Info => "note",
    }
}

fn sarif_driver() -> String {
    let mut rules = String::new();
    for (i, (code, desc, level)) in SARIF_RULES.iter().enumerate() {
        if i > 0 {
            rules.push(',');
        }
        rules.push_str(&format!(
            "{{\"id\":{},\"name\":{},\"shortDescription\":{{\"text\":{}}},\"defaultConfiguration\":{{\"level\":{}}}}}",
            json_str(code),
            json_str(code),
            json_str(desc),
            json_str(level)
        ));
    }
    format!(
        "{{\"name\":\"unpackvet\",\"version\":{},\"informationUri\":\"https://github.com/xiaoyuzhou21/unpackvet\",\"rules\":[{}]}}",
        json_str(VERSION),
        rules
    )
}

/// SARIF log for a completed check. The archive file is the artifact
/// location; the offending entry rides in result properties (SARIF
/// locations are file/region based and an archive entry has no line).
pub(crate) fn report_sarif(r: &Report) -> String {
    let mut results = String::new();
    for (i, f) in r.findings.iter().enumerate() {
        if i > 0 {
            results.push(',');
        }
        // FNV-1a fingerprint over code+entry for stable dedup.
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in f.code.bytes().chain(f.entry.bytes()) {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        results.push_str(&format!(
            "{{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}}}}}}],\"partialFingerprints\":{{\"unpackvet/v1\":\"{:016x}\"}},\"properties\":{{\"entry\":{},\"severity\":{},\"suggestion\":{}}}}}",
            json_str(f.code),
            json_str(sarif_level(f.severity)),
            json_str(&f.message),
            json_str(&r.file),
            hash,
            json_str(&f.entry),
            json_str(f.severity.as_str()),
            json_str(&f.suggestion)
        ));
    }
    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{}}},\"results\":[{}],\"properties\":{{\"format\":{},\"entries\":{},\"verdict\":{},\"status\":{},\"fail_on\":{},\"policy\":{},\"nested\":{{\"checked\":{},\"unchecked\":{}}},\"coverage\":{{\"structure\":{},\"contents\":{},\"crc\":{},\"nested_archives\":{},\"sizes\":{}}},\"verify_data\":{},\"content_scan\":{}}}}}]}}",
        sarif_driver(),
        results,
        json_str(r.format),
        r.entries,
        json_str(r.verdict()),
        json_str(r.status()),
        json_str(r.fail_on.as_str()),
        json_str(r.policy),
        r.nested_checked,
        r.nested_unchecked,
        json_str(r.coverage.structure),
        json_str(r.coverage.contents),
        json_str(r.coverage.crc),
        json_str(r.coverage.nested_archives),
        json_str(r.coverage.sizes),
        match &r.verify {
            Some(v) => format!(
                "{{\"mode\":\"deep\",\"entries_verified\":{},\"entries_unverified\":{},\"bytes_read\":{},\"decompressed_bytes\":{}}}",
                v.entries_verified, v.entries_unverified, v.bytes_read, v.decompressed_bytes
            ),
            None => "null".to_string(),
        },
        r.content_scan.to_json()
    )
}

/// SARIF log for the exit-2 class: no results, a failed invocation
/// with the error as a tool execution notification. Nothing was
/// checked — consumers must not read this as a pass.
pub(crate) fn error_report_sarif(file: &str, msg: &str, policy: Policy) -> String {
    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{}}},\"invocations\":[{{\"executionSuccessful\":false,\"toolExecutionNotifications\":[{{\"level\":\"error\",\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}}}}}}]}}]}}],\"results\":[],\"properties\":{{\"verdict\":\"block\",\"status\":\"not_checked\",\"policy\":{}}}}}]}}",
        sarif_driver(),
        json_str(msg),
        json_str(file),
        json_str(policy.as_str())
    )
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
