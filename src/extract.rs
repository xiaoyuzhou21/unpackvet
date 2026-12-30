//! `unpackvet extract` — controlled safe extraction (explicit opt-in).
//!
//! The default `check` command stays read-only. `extract` vets the
//! archive itself (same rules as `check`, nested recursion included)
//! and only then writes, under hard rules no policy or `--fail-on`
//! override can waive:
//!
//! - The archive is read once through one file handle; checking and
//!   extraction operate on those exact in-memory bytes, the SHA-256
//!   is reported, and after writing the handle is re-read and the
//!   hash compared — an in-place modification mid-extraction is
//!   detected and extracted files are removed. A rename replacement
//!   cannot affect the open handle or the checked bytes. (Honest
//!   limit: a local attacker racing the *destination* directory
//!   between symlink checks and final placement is narrowed —
//!   create-new temp files, no-overwrite hard-link placement,
//!   symlinked parents refused — but not eliminated on every
//!   platform; no openat2-style guarantee is claimed.)
//! - Traversal, absolute paths, symlink/hardlink restoration,
//!   device/FIFO/socket, setuid/setgid, encrypted and unknown entry
//!   types are refused before anything is written.
//! - Limits on entry count, total bytes, per-file bytes and path
//!   depth: declared sizes pre-checked, actual bytes enforced while
//!   writing, so a lying ZIP header cannot exceed them.
//! - Existing files are never overwritten unless `--overwrite`;
//!   symlinked targets/parents are refused even then. Files land
//!   via a temp file in the target directory, verified (size, ZIP
//!   CRC32, SHA-256) before placement. On failure, files/dirs this
//!   run created are removed; files replaced under `--overwrite`
//!   cannot be restored and are named in the report.
//! - ZIP: stored/deflate only, local header must match the central
//!   directory. TAR/tar.gz entries are re-validated against the
//!   checked entry list while streaming.
//! - Not antivirus: contents are not scanned for malware.

use crate::inflate;
use crate::{
    human_size, inspect_full, is_absolute_path, is_invisible_char, json_str, pick,
    read_archive_once, reread_handle, sanitize_terminal, zip_local_data_range, Budget, Cli, Entry,
    Finding, InspectOpts, Lang, NestedOpts, Policy, Report, RunState, Severity, VERSION,
    WINDOWS_RESERVED,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

// ---------------------------------------------------------------------------
// SHA-256 (hand-written, same supply-chain reasoning as inflate)
// ---------------------------------------------------------------------------

pub(crate) struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Sha256 {
    pub(crate) fn new() -> Self {
        Sha256 {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total: 0,
        }
    }
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }
    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            self.state[0],
            self.state[1],
            self.state[2],
            self.state[3],
            self.state[4],
            self.state[5],
            self.state[6],
            self.state[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(v);
        }
    }
    pub(crate) fn hex(mut self) -> String {
        let bit_len = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        self.state.iter().map(|v| format!("{v:08x}")).collect()
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.hex()
}

// ---------------------------------------------------------------------------
// Options / CLI
// ---------------------------------------------------------------------------

pub(crate) struct ExtractOpts {
    file: String,
    to: String,
    policy: Policy,
    overwrite: bool,
    json: bool,
    max_ratio: Option<f64>,
    fail_on: Option<Severity>,
    nested: NestedOpts,
    max_files: Option<u64>,
    max_total: Option<u64>,
    max_file: Option<u64>,
    max_depth: Option<u64>,
    lang: Lang,
    scan: crate::scan::ScanOpts,
}

#[derive(Clone, Copy)]
struct Limits {
    max_files: u64,
    max_total: u64,
    max_file: u64,
    max_depth: u64,
}

impl Limits {
    fn resolve(opts: &ExtractOpts) -> Limits {
        let (files, total, file, depth) = match opts.policy {
            Policy::Strict | Policy::Agent => (10_000, 512 * 1024 * 1024, 256 * 1024 * 1024, 16),
            Policy::StrictCi | Policy::Release => {
                (50_000, 1024 * 1024 * 1024, 512 * 1024 * 1024, 24)
            }
            _ => (100_000, 2 * 1024 * 1024 * 1024, 1024 * 1024 * 1024, 32),
        };
        Limits {
            max_files: opts.max_files.unwrap_or(files),
            max_total: opts.max_total.unwrap_or(total),
            max_file: opts.max_file.unwrap_or(file),
            max_depth: opts.max_depth.unwrap_or(depth),
        }
    }
}

/// Byte size: plain bytes, or K/M/G/T and KiB/MiB/GiB/TiB suffixes
/// (all binary, 1024-based).
pub(crate) fn parse_size(v: &str) -> Option<u64> {
    let v = v.trim();
    let lower = v.to_ascii_lowercase();
    let (num, mult) = [
        ("tib", 1024u64.pow(4)),
        ("gib", 1024u64.pow(3)),
        ("mib", 1024u64.pow(2)),
        ("kib", 1024),
        ("tb", 1024u64.pow(4)),
        ("gb", 1024u64.pow(3)),
        ("mb", 1024u64.pow(2)),
        ("kb", 1024),
        ("t", 1024u64.pow(4)),
        ("g", 1024u64.pow(3)),
        ("m", 1024u64.pow(2)),
        ("k", 1024),
        ("b", 1),
    ]
    .iter()
    .find_map(|(suffix, mult)| {
        lower
            .strip_suffix(suffix)
            .map(|n| (n.trim().to_string(), *mult))
    })
    .unwrap_or_else(|| (v.to_string(), 1));
    num.parse::<u64>().ok()?.checked_mul(mult)
}

pub(crate) fn parse_extract_cli(args: &[String], lang: Lang) -> Cli {
    let err = |msg: String| Cli::Error(msg, lang);
    let mut file: Option<String> = None;
    let mut to: Option<String> = None;
    let mut policy = Policy::Default;
    let mut overwrite = false;
    let mut json = false;
    let mut max_ratio: Option<f64> = None;
    let mut fail_on: Option<Severity> = None;
    let mut nested = NestedOpts::default();
    let mut max_files: Option<u64> = None;
    let mut max_total: Option<u64> = None;
    let mut max_file: Option<u64> = None;
    let mut max_depth: Option<u64> = None;
    let mut scan_opts = crate::scan::ScanOpts::default();

    let mut toks: Vec<String> = Vec::new();
    for a in args {
        if let Some((k, v)) = a.split_once('=') {
            if k.starts_with("--") && k.len() > 2 {
                toks.push(k.to_string());
                toks.push(v.to_string());
                continue;
            }
        }
        toks.push(a.clone());
    }
    let mut i = 0;
    while i < toks.len() {
        let a = toks[i].clone();
        macro_rules! value {
            () => {{
                i += 1;
                toks.get(i).cloned()
            }};
        }
        match a.as_str() {
            "--help" | "-h" => return Cli::Help(lang),
            "--overwrite" => overwrite = true,
            "--json" => json = true,
            "--sarif" => {
                return err(pick(
                    lang,
                    "extract 不支持 --sarif（SARIF 是 check 的输出）；用 --json",
                    "extract does not support --sarif (SARIF is a check output); use --json",
                )
                .into())
            }
            "--no-nested" => nested.enabled = false,
            "--nested" => nested.enabled = true,
            "--to" => match value!() {
                Some(v) => to = Some(v),
                None => {
                    return err(pick(
                        lang,
                        "--to 后面需要目标目录，例如 --to ./out",
                        "--to needs a destination directory, e.g. --to ./out",
                    )
                    .into())
                }
            },
            "--policy" => match value!().and_then(|v| Policy::parse(&v)) {
                Some(v) => policy = v,
                None => {
                    return err(pick(
                        lang,
                        "--policy 只接受 default|strict|strict-ci|windows|linux|agent|release",
                        "--policy expects default|strict|strict-ci|windows|linux|agent|release",
                    )
                    .into())
                }
            },
            "--max-ratio" => match value!()
                .and_then(|v| v.parse::<f64>().ok())
                .filter(|n| *n > 0.0 && n.is_finite())
            {
                Some(n) => max_ratio = Some(n),
                None => {
                    return err(pick(
                        lang,
                        "--max-ratio 后面需要一个正数",
                        "--max-ratio needs a positive number",
                    )
                    .into())
                }
            },
            "--fail-on" => match value!().and_then(|v| Severity::parse(&v)) {
                Some(v) => fail_on = Some(v),
                None => {
                    return err(pick(
                        lang,
                        "--fail-on 只接受 info|warn|high|critical",
                        "--fail-on expects info|warn|high|critical",
                    )
                    .into())
                }
            },
            "--nested-depth" => match value!()
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|n| *n <= 10)
            {
                Some(n) => nested.max_depth = n,
                None => {
                    return err(pick(
                        lang,
                        "--nested-depth 只接受 0-10 的整数",
                        "--nested-depth expects an integer 0-10",
                    )
                    .into())
                }
            },
            "--max-files" => match value!().and_then(|v| v.parse::<u64>().ok()) {
                Some(n) => max_files = Some(n),
                None => {
                    return err(pick(
                        lang,
                        "--max-files 后面需要一个整数",
                        "--max-files needs an integer",
                    )
                    .into())
                }
            },
            "--max-depth" => match value!().and_then(|v| v.parse::<u64>().ok()) {
                Some(n) => max_depth = Some(n),
                None => {
                    return err(pick(
                        lang,
                        "--max-depth 后面需要一个整数",
                        "--max-depth needs an integer",
                    )
                    .into())
                }
            },
            "--max-total-size" => match value!().and_then(|v| parse_size(&v)) {
                Some(n) => max_total = Some(n),
                None => {
                    return err(pick(
                        lang,
                        "--max-total-size 需要字节数或如 512MiB 的大小",
                        "--max-total-size needs a byte count or a size like 512MiB",
                    )
                    .into())
                }
            },
            "--max-file-size" => match value!().and_then(|v| parse_size(&v)) {
                Some(n) => max_file = Some(n),
                None => {
                    return err(pick(
                        lang,
                        "--max-file-size 需要字节数或如 256MiB 的大小",
                        "--max-file-size needs a byte count or a size like 256MiB",
                    )
                    .into())
                }
            },
            "--content-scan" => match value!().and_then(|v| crate::scan::ScanKind::parse(&v)) {
                Some(k) => scan_opts.kind = Some(k),
                None => {
                    return err(pick(
                        lang,
                        "--content-scan 只接受 clamav|yara|both（外部扫描器联动，默认不扫描）",
                        "--content-scan expects clamav|yara|both (external scanner integration; off by default)",
                    )
                    .into())
                }
            },
            "--yara-rules" => match value!() {
                Some(v) => scan_opts.yara_rules = Some(v),
                None => {
                    return err(pick(
                        lang,
                        "--yara-rules 后面需要规则文件路径",
                        "--yara-rules needs a rules file path",
                    )
                    .into())
                }
            },
            "--clamscan-path" => match value!() {
                Some(v) => scan_opts.clamscan_path = Some(v),
                None => {
                    return err(pick(
                        lang,
                        "--clamscan-path 后面需要 clamscan 路径",
                        "--clamscan-path needs the clamscan path",
                    )
                    .into())
                }
            },
            "--yara-path" => match value!() {
                Some(v) => scan_opts.yara_path = Some(v),
                None => {
                    return err(pick(
                        lang,
                        "--yara-path 后面需要 yara 路径",
                        "--yara-path needs the yara path",
                    )
                    .into())
                }
            },
            "--scan-timeout" => match value!()
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|n| (1..=86400).contains(n))
            {
                Some(n) => scan_opts.timeout_secs = n,
                None => {
                    return err(pick(
                        lang,
                        "--scan-timeout 只接受 1-86400 的秒数",
                        "--scan-timeout expects seconds in 1-86400",
                    )
                    .into())
                }
            },
            s if s.starts_with('-') && s.len() > 1 => {
                return err(if lang.is_zh() {
                    format!("不认识的选项「{s}」。试试 unpackvet --help")
                } else {
                    format!("unknown option \"{s}\". Try unpackvet --help")
                })
            }
            s => {
                if file.is_some() {
                    return err(
                        pick(lang, "一次只能解压一个文件", "only one archive at a time").into(),
                    );
                }
                file = Some(s.to_string());
            }
        }
        i += 1;
    }
    let Some(file) = file else {
        return err(pick(
            lang,
            "缺少要解压的文件，例如 unpackvet extract 包.zip --to ./out --policy strict",
            "missing archive, e.g. unpackvet extract archive.zip --to ./out --policy strict",
        )
        .into());
    };
    let Some(to) = to else {
        return err(pick(
            lang,
            "extract 必须显式指定目标目录 --to <目录>（不会默认解压到当前目录）",
            "extract requires an explicit destination --to <dir> (it never defaults to the current directory)",
        )
        .into());
    };
    if let Err(msg) = scan_opts.validate(lang) {
        return err(msg);
    }
    Cli::Extract(ExtractOpts {
        file,
        to,
        policy,
        overwrite,
        json,
        max_ratio,
        fail_on,
        nested,
        max_files,
        max_total,
        max_file,
        max_depth,
        lang,
        scan: scan_opts,
    })
}

// ---------------------------------------------------------------------------
// Entry-name validation / extraction plan
// ---------------------------------------------------------------------------

/// Normalise an entry name to safe relative components, or explain
/// why it can never be extracted. Backslashes count as separators
/// (a Windows-crafted `..\evil` must not become a literal filename
/// that later tools reinterpret). Empty and `.` components drop;
/// a bare `.`/`./` directory yields an empty component list.
fn normalize_components(name: &str, policy: Policy, lang: Lang) -> Result<Vec<String>, String> {
    let bad = |zh: &str, en: &str| -> String {
        if lang.is_zh() {
            format!("条目「{name}」：{zh}")
        } else {
            format!("entry \"{name}\": {en}")
        }
    };
    if name.is_empty() {
        return Err(bad("文件名为空", "empty entry name"));
    }
    if is_absolute_path(name) {
        return Err(bad(
            "绝对路径，拒绝解压",
            "absolute path; refusing to extract",
        ));
    }
    if name.chars().any(|c| {
        c.is_control()
            || is_invisible_char(c)
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(bad(
            "文件名含控制/双向文本/不可见字符，拒绝解压",
            "name contains control/bidi/invisible characters; refusing to extract",
        ));
    }
    let strict_names = matches!(policy, Policy::Strict | Policy::Windows) || cfg!(windows);
    let mut comps: Vec<String> = Vec::new();
    for comp in name.replace('\\', "/").split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            return Err(bad(
                "路径穿越（..），拒绝解压",
                "path traversal (..); refusing to extract",
            ));
        }
        if comp.len() > 255 {
            return Err(bad(
                "单段文件名超过 255 字节",
                "a path component exceeds 255 bytes",
            ));
        }
        if strict_names {
            let stem = comp
                .split('.')
                .next()
                .unwrap_or(comp)
                .trim_end_matches(' ')
                .to_ascii_lowercase();
            if WINDOWS_RESERVED.contains(&stem.as_str())
                || comp.ends_with('.')
                || comp.ends_with(' ')
                || comp.chars().any(|c| "<>:\"|?*".contains(c))
            {
                return Err(bad(
                    "Windows 保留名/非法字符/结尾点空格，严格策略拒绝解压",
                    "Windows reserved name / illegal character / trailing dot or space; strict policy refuses",
                ));
            }
        }
        comps.push(comp.to_string());
    }
    if comps.iter().map(|c| c.len() + 1).sum::<usize>() > 4096 {
        return Err(bad("路径总长超过 4096 字节", "path exceeds 4096 bytes"));
    }
    Ok(comps)
}

struct PlanEntry {
    components: Vec<String>,
    is_dir: bool,
    mode: u64,
}

impl PlanEntry {
    fn rel(&self) -> String {
        self.components.join("/")
    }
}

/// Hard-rule validation of every entry before anything is written.
/// Returns (plan, refusals); extraction proceeds only if refusals
/// is empty. Gate findings are added by the caller.
fn validate_entries(
    entries: &[Entry],
    format: &str,
    opts: &ExtractOpts,
    limits: Limits,
) -> (Vec<PlanEntry>, Vec<String>) {
    let lang = opts.lang;
    let mut refusals: Vec<String> = Vec::new();
    let mut plan: Vec<PlanEntry> = Vec::with_capacity(entries.len());
    if entries.len() as u64 > limits.max_files {
        refusals.push(if lang.is_zh() {
            format!(
                "条目数 {} 超过上限 {}（--max-files）",
                entries.len(),
                limits.max_files
            )
        } else {
            format!(
                "{} entries exceed the limit of {} (--max-files)",
                entries.len(),
                limits.max_files
            )
        });
    }
    let total: u64 = entries
        .iter()
        .fold(0u64, |a, e| a.saturating_add(e.uncompressed));
    if total > limits.max_total {
        refusals.push(if lang.is_zh() {
            format!(
                "解压总大小 {} 超过上限 {}（--max-total-size）",
                human_size(total),
                human_size(limits.max_total)
            )
        } else {
            format!(
                "total uncompressed size {} exceeds the limit of {} (--max-total-size)",
                human_size(total),
                human_size(limits.max_total)
            )
        });
    }
    let mut file_paths: HashSet<String> = HashSet::new();
    let mut folded_files: HashMap<String, String> = HashMap::new();
    let mut normalized_files: HashMap<String, String> = HashMap::new();
    // Windows 剥除键 → (首个相对路径, 是否目录)：尾点/空格配对
    // 与目录/文件大小写配对判定（check 的 WINDOWS_NAME_COLLISION
    // 与 CASE_COLLISION 口径，extract 必须一致拒绝）。
    let mut windows_stripped: HashMap<String, (String, bool)> = HashMap::new();
    let mut dir_paths: HashSet<String> = HashSet::new();
    for e in entries {
        let refuse = |refusals: &mut Vec<String>, zh: &str, en: &str| {
            refusals.push(if lang.is_zh() {
                format!("条目「{}」：{zh}", e.name)
            } else {
                format!("entry \"{}\": {en}", e.name)
            });
        };
        if e.is_symlink {
            refuse(
                &mut refusals,
                "符号链接不恢复，拒绝解压整个包",
                "symlinks are never restored; refusing the whole archive",
            );
        }
        if e.is_hardlink {
            refuse(
                &mut refusals,
                "硬链接不恢复，拒绝解压整个包",
                "hardlinks are never restored; refusing the whole archive",
            );
        }
        if let Some(kind) = e.special_file {
            refusals.push(if lang.is_zh() {
                format!("条目「{}」：特殊文件（{kind}）拒绝创建", e.name)
            } else {
                format!(
                    "entry \"{}\": special file ({kind}) is never created",
                    e.name
                )
            });
        }
        if !e.is_regular && !e.is_dir && !e.is_symlink && !e.is_hardlink && e.special_file.is_none()
        {
            refuse(
                &mut refusals,
                "不认识的条目类型，拒绝解压",
                "unrecognised entry type; refusing to extract",
            );
        }
        if e.setuid {
            refuse(
                &mut refusals,
                "带 setuid/setgid 位，拒绝解压",
                "carries setuid/setgid bits; refusing to extract",
            );
        }
        if e.encrypted {
            refuse(
                &mut refusals,
                "条目被加密，无法校验内容，拒绝解压",
                "entry is encrypted and cannot be verified; refusing to extract",
            );
        }
        if format == "zip" && e.is_regular && !matches!(e.zip_method, 0 | 8) {
            refusals.push(if lang.is_zh() {
                format!(
                    "条目「{}」：ZIP 压缩方法 {} 不支持（只支持 stored/deflate）",
                    e.name, e.zip_method
                )
            } else {
                format!(
                    "entry \"{}\": ZIP compression method {} is not supported (stored/deflate only)",
                    e.name, e.zip_method
                )
            });
        }
        if format == "zip" && e.zip_flags & 0x2040 != 0 {
            refuse(
                &mut refusals,
                "ZIP 强加密/掩码本地头标志，拒绝解压",
                "ZIP strong-encryption/masked-header flags; refusing to extract",
            );
        }
        if !e.is_dir && e.uncompressed > limits.max_file {
            refusals.push(if lang.is_zh() {
                format!(
                    "条目「{}」解压后 {}，超过单文件上限 {}（--max-file-size）",
                    e.name,
                    human_size(e.uncompressed),
                    human_size(limits.max_file)
                )
            } else {
                format!(
                    "entry \"{}\" is {} uncompressed, over the per-file limit of {} (--max-file-size)",
                    e.name,
                    human_size(e.uncompressed),
                    human_size(limits.max_file)
                )
            });
        }
        let components = match normalize_components(&e.name, opts.policy, lang) {
            Ok(c) => c,
            Err(m) => {
                refusals.push(m);
                Vec::new()
            }
        };
        if components.len() as u64 > limits.max_depth {
            refusals.push(if lang.is_zh() {
                format!(
                    "条目「{}」路径深度 {} 超过上限 {}（--max-depth）",
                    e.name,
                    components.len(),
                    limits.max_depth
                )
            } else {
                format!(
                    "entry \"{}\" path depth {} exceeds the limit of {} (--max-depth)",
                    e.name,
                    components.len(),
                    limits.max_depth
                )
            });
        }
        if components.is_empty() && !e.is_dir {
            refuse(
                &mut refusals,
                "文件名归一化后为空，拒绝解压",
                "name normalises to empty; refusing to extract",
            );
        }
        let rel = components.join("/");
        // Windows 会剥掉每段结尾的点和空格：a.txt 与 a.txt. 在
        // Windows 上是同一文件，后者会盖掉前者（--overwrite 时
        // 静默覆盖，默认时中途失败），与大小写冲突同等拒绝；
        // 目录/文件只差大小写（A/ 与 a）同理，纯文件大小写已在
        // 下面拒绝不重复。两条都是目录只是合并，放行。
        // On a Windows host Win32 strips/folds regardless of
        // --policy linux, so the allowance cannot be honoured
        // there and the pair is still refused.
        if (opts.policy != Policy::Linux || cfg!(windows))
            && (e.is_dir || e.is_regular)
            && !rel.is_empty()
        {
            let wkey = crate::windows_stripped_key(&rel);
            match windows_stripped.get(&wkey) {
                Some((prev, prev_is_dir))
                    if *prev != rel
                        && !(*prev_is_dir && e.is_dir)
                        && (wkey != rel.to_lowercase()
                            || wkey != prev.to_lowercase()
                            || *prev_is_dir
                            || e.is_dir) =>
                {
                    let stripped = wkey != rel.to_lowercase() || wkey != prev.to_lowercase();
                    refusals.push(if lang.is_zh() {
                        if stripped {
                            format!(
                                "条目「{}」与「{prev}」在 Windows 上是同一路径（尾点/空格会被剥掉），会互相覆盖，拒绝解压（Linux 上可用 --policy linux）",
                                e.name
                            )
                        } else {
                            format!(
                                "条目「{}」与「{prev}」只差大小写，在大小写不敏感文件系统上会互相冲突，拒绝解压（Linux 上可用 --policy linux）",
                                e.name
                            )
                        }
                    } else if stripped {
                        format!(
                            "entry \"{}\" is the same path as \"{prev}\" on Windows (trailing dots/spaces are stripped) and would overwrite it; refusing (on Linux, --policy linux allows it)",
                            e.name
                        )
                    } else {
                        format!(
                            "entry \"{}\" differs only by case from \"{prev}\" and would collide on a case-insensitive filesystem; refusing (on Linux, --policy linux allows it)",
                            e.name
                        )
                    });
                }
                _ => {
                    windows_stripped
                        .entry(wkey)
                        .or_insert((rel.clone(), e.is_dir));
                }
            }
        }
        if e.is_dir {
            if file_paths.contains(&rel) {
                refuse(
                    &mut refusals,
                    "与同名文件冲突",
                    "conflicts with a file of the same path",
                );
            }
            dir_paths.insert(rel);
        } else if e.is_regular && !rel.is_empty() {
            if !file_paths.insert(rel.clone()) {
                refuse(
                    &mut refusals,
                    "包内重名文件，拒绝解压（后者会盖掉前者）",
                    "duplicate file path in the archive; refusing (later copy would overwrite the earlier)",
                );
            }
            if dir_paths.contains(&rel) {
                refuse(
                    &mut refusals,
                    "与同名目录冲突",
                    "conflicts with a directory of the same path",
                );
            }
            // A file that is also a parent of another entry.
            let mut prefix = String::new();
            for comp in &components[..components.len().saturating_sub(1)] {
                if !prefix.is_empty() {
                    prefix.push('/');
                }
                prefix.push_str(comp);
                if file_paths.contains(&prefix) {
                    refuse(
                        &mut refusals,
                        "父路径同时是包内文件，拒绝解压",
                        "a parent path is also a file in the archive; refusing",
                    );
                    break;
                }
            }
            if opts.policy != Policy::Linux || cfg!(windows) {
                let folded = rel.to_lowercase();
                match folded_files.get(&folded) {
                    Some(prev) if *prev != rel => {
                        refusals.push(if lang.is_zh() {
                            format!(
                                "条目「{}」与「{prev}」只差大小写，在大小写不敏感文件系统上会互相覆盖，拒绝解压（Linux 上可用 --policy linux）",
                                e.name
                            )
                        } else {
                            format!(
                                "entry \"{}\" differs only by case from \"{prev}\" and would collide on a case-insensitive filesystem; refusing (on Linux, --policy linux allows it)",
                                e.name
                            )
                        });
                    }
                    _ => {
                        folded_files.insert(folded, rel.clone());
                    }
                }
                // NFC/NFD 同名在规范化不敏感文件系统（APFS/HFS+）
                // 上互相覆盖，与大小写冲突同等拒绝；纯大小写差异
                // 已在上面拒绝，不重复。
                let nkey = crate::normalize::nfd_key(&rel.to_lowercase());
                match normalized_files.get(&nkey) {
                    Some(prev) if *prev != rel && prev.to_lowercase() != rel.to_lowercase() => {
                        refusals.push(if lang.is_zh() {
                            format!(
                                "条目「{}」与「{prev}」是同一名字的不同 Unicode 写法（NFC/NFD），在规范化不敏感文件系统上会互相覆盖，拒绝解压（Linux 上可用 --policy linux）",
                                e.name
                            )
                        } else {
                            format!(
                                "entry \"{}\" is the same name as \"{prev}\" in a different Unicode spelling (NFC/NFD) and would collide on a normalization-insensitive filesystem; refusing (on Linux, --policy linux allows it)",
                                e.name
                            )
                        });
                    }
                    _ => {
                        normalized_files.entry(nkey).or_insert(rel);
                    }
                }
            }
        }
        plan.push(PlanEntry {
            components,
            is_dir: e.is_dir,
            mode: e.mode,
        });
    }
    (plan, refusals)
}

// ---------------------------------------------------------------------------
// Destination writer: temp file + verified placement + cleanup ledger
// ---------------------------------------------------------------------------

struct ExtractedFile {
    rel: String,
    size: u64,
    sha256: String,
    mode: u64,
    target: PathBuf,
}

struct FileSink {
    file: fs::File,
    sha: Sha256,
    crc: u32,
    size: u64,
    limit: u64,
    lang: Lang,
}

impl FileSink {
    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        if self.size + chunk.len() as u64 > self.limit {
            return Err(pick(
                self.lang,
                "实际解压大小超过限额（声明大小不可信），已中止",
                "actual decompressed size exceeds the limit (declared size was lying); aborted",
            )
            .into());
        }
        self.file.write_all(chunk).map_err(|e| {
            if self.lang.is_zh() {
                format!("写文件失败：{e}")
            } else {
                format!("failed writing file: {e}")
            }
        })?;
        self.sha.update(chunk);
        self.crc = inflate::crc32_update(self.crc, chunk);
        self.size += chunk.len() as u64;
        Ok(())
    }
    fn crc32(&self) -> u32 {
        self.crc ^ 0xFFFF_FFFF
    }
}

struct TempFile {
    temp_path: PathBuf,
    target: PathBuf,
    rel: String,
    mode: u64,
    sink: FileSink,
}

struct DestWriter {
    root: PathBuf,
    overwrite: bool,
    policy: Policy,
    lang: Lang,
    limits: Limits,
    created_files: Vec<PathBuf>,
    overwritten_files: Vec<PathBuf>,
    created_dirs: Vec<PathBuf>,
    dir_modes: Vec<(PathBuf, u64)>,
    files: Vec<ExtractedFile>,
    bytes_written: u64,
    counter: u64,
    dest_created: bool,
}

impl DestWriter {
    fn target_for(&self, components: &[String]) -> PathBuf {
        let mut p = self.root.clone();
        for c in components {
            p.push(c);
        }
        p
    }

    /// Create parent directories component by component, refusing
    /// symlinked or non-directory components.
    fn ensure_dir(&mut self, components: &[String]) -> Result<PathBuf, String> {
        let mut cur = self.root.clone();
        for comp in components {
            cur.push(comp);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(if self.lang.is_zh() {
                            format!("目标路径中有符号链接「{}」，拒绝顺着链接写", cur.display())
                        } else {
                            format!(
                                "destination path contains a symlink \"{}\"; refusing to write through it",
                                cur.display()
                            )
                        });
                    }
                    if !meta.is_dir() {
                        return Err(if self.lang.is_zh() {
                            format!("目标「{}」已存在且不是目录", cur.display())
                        } else {
                            format!(
                                "destination \"{}\" exists and is not a directory",
                                cur.display()
                            )
                        });
                    }
                }
                Err(_) => {
                    fs::create_dir(&cur).map_err(|e| {
                        if self.lang.is_zh() {
                            format!("创建目录「{}」失败：{e}", cur.display())
                        } else {
                            format!("failed creating directory \"{}\": {e}", cur.display())
                        }
                    })?;
                    self.created_dirs.push(cur.clone());
                }
            }
        }
        Ok(cur)
    }

    fn begin_file(
        &mut self,
        components: &[String],
        archived_mode: u64,
    ) -> Result<TempFile, String> {
        let parent = self.ensure_dir(&components[..components.len() - 1])?;
        let target = self.target_for(components);
        // Pre-placement target check (the hard-link placement below
        // is the atomic guard for the no-overwrite case).
        if let Ok(meta) = fs::symlink_metadata(&target) {
            if meta.file_type().is_symlink() {
                return Err(if self.lang.is_zh() {
                    format!("目标「{}」是符号链接，拒绝写入", target.display())
                } else {
                    format!(
                        "destination \"{}\" is a symlink; refusing to write",
                        target.display()
                    )
                });
            }
            if meta.is_dir() {
                return Err(if self.lang.is_zh() {
                    format!("目标「{}」已存在且是目录", target.display())
                } else {
                    format!(
                        "destination \"{}\" exists and is a directory",
                        target.display()
                    )
                });
            }
            if !self.overwrite {
                return Err(if self.lang.is_zh() {
                    format!(
                        "目标「{}」已存在，未指定 --overwrite，拒绝覆盖",
                        target.display()
                    )
                } else {
                    format!(
                        "destination \"{}\" already exists and --overwrite was not given; refusing to overwrite",
                        target.display()
                    )
                });
            }
        }
        let remaining_total = self.limits.max_total.saturating_sub(self.bytes_written);
        let limit = self.limits.max_file.min(remaining_total);
        // Create-new temp file in the target directory.
        let mut temp_path = PathBuf::new();
        let mut file = None;
        for _ in 0..100 {
            self.counter += 1;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            temp_path = parent.join(format!(
                ".unpackvet-tmp-{}-{}-{:x}",
                std::process::id(),
                self.counter,
                nanos ^ (self.counter as u128) << 64
            ));
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&temp_path) {
                Ok(f) => {
                    file = Some(f);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(if self.lang.is_zh() {
                        format!("创建临时文件失败：{e}")
                    } else {
                        format!("failed creating temp file: {e}")
                    })
                }
            }
        }
        let file = file.ok_or_else(|| {
            pick(
                self.lang,
                "创建临时文件失败（名字冲突过多）",
                "failed creating temp file (too many name collisions)",
            )
            .to_string()
        })?;
        let mut mode = archived_mode & 0o777;
        if mode == 0 {
            mode = 0o644;
        }
        if matches!(self.policy, Policy::Strict | Policy::Agent) {
            mode &= 0o666; // strip executable bits under strict/agent
        }
        Ok(TempFile {
            temp_path,
            target,
            rel: components.join("/"),
            mode,
            sink: FileSink {
                file,
                sha: Sha256::new(),
                crc: 0xFFFF_FFFF,
                size: 0,
                limit,
                lang: self.lang,
            },
        })
    }

    /// Place a verified temp file at its target. No-overwrite uses
    /// hard-link placement (fails atomically if the target appeared
    /// meanwhile); overwrite renames over a re-checked regular file.
    fn finish_file(&mut self, temp: TempFile) -> Result<(), String> {
        let TempFile {
            temp_path,
            target,
            rel,
            mode,
            sink,
        } = temp;
        let size = sink.size;
        let sha256 = sink.sha.hex();
        drop(sink.file);
        let existed = fs::symlink_metadata(&target).is_ok();
        let place = |this: &Self| -> Result<(), String> {
            if this.overwrite {
                if let Ok(meta) = fs::symlink_metadata(&target) {
                    if meta.file_type().is_symlink() || meta.is_dir() {
                        let _ = fs::remove_file(&temp_path);
                        return Err(pick(
                            this.lang,
                            "目标在解压期间变成了符号链接/目录，拒绝覆盖",
                            "destination turned into a symlink/directory during extraction; refusing to overwrite",
                        )
                        .into());
                    }
                    #[cfg(windows)]
                    {
                        let _ = fs::remove_file(&target);
                    }
                }
                fs::rename(&temp_path, &target).map_err(|e| {
                    let _ = fs::remove_file(&temp_path);
                    if this.lang.is_zh() {
                        format!("落位文件「{}」失败：{e}", target.display())
                    } else {
                        format!("failed placing file \"{}\": {e}", target.display())
                    }
                })
            } else {
                match fs::hard_link(&temp_path, &target) {
                    Ok(()) => {
                        let _ = fs::remove_file(&temp_path);
                        Ok(())
                    }
                    Err(_) if fs::symlink_metadata(&target).is_err() => {
                        // Filesystem without hard links: fall back to
                        // rename after re-checking absence (small
                        // race window, documented).
                        fs::rename(&temp_path, &target).map_err(|e| {
                            let _ = fs::remove_file(&temp_path);
                            if this.lang.is_zh() {
                                format!("落位文件「{}」失败：{e}", target.display())
                            } else {
                                format!("failed placing file \"{}\": {e}", target.display())
                            }
                        })
                    }
                    Err(e) => {
                        let _ = fs::remove_file(&temp_path);
                        Err(if this.lang.is_zh() {
                            format!(
                                "目标「{}」已存在或落位失败（{e}），未指定 --overwrite",
                                target.display()
                            )
                        } else {
                            format!(
                                "destination \"{}\" already exists or placement failed ({e}); --overwrite was not given",
                                target.display()
                            )
                        })
                    }
                }
            }
        };
        place(self)?;
        if existed && self.overwrite {
            self.overwritten_files.push(target.clone());
        } else {
            self.created_files.push(target.clone());
        }
        self.bytes_written += size;
        self.files.push(ExtractedFile {
            rel,
            size,
            sha256,
            mode,
            target,
        });
        Ok(())
    }

    fn abort_temp(&self, temp: &TempFile) {
        let _ = fs::remove_file(&temp.temp_path);
    }

    /// Remove everything this run created (deepest dirs last-in
    /// first). Overwritten files are removed too — their originals
    /// cannot be restored — and reported by the caller.
    fn cleanup(&mut self) -> Vec<String> {
        let mut problems = Vec::new();
        for f in self
            .created_files
            .iter()
            .chain(self.overwritten_files.iter())
        {
            if let Err(e) = fs::remove_file(f) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    problems.push(format!("{}: {e}", f.display()));
                }
            }
        }
        let mut dirs = self.created_dirs.clone();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
        for d in dirs {
            if let Err(e) = fs::remove_dir(&d) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    problems.push(format!("{}: {e}", d.display()));
                }
            }
        }
        if self.dest_created {
            let _ = fs::remove_dir(&self.root);
        }
        problems
    }
}

// ---------------------------------------------------------------------------
// Streaming TAR extractor, re-validated against the checked entries
// ---------------------------------------------------------------------------

use crate::{parse_pax, tar_checksum_ok, tar_field, tar_octal, MAX_ENTRIES, MAX_NAME_BYTES};

struct TarHead {
    name: String,
    size: u64,
    typeflag: u8,
}

enum TarXState {
    Header(Vec<u8>),
    Body {
        remaining: u64, // padded
        body_left: u64, // unpadded
        capture: Option<Vec<u8>>,
        capture_len: usize,
        head: Box<TarHead>,
        temp: Option<Box<TempFile>>,
    },
    Done,
}

struct TarExtractor<'a> {
    lang: Lang,
    writer: &'a mut DestWriter,
    expected: &'a [Entry],
    plan: &'a [PlanEntry],
    idx: usize,
    state: TarXState,
    pending_pax: HashMap<String, String>,
    pending_pax_bytes: usize,
    pending_long_name: Option<String>,
    pending_long_link: Option<String>,
    zero_blocks: u32,
    finished: bool,
    headers_seen: u64,
    saw_any: bool,
}

impl<'a> TarExtractor<'a> {
    fn new(
        lang: Lang,
        writer: &'a mut DestWriter,
        expected: &'a [Entry],
        plan: &'a [PlanEntry],
    ) -> Self {
        TarExtractor {
            lang,
            writer,
            expected,
            plan,
            idx: 0,
            state: TarXState::Header(Vec::with_capacity(512)),
            pending_pax: HashMap::new(),
            pending_pax_bytes: 0,
            pending_long_name: None,
            pending_long_link: None,
            zero_blocks: 0,
            finished: false,
            headers_seen: 0,
            saw_any: false,
        }
    }

    fn feed(&mut self, mut data: &[u8]) -> Result<(), String> {
        while !data.is_empty() {
            match &mut self.state {
                TarXState::Done => {
                    if data.iter().any(|&b| b != 0) {
                        return Err(pick(
                            self.lang,
                            "TAR 结束标记之后还有非零数据，拒绝继续解压",
                            "non-zero data after the TAR end-of-archive marker; refusing to continue",
                        )
                        .into());
                    }
                    return Ok(());
                }
                TarXState::Header(buf) => {
                    let take = (512 - buf.len()).min(data.len());
                    buf.extend_from_slice(&data[..take]);
                    data = &data[take..];
                    if buf.len() == 512 {
                        let block = std::mem::replace(buf, Vec::with_capacity(512));
                        self.on_header(&block)?;
                    }
                }
                TarXState::Body {
                    remaining,
                    body_left,
                    capture,
                    capture_len,
                    temp,
                    ..
                } => {
                    let take = (*remaining).min(data.len() as u64) as usize;
                    let chunk = &data[..take];
                    if let Some(cap) = capture {
                        let want = (*capture_len).saturating_sub(cap.len()).min(take);
                        cap.extend_from_slice(&chunk[..want]);
                    }
                    if *body_left > 0 {
                        let write_len = (*body_left).min(take as u64) as usize;
                        if let Some(t) = temp {
                            if let Err(e) = t.sink.write_chunk(&chunk[..write_len]) {
                                let t = temp.take().unwrap();
                                self.writer.abort_temp(&t);
                                return Err(e);
                            }
                        }
                        *body_left -= write_len as u64;
                    }
                    *remaining -= take as u64;
                    data = &data[take..];
                    if *remaining == 0 {
                        let old = std::mem::replace(
                            &mut self.state,
                            TarXState::Header(Vec::with_capacity(512)),
                        );
                        if let TarXState::Body {
                            capture,
                            head,
                            temp,
                            ..
                        } = old
                        {
                            self.on_body_done(
                                *head,
                                capture.unwrap_or_default(),
                                temp.map(|b| *b),
                            )?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn on_header(&mut self, block: &[u8]) -> Result<(), String> {
        let lang = self.lang;
        if block.iter().all(|&b| b == 0) {
            self.saw_any = true;
            self.zero_blocks += 1;
            if self.zero_blocks >= 2 {
                self.finished = true;
                self.state = TarXState::Done;
            }
            return Ok(());
        }
        if !tar_checksum_ok(block) {
            return Err(pick(
                lang,
                "TAR 头部校验和不对，与体检结果不一致，中止解压",
                "TAR header checksum mismatch, inconsistent with the checked entries; aborting",
            )
            .into());
        }
        self.saw_any = true;
        self.zero_blocks = 0;
        self.headers_seen += 1;
        if self.headers_seen > MAX_ENTRIES {
            return Err(pick(
                lang,
                "TAR 条目数超过安全上限",
                "TAR entry count exceeds the safety limit",
            )
            .into());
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
        let size = tar_octal(block, 124, 12, lang)?;
        let typeflag = block[156];
        let padded = size
            .checked_add(511)
            .map(|v| v / 512 * 512)
            .ok_or_else(|| {
                pick(lang, "TAR 条目大小溢出", "TAR entry size overflows").to_string()
            })?;
        let capture_ext = matches!(typeflag, b'x' | b'g' | b'L' | b'K');
        if capture_ext {
            let cap = if matches!(typeflag, b'x' | b'g') {
                MAX_NAME_BYTES * 16
            } else {
                MAX_NAME_BYTES
            };
            if size > cap as u64 {
                return Err(pick(
                    lang,
                    "TAR pax/长名扩展头过大，拒绝解析",
                    "TAR pax/longname extended header is too large; refusing",
                )
                .into());
            }
        }
        let head = TarHead {
            name,
            size,
            typeflag,
        };
        // For real entries, resolve the effective name/size now and
        // match against the checked list before writing a byte.
        let mut temp: Option<TempFile> = None;
        if !capture_ext {
            let eff_name = self
                .pending_pax
                .get("path")
                .cloned()
                .or_else(|| self.pending_long_name.clone())
                .unwrap_or_else(|| head.name.clone());
            if let Some(pax_size) = self.pending_pax.get("size") {
                if pax_size.parse::<u64>().ok() != Some(size) {
                    return Err(pick(
                        lang,
                        "TAR pax size 与头部大小不一致，拒绝解压（解析差异风险）",
                        "TAR pax size disagrees with the header size; refusing (parser-differential risk)",
                    )
                    .into());
                }
            }
            let expected = self.expected.get(self.idx).ok_or_else(|| {
                pick(
                    lang,
                    "TAR 实际条目比体检时多，中止解压",
                    "TAR has more entries than when checked; aborting",
                )
                .to_string()
            })?;
            if expected.name != eff_name || expected.uncompressed != size {
                return Err(if lang.is_zh() {
                    format!("TAR 条目「{eff_name}」与体检记录不一致，中止解压",)
                } else {
                    format!("TAR entry \"{eff_name}\" does not match the checked record; aborting")
                });
            }
            let plan = &self.plan[self.idx];
            if expected.is_dir {
                let dir = self.writer.ensure_dir(&plan.components)?;
                if !plan.components.is_empty() {
                    self.writer.dir_modes.push((dir, plan.mode));
                }
            } else if expected.is_regular {
                temp = Some(self.writer.begin_file(&plan.components, plan.mode)?);
            } else {
                return Err(pick(
                    lang,
                    "TAR 条目类型在解压时被拒绝（链接/特殊/未知）",
                    "TAR entry type refused at extraction (link/special/unknown)",
                )
                .into());
            }
        }
        if padded == 0 {
            self.on_body_done(head, Vec::new(), temp)
        } else {
            self.state = TarXState::Body {
                remaining: padded,
                body_left: size,
                capture: if capture_ext { Some(Vec::new()) } else { None },
                capture_len: size as usize,
                head: Box::new(head),
                temp: temp.map(Box::new),
            };
            Ok(())
        }
    }

    fn on_body_done(
        &mut self,
        head: TarHead,
        body: Vec<u8>,
        temp: Option<TempFile>,
    ) -> Result<(), String> {
        let lang = self.lang;
        match head.typeflag {
            b'x' | b'g' => {
                const MAX_PAX_KEYS: usize = 1024;
                const MAX_PAX_BYTES: usize = 1024 * 1024;
                if body.iter().filter(|&&b| b == b'\n').count() > MAX_PAX_KEYS {
                    return Err(pick(
                        lang,
                        "TAR pax 扩展头记录过多，拒绝解析",
                        "TAR pax extended header has too many records; refusing",
                    )
                    .into());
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
                        return Err(pick(
                            lang,
                            "TAR pax 待用扩展数据超过安全上限，拒绝解析",
                            "pending TAR pax data exceeds the safety limit; refusing",
                        )
                        .into());
                    }
                    self.pending_pax_bytes = self.pending_pax_bytes + add - replaced;
                    self.pending_pax.insert(k, v);
                }
                Ok(())
            }
            b'L' => {
                self.pending_long_name =
                    Some(String::from_utf8_lossy(tar_field(&body, 0, body.len())).into_owned());
                Ok(())
            }
            b'K' => {
                self.pending_long_link =
                    Some(String::from_utf8_lossy(tar_field(&body, 0, body.len())).into_owned());
                Ok(())
            }
            _ => {
                // Consume pending overrides exactly as the checker did.
                if let Some(p) = self.pending_pax.remove("path") {
                    self.pending_pax_bytes = self.pending_pax_bytes.saturating_sub(4 + p.len());
                }
                if let Some(p) = self.pending_pax.remove("linkpath") {
                    self.pending_pax_bytes = self.pending_pax_bytes.saturating_sub(8 + p.len());
                }
                if let Some(v) = self.pending_pax.remove("size") {
                    self.pending_pax_bytes = self.pending_pax_bytes.saturating_sub(4 + v.len());
                }
                self.pending_long_name = None;
                self.pending_long_link = None;
                self.idx += 1;
                if let Some(t) = temp {
                    if t.sink.size != head.size {
                        self.writer.abort_temp(&t);
                        return Err(pick(
                            lang,
                            "TAR 条目实际大小与声明不一致，中止解压",
                            "TAR entry actual size differs from its declaration; aborting",
                        )
                        .into());
                    }
                    self.writer.finish_file(t)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn finish(self) -> Result<(), String> {
        let lang = self.lang;
        match &self.state {
            TarXState::Body { head, .. } => {
                return Err(if lang.is_zh() {
                    format!("TAR 条目「{}」的数据被截断", head.name)
                } else {
                    format!("TAR entry \"{}\" data is truncated", head.name)
                });
            }
            TarXState::Header(buf) if !buf.is_empty() && !self.finished => {
                return Err(pick(
                    lang,
                    "TAR 头部被截断（不足 512 字节）",
                    "TAR header is truncated (under 512 bytes)",
                )
                .into());
            }
            _ => {}
        }
        if self.idx != self.expected.len() {
            return Err(pick(
                lang,
                "TAR 实际条目比体检时少，中止解压",
                "TAR has fewer entries than when checked; aborting",
            )
            .into());
        }
        let _ = self.saw_any;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

struct Outcome {
    status: &'static str, // extracted | refused | failed
    exit_code: u8,
    format: &'static str,
    archive_sha256: String,
    report: Option<Report>,
    files: Vec<ExtractedFile>,
    dirs_created: u64,
    bytes_written: u64,
    refusals: Vec<String>,
    error: Option<String>,
    cleanup_note: Option<String>,
    overwritten: Vec<String>,
}

impl Outcome {
    fn failed(format: &'static str, sha: String, error: String) -> Outcome {
        Outcome {
            status: "failed",
            exit_code: 2,
            format,
            archive_sha256: sha,
            report: None,
            files: Vec::new(),
            dirs_created: 0,
            bytes_written: 0,
            refusals: Vec::new(),
            error: Some(error),
            cleanup_note: None,
            overwritten: Vec::new(),
        }
    }
}

/// Canonical base for destination comparisons: canonicalise the
/// nearest existing ancestor, then append the rest lexically.
fn canonical_base(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(path)
    };
    let mut existing = abs.clone();
    let mut rest: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(&existing) {
            let mut out = canon;
            for part in rest.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match existing.file_name() {
            Some(name) => {
                rest.push(name.to_os_string());
                existing.pop();
            }
            None => return abs,
        }
    }
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn run_extract(opts: &ExtractOpts) -> u8 {
    let outcome = extract_inner(opts);
    print_outcome(opts, &outcome);
    outcome.exit_code
}

fn extract_inner(opts: &ExtractOpts) -> Outcome {
    let lang = opts.lang;
    let limits = Limits::resolve(opts);
    let max_ratio = opts.max_ratio.unwrap_or_else(|| opts.policy.max_ratio());

    // 1. Read once through one handle; check those exact bytes.
    let (mut handle, data) = match read_archive_once(&opts.file, lang) {
        Ok(v) => v,
        Err(e) => return Outcome::failed("unknown", String::new(), e),
    };
    let archive_sha256 = sha256_hex(&data);
    // Extract's own limits govern; the check budget stays
    // permissive here so gate behaviour does not change.
    let inspect_opts = InspectOpts {
        nested: opts.nested,
        verify_data: false,
        budget: Budget::permissive(),
    };
    let mut state = RunState::new(&inspect_opts.budget);
    let (mut report, entries) = match inspect_full(
        &opts.file,
        &data,
        max_ratio,
        lang,
        &inspect_opts,
        0,
        &mut state,
    ) {
        Ok(v) => v,
        Err(e) => return Outcome::failed("unknown", archive_sha256, e),
    };
    let format = report.format;
    report.apply_policy(opts.policy, opts.fail_on);
    if opts.scan.requested() {
        // External content scan before anything is written; the
        // scan materialises entry bodies from the same checked
        // bytes into a private temp dir and deletes them after.
        crate::scan::apply_content_scan(
            &mut report,
            &entries,
            &data,
            &opts.scan,
            opts.nested,
            lang,
        );
        report
            .findings
            .sort_by_key(|f| std::cmp::Reverse(f.severity));
        if report.content_scan.status == "unavailable" {
            let mut out = Outcome::failed(format, archive_sha256, report.content_scan.note.clone());
            out.report = Some(report);
            return out;
        }
    }
    if report.exit_override.is_some() {
        let msg = report
            .findings
            .first()
            .map(|f| f.message.clone())
            .unwrap_or_else(|| pick(lang, "格式不支持", "unsupported format").to_string());
        let mut out = Outcome::failed(format, archive_sha256, msg);
        out.report = Some(report);
        return out;
    }

    // 2. Gate findings + hard rules, before writing anything.
    let mut refusals: Vec<String> = report
        .findings
        .iter()
        .filter(|f| f.severity >= report.fail_on)
        .map(|f| {
            if f.entry.is_empty() {
                format!("[{}] {}", f.code, f.message)
            } else {
                format!("[{}] {}: {}", f.code, f.entry, f.message)
            }
        })
        .collect();
    let (plan, hard_refusals) = validate_entries(&entries, format, opts, limits);
    refusals.extend(hard_refusals);
    if report.content_scan.blocks_extract()
        && !refusals
            .iter()
            .any(|r| r.contains("CONTENT_") || r.contains("MALWARE") || r.contains("YARA"))
    {
        refusals.push(if lang.is_zh() {
            format!(
                "[CONTENT_SCAN] 内容扫描未完成或有命中（状态 {}），拒绝解压",
                report.content_scan.status
            )
        } else {
            format!(
                "[CONTENT_SCAN] content scan incomplete or matched (status {}); refusing to extract",
                report.content_scan.status
            )
        });
    }

    // ZIP local-header pre-validation + overlap check.
    if format == "zip" {
        let mut intervals: Vec<(usize, usize, String)> = Vec::new();
        for e in &entries {
            match zip_local_data_range(&data, e, lang) {
                Ok(range) => {
                    intervals.push((e.zip_local_offset as usize, range.end, e.name.clone()))
                }
                Err(err) => refusals.push(format!("[{}] {}: {}", err.code, e.name, err.message)),
            }
        }
        intervals.sort();
        for pair in intervals.windows(2) {
            if pair[1].0 < pair[0].1 {
                refusals.push(if lang.is_zh() {
                    format!(
                        "ZIP 条目「{}」与「{}」的数据区重叠，拒绝解压",
                        pair[0].2, pair[1].2
                    )
                } else {
                    format!(
                        "ZIP entries \"{}\" and \"{}\" have overlapping data ranges; refusing",
                        pair[0].2, pair[1].2
                    )
                });
            }
        }
    }

    // 3. Destination pre-checks (still nothing written/created).
    let dest = Path::new(&opts.to);
    let dest_exists = fs::symlink_metadata(dest).is_ok();
    if dest_exists {
        match fs::symlink_metadata(dest) {
            Ok(meta) if meta.file_type().is_symlink() => {
                refusals.push(if lang.is_zh() {
                    format!("目标目录「{}」是符号链接，拒绝解压到链接里", opts.to)
                } else {
                    format!(
                        "destination \"{}\" is a symlink; refusing to extract through it",
                        opts.to
                    )
                });
            }
            Ok(meta) if !meta.is_dir() => {
                refusals.push(if lang.is_zh() {
                    format!("目标「{}」已存在且不是目录", opts.to)
                } else {
                    format!("destination \"{}\" exists and is not a directory", opts.to)
                });
            }
            _ => {}
        }
    }
    // Never overwrite the archive itself.
    if let Ok(archive_canon) = fs::canonicalize(&opts.file) {
        let base = canonical_base(dest);
        for p in &plan {
            if p.is_dir || p.components.is_empty() {
                continue;
            }
            let mut target = base.clone();
            for c in &p.components {
                target.push(c);
            }
            if lexical_normalize(&target) == archive_canon {
                refusals.push(if lang.is_zh() {
                    format!("条目「{}」会覆盖压缩包本身，拒绝解压", p.rel())
                } else {
                    format!(
                        "entry \"{}\" would overwrite the archive itself; refusing",
                        p.rel()
                    )
                });
            }
        }
    }
    // Existing targets / symlinked parents inside an existing dest.
    if dest_exists && refusals.is_empty() {
        for p in &plan {
            if p.components.is_empty() {
                continue;
            }
            let mut cur = dest.to_path_buf();
            let last = p.components.len() - 1;
            for (i, comp) in p.components.iter().enumerate() {
                cur.push(comp);
                if let Ok(meta) = fs::symlink_metadata(&cur) {
                    if meta.file_type().is_symlink() {
                        refusals.push(if lang.is_zh() {
                            format!(
                                "目标路径中有符号链接「{}」，拒绝顺着链接写",
                                cur.display()
                            )
                        } else {
                            format!(
                                "destination path contains a symlink \"{}\"; refusing to write through it",
                                cur.display()
                            )
                        });
                        break;
                    }
                    if i < last && !meta.is_dir() {
                        refusals.push(if lang.is_zh() {
                            format!("目标「{}」已存在且不是目录", cur.display())
                        } else {
                            format!(
                                "destination \"{}\" exists and is not a directory",
                                cur.display()
                            )
                        });
                        break;
                    }
                    if i == last && !p.is_dir && meta.is_dir() {
                        refusals.push(if lang.is_zh() {
                            format!("目标「{}」已存在且是目录", cur.display())
                        } else {
                            format!(
                                "destination \"{}\" exists and is a directory",
                                cur.display()
                            )
                        });
                    }
                    if i == last && !p.is_dir && !opts.overwrite {
                        refusals.push(if lang.is_zh() {
                            format!(
                                "目标「{}」已存在，未指定 --overwrite，拒绝覆盖",
                                cur.display()
                            )
                        } else {
                            format!(
                                "destination \"{}\" already exists and --overwrite was not given; refusing to overwrite",
                                cur.display()
                            )
                        });
                    }
                }
            }
        }
    }

    if !refusals.is_empty() {
        return Outcome {
            status: "refused",
            exit_code: 1,
            format,
            archive_sha256,
            report: Some(report),
            files: Vec::new(),
            dirs_created: 0,
            bytes_written: 0,
            refusals,
            error: None,
            cleanup_note: Some(
                pick(
                    lang,
                    "拒绝时没有写任何文件，目标目录也没有创建。",
                    "nothing was written and the destination was not created.",
                )
                .into(),
            ),
            overwritten: Vec::new(),
        };
    }

    // 4. Create destination and write.
    let mut dest_created = false;
    if !dest_exists {
        if let Err(e) = fs::create_dir_all(dest) {
            let mut out = Outcome::failed(
                format,
                archive_sha256,
                if lang.is_zh() {
                    format!("创建目标目录「{}」失败：{e}", opts.to)
                } else {
                    format!("failed creating destination \"{}\": {e}", opts.to)
                },
            );
            out.report = Some(report);
            return out;
        }
        dest_created = true;
    }
    let mut writer = DestWriter {
        root: dest.to_path_buf(),
        overwrite: opts.overwrite,
        policy: opts.policy,
        lang,
        limits,
        created_files: Vec::new(),
        overwritten_files: Vec::new(),
        created_dirs: Vec::new(),
        dir_modes: Vec::new(),
        files: Vec::new(),
        bytes_written: 0,
        counter: 0,
        dest_created,
    };

    let write_result = write_all(opts, format, &data, &entries, &plan, &mut writer)
        .and_then(|()| {
            // 5. TOCTOU: re-read through the same handle, compare hash.
            let again = reread_handle(&mut handle).map_err(|e| {
                if lang.is_zh() {
                    format!("解压后复读压缩包失败：{e}")
                } else {
                    format!("failed re-reading the archive after extraction: {e}")
                }
            })?;
            if sha256_hex(&again) != archive_sha256 {
                return Err(pick(
                    lang,
                    "压缩包在解压期间被原地修改（哈希不一致），已删除解出的文件",
                    "the archive was modified in place during extraction (hash mismatch); extracted files were removed",
                )
                .into());
            }
            // Verify placed files still hash to what was written.
            for f in &writer.files {
                let bytes = fs::read(&f.target).map_err(|e| {
                    if lang.is_zh() {
                        format!("复读解出文件「{}」失败：{e}", f.rel)
                    } else {
                        format!("failed re-reading extracted file \"{}\": {e}", f.rel)
                    }
                })?;
                if bytes.len() as u64 != f.size || sha256_hex(&bytes) != f.sha256 {
                    return Err(if lang.is_zh() {
                        format!(
                            "解出文件「{}」在落位后被改动（哈希不一致），已删除解出的文件",
                            f.rel
                        )
                    } else {
                        format!(
                            "extracted file \"{}\" changed after placement (hash mismatch); extracted files were removed",
                            f.rel
                        )
                    });
                }
            }
            apply_modes(&mut writer)
        });

    match write_result {
        Ok(()) => Outcome {
            status: "extracted",
            exit_code: 0,
            format,
            archive_sha256,
            dirs_created: writer.created_dirs.len() as u64,
            bytes_written: writer.bytes_written,
            files: writer.files,
            report: Some(report),
            refusals: Vec::new(),
            error: None,
            cleanup_note: None,
            overwritten: writer
                .overwritten_files
                .iter()
                .map(|p| p.display().to_string())
                .collect(),
        },
        Err(e) => {
            let overwritten: Vec<String> = writer
                .overwritten_files
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            let problems = writer.cleanup();
            let mut note = if lang.is_zh() {
                "失败后已清理本次解出的文件和新建目录。".to_string()
            } else {
                "files and directories created by this run were cleaned up after the failure."
                    .to_string()
            };
            if !overwritten.is_empty() {
                note.push_str(if lang.is_zh() {
                    "注意：--overwrite 已替换的文件原内容无法恢复（新文件也已删除）。"
                } else {
                    " Note: originals replaced under --overwrite cannot be restored (the new files were removed too)."
                });
            }
            if !problems.is_empty() {
                note.push_str(&format!(
                    " {}: {}",
                    pick(lang, "清理未完全成功", "cleanup incomplete"),
                    problems.join("; ")
                ));
            }
            Outcome {
                status: "failed",
                exit_code: 2,
                format,
                archive_sha256,
                report: Some(report),
                files: Vec::new(),
                dirs_created: 0,
                bytes_written: 0,
                refusals: Vec::new(),
                error: Some(e),
                cleanup_note: Some(note),
                overwritten,
            }
        }
    }
}

fn apply_modes(writer: &mut DestWriter) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in &writer.files {
            fs::set_permissions(&f.target, fs::Permissions::from_mode(f.mode as u32)).map_err(
                |e| {
                    if writer.lang.is_zh() {
                        format!("设置文件权限「{}」失败：{e}", f.rel)
                    } else {
                        format!("failed setting permissions on \"{}\": {e}", f.rel)
                    }
                },
            )?;
        }
        let mut dirs = writer.dir_modes.clone();
        dirs.sort_by_key(|(d, _)| std::cmp::Reverse(d.components().count()));
        for (dir, archived) in dirs {
            if !writer.created_dirs.contains(&dir) {
                continue; // never chmod pre-existing directories
            }
            let mut mode = archived & 0o777;
            if mode == 0 {
                mode = 0o755;
            }
            if matches!(writer.policy, Policy::Strict | Policy::Agent) {
                mode = 0o755;
            }
            // Keep owner access so cleanup/verification stay possible.
            mode |= 0o700;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(mode as u32));
        }
    }
    Ok(())
}

fn write_all(
    opts: &ExtractOpts,
    format: &str,
    data: &[u8],
    entries: &[Entry],
    plan: &[PlanEntry],
    writer: &mut DestWriter,
) -> Result<(), String> {
    let lang = opts.lang;
    match format {
        "zip" => {
            for (e, p) in entries.iter().zip(plan.iter()) {
                if p.is_dir {
                    let dir = writer.ensure_dir(&p.components)?;
                    if !p.components.is_empty() {
                        writer.dir_modes.push((dir, p.mode));
                    }
                    continue;
                }
                let range = zip_local_data_range(data, e, lang)
                    .map_err(|err| format!("[{}] {}: {}", err.code, e.name, err.message))?;
                let comp = &data[range];
                let mut temp = writer.begin_file(&p.components, p.mode)?;
                let result = (|| -> Result<(), String> {
                    match e.zip_method {
                        0 => temp.sink.write_chunk(comp)?,
                        8 => {
                            let mut sink_err: Option<String> = None;
                            let inflated = inflate::inflate_raw(
                                comp,
                                writer.limits.max_file.min(
                                    writer.limits.max_total.saturating_sub(writer.bytes_written),
                                ),
                                |chunk| match temp.sink.write_chunk(chunk) {
                                    Ok(()) => inflate::Flow::Continue,
                                    Err(m) => {
                                        sink_err = Some(m);
                                        inflate::Flow::Stop
                                    }
                                },
                            );
                            if let Some(m) = sink_err {
                                return Err(m);
                            }
                            let (total, consumed) = inflated.map_err(|m| {
                                if lang.is_zh() {
                                    format!("条目「{}」deflate 流损坏：{m}", e.name)
                                } else {
                                    format!("entry \"{}\" deflate stream is corrupt: {m}", e.name)
                                }
                            })?;
                            if total != e.uncompressed {
                                return Err(if lang.is_zh() {
                                    format!("条目「{}」实际解压大小与声明不一致，中止", e.name)
                                } else {
                                    format!(
                                        "entry \"{}\" actual size differs from its declaration; aborting",
                                        e.name
                                    )
                                });
                            }
                            if consumed != comp.len() {
                                return Err(if lang.is_zh() {
                                    format!("条目「{}」deflate 流后有多余字节，中止", e.name)
                                } else {
                                    format!(
                                        "entry \"{}\" has trailing bytes after its deflate stream; aborting",
                                        e.name
                                    )
                                });
                            }
                        }
                        m => {
                            return Err(if lang.is_zh() {
                                format!("ZIP 压缩方法 {m} 不支持")
                            } else {
                                format!("ZIP compression method {m} is not supported")
                            })
                        }
                    }
                    if temp.sink.size != e.uncompressed {
                        return Err(if lang.is_zh() {
                            format!("条目「{}」实际大小与声明不一致，中止", e.name)
                        } else {
                            format!(
                                "entry \"{}\" actual size differs from its declaration; aborting",
                                e.name
                            )
                        });
                    }
                    if temp.sink.crc32() != e.zip_crc {
                        return Err(if lang.is_zh() {
                            format!(
                                "条目「{}」CRC32 校验失败，内容已损坏或被篡改，中止并清理",
                                e.name
                            )
                        } else {
                            format!(
                                "entry \"{}\" CRC32 mismatch; content is corrupt or tampered with — aborting and cleaning up",
                                e.name
                            )
                        });
                    }
                    Ok(())
                })();
                match result {
                    Ok(()) => writer.finish_file(temp)?,
                    Err(m) => {
                        writer.abort_temp(&temp);
                        return Err(m);
                    }
                }
            }
            Ok(())
        }
        "tar" => {
            let mut x = TarExtractor::new(lang, writer, entries, plan);
            x.feed(data)?;
            x.finish()
        }
        "tar.gz" => {
            let max_total = writer.limits.max_total;
            let mut x = TarExtractor::new(lang, writer, entries, plan);
            let mut feed_err: Option<String> = None;
            let max_out = max_total
                .saturating_add((entries.len() as u64 + 16) * 1024)
                .saturating_add(1024 * 1024);
            let stats = inflate::gunzip(data, max_out, |chunk| match x.feed(chunk) {
                Ok(()) => inflate::Flow::Continue,
                Err(m) => {
                    feed_err = Some(m);
                    inflate::Flow::Stop
                }
            });
            if let Some(m) = feed_err {
                return Err(m);
            }
            let stats = stats.map_err(|m| {
                if lang.is_zh() {
                    format!("tar.gz 解压流损坏：{m}")
                } else {
                    format!("tar.gz stream is corrupt: {m}")
                }
            })?;
            if stats.stopped_early {
                return Err(pick(
                    lang,
                    "tar.gz 流未完整校验，拒绝按已解压处理",
                    "tar.gz stream was not fully verified; refusing to treat it as extracted",
                )
                .into());
            }
            x.finish()
        }
        "tar.bz2" => {
            let max_total = writer.limits.max_total;
            let mut x = TarExtractor::new(lang, writer, entries, plan);
            let mut feed_err: Option<String> = None;
            let max_out = max_total
                .saturating_add((entries.len() as u64 + 16) * 1024)
                .saturating_add(1024 * 1024);
            let stats = crate::bzip2::bunzip2(data, max_out, |chunk| match x.feed(chunk) {
                Ok(()) => inflate::Flow::Continue,
                Err(m) => {
                    feed_err = Some(m);
                    inflate::Flow::Stop
                }
            });
            if let Some(m) = feed_err {
                return Err(m);
            }
            let stats = stats.map_err(|m| {
                if lang.is_zh() {
                    format!("tar.bz2 解压流损坏：{m}")
                } else {
                    format!("tar.bz2 stream is corrupt: {m}")
                }
            })?;
            if stats.stopped_early {
                return Err(pick(
                    lang,
                    "tar.bz2 流未完整校验，拒绝按已解压处理",
                    "tar.bz2 stream was not fully verified; refusing to treat it as extracted",
                )
                .into());
            }
            x.finish()
        }
        "bzip2" => {
            let e = &entries[0];
            let p = &plan[0];
            let mut temp = writer.begin_file(&p.components, p.mode)?;
            let mut sink_err: Option<String> = None;
            let stats = crate::bzip2::bunzip2(data, writer.limits.max_file, |chunk| {
                match temp.sink.write_chunk(chunk) {
                    Ok(()) => inflate::Flow::Continue,
                    Err(m) => {
                        sink_err = Some(m);
                        inflate::Flow::Stop
                    }
                }
            });
            let result = (|| -> Result<(), String> {
                if let Some(m) = sink_err {
                    return Err(m);
                }
                let stats = stats.map_err(|m| {
                    if lang.is_zh() {
                        format!("bzip2 解压流损坏：{m}")
                    } else {
                        format!("bzip2 stream is corrupt: {m}")
                    }
                })?;
                if stats.stopped_early || stats.decompressed != e.uncompressed {
                    return Err(pick(
                        lang,
                        "bzip2 实际解压大小与体检不一致，中止",
                        "bzip2 actual decompressed size differs from the checked size; aborting",
                    )
                    .into());
                }
                Ok(())
            })();
            match result {
                Ok(()) => writer.finish_file(temp),
                Err(m) => {
                    writer.abort_temp(&temp);
                    Err(m)
                }
            }
        }
        "gzip" => {
            let e = &entries[0];
            let p = &plan[0];
            let mut temp = writer.begin_file(&p.components, p.mode)?;
            let mut sink_err: Option<String> = None;
            let stats = inflate::gunzip(data, writer.limits.max_file, |chunk| {
                match temp.sink.write_chunk(chunk) {
                    Ok(()) => inflate::Flow::Continue,
                    Err(m) => {
                        sink_err = Some(m);
                        inflate::Flow::Stop
                    }
                }
            });
            let result = (|| -> Result<(), String> {
                if let Some(m) = sink_err {
                    return Err(m);
                }
                let stats = stats.map_err(|m| {
                    if lang.is_zh() {
                        format!("gzip 解压流损坏：{m}")
                    } else {
                        format!("gzip stream is corrupt: {m}")
                    }
                })?;
                if stats.stopped_early || stats.decompressed != e.uncompressed {
                    return Err(pick(
                        lang,
                        "gzip 实际解压大小与体检不一致，中止",
                        "gzip actual decompressed size differs from the checked size; aborting",
                    )
                    .into());
                }
                Ok(())
            })();
            match result {
                Ok(()) => writer.finish_file(temp),
                Err(m) => {
                    writer.abort_temp(&temp);
                    Err(m)
                }
            }
        }
        _ => Err(pick(
            lang,
            "这个格式不能解压（只支持 ZIP/TAR/.tar.gz/.tar.bz2/单文件 gzip/bzip2）",
            "this format cannot be extracted (ZIP/TAR/.tar.gz/.tar.bz2/single-file gzip/bzip2 only)",
        )
        .into()),
    }
}

// ---------------------------------------------------------------------------
// Output
// ---------------------------------------------------------------------------

fn findings_json(findings: &[Finding]) -> String {
    let mut out = String::from("[");
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&format!(
            "{{\"severity\":{},\"code\":{},\"entry\":{},\"message\":{},\"suggestion\":{}}}",
            json_str(f.severity.as_str()),
            json_str(f.code),
            json_str(&f.entry),
            json_str(&f.message),
            json_str(&f.suggestion)
        ));
    }
    out.push(']');
    out
}

fn print_outcome(opts: &ExtractOpts, o: &Outcome) {
    let lang = opts.lang;
    if opts.json {
        let findings = o
            .report
            .as_ref()
            .map(|r| findings_json(&r.findings))
            .unwrap_or_else(|| "[]".into());
        let nested = o
            .report
            .as_ref()
            .map(|r| {
                format!(
                    "{{\"checked\":{},\"unchecked\":{}}}",
                    r.nested_checked, r.nested_unchecked
                )
            })
            .unwrap_or_else(|| "{\"checked\":0,\"unchecked\":0}".into());
        let mut entries = String::from("[");
        for (i, f) in o.files.iter().enumerate() {
            if i > 0 {
                entries.push(',');
            }
            entries.push_str(&format!(
                "{{\"path\":{},\"size\":{},\"sha256\":{}}}",
                json_str(&f.rel),
                f.size,
                json_str(&f.sha256)
            ));
        }
        entries.push(']');
        let refusals = format!(
            "[{}]",
            o.refusals
                .iter()
                .map(|r| json_str(r))
                .collect::<Vec<_>>()
                .join(",")
        );
        let overwritten = format!(
            "[{}]",
            o.overwritten
                .iter()
                .map(|r| json_str(r))
                .collect::<Vec<_>>()
                .join(",")
        );
        let content_scan = o
            .report
            .as_ref()
            .map(|r| r.content_scan.to_json())
            .unwrap_or_else(|| crate::scan::ContentScan::default().to_json());
        println!(
            "{{\"tool\":\"unpackvet\",\"version\":{},\"command\":\"extract\",\"file\":{},\"format\":{},\"destination\":{},\"policy\":{},\"status\":{},\"archive_sha256\":{},\"files_extracted\":{},\"dirs_created\":{},\"bytes_written\":{},\"nested\":{},\"content_scan\":{},\"entries\":{},\"findings\":{},\"refusals\":{},\"overwritten\":{},\"error\":{},\"cleanup\":{}}}",
            json_str(VERSION),
            json_str(&opts.file),
            json_str(o.format),
            json_str(&opts.to),
            json_str(opts.policy.as_str()),
            json_str(o.status),
            json_str(&o.archive_sha256),
            o.files.len(),
            o.dirs_created,
            o.bytes_written,
            nested,
            content_scan,
            entries,
            findings,
            refusals,
            overwritten,
            o.error.as_deref().map(json_str).unwrap_or_else(|| "null".into()),
            o.cleanup_note
                .as_deref()
                .map(json_str)
                .unwrap_or_else(|| "null".into()),
        );
        return;
    }
    // Human report.
    let mut out = String::new();
    match o.status {
        "extracted" => {
            if lang.is_zh() {
                out.push_str(&format!(
                    "已安全解压: {} 个文件（{}）到「{}」，策略 {}。\n",
                    o.files.len(),
                    human_size(o.bytes_written),
                    sanitize_terminal(&opts.to),
                    opts.policy.as_str()
                ));
            } else {
                out.push_str(&format!(
                    "Extracted safely: {} file(s) ({}) to \"{}\", policy {}.\n",
                    o.files.len(),
                    human_size(o.bytes_written),
                    sanitize_terminal(&opts.to),
                    opts.policy.as_str()
                ));
            }
            for f in &o.files {
                out.push_str(&format!(
                    "  {} ({}) sha256:{}\n",
                    sanitize_terminal(&f.rel),
                    human_size(f.size),
                    &f.sha256[..16.min(f.sha256.len())]
                ));
            }
        }
        "refused" => {
            out.push_str(pick(
                lang,
                "拒绝解压——没有写任何文件。原因:\n",
                "Extraction refused — nothing was written. Reasons:\n",
            ));
            for r in &o.refusals {
                out.push_str(&format!("  - {}\n", sanitize_terminal(r)));
            }
        }
        _ => {
            out.push_str(&format!(
                "{}: {}\n",
                pick(lang, "解压失败", "Extraction failed"),
                sanitize_terminal(o.error.as_deref().unwrap_or(""))
            ));
        }
    }
    if let Some(report) = &o.report {
        let warnings: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::Warn && f.severity < report.fail_on)
            .collect();
        if !warnings.is_empty() && o.status == "extracted" {
            out.push_str(pick(
                lang,
                "警告（未拦截，供你判断）:\n",
                "Warnings (not blocking, for your judgement):\n",
            ));
            for f in warnings {
                out.push_str(&format!(
                    "  - [{}] {} {}\n",
                    f.code,
                    sanitize_terminal(&f.entry),
                    sanitize_terminal(&f.message)
                ));
            }
        }
        if report.nested_checked > 0 || report.nested_unchecked > 0 {
            if lang.is_zh() {
                out.push_str(&format!(
                    "嵌套包递归体检: 已查 {} 个，未查 {} 个。\n",
                    report.nested_checked, report.nested_unchecked
                ));
            } else {
                out.push_str(&format!(
                    "Nested archives checked recursively: {} checked, {} unchecked.\n",
                    report.nested_checked, report.nested_unchecked
                ));
            }
        }
    }
    if !o.archive_sha256.is_empty() {
        out.push_str(&format!(
            "{}: {}\n",
            pick(
                lang,
                "压缩包 SHA-256（体检与解压同一份字节）",
                "Archive SHA-256 (checked and extracted bytes are identical)"
            ),
            o.archive_sha256
        ));
    }
    if let Some(note) = &o.cleanup_note {
        out.push_str(&format!("{}\n", sanitize_terminal(note)));
    }
    if let Some(report) = &o.report {
        if report.content_scan.requested {
            if lang.is_zh() {
                out.push_str(&format!(
                    "内容扫描（外部 {}）: 状态 {}，已扫 {} 个条目，没扫到 {} 个，命中 {} 条。\n",
                    report.content_scan.scanners.join("+"),
                    report.content_scan.status,
                    report.content_scan.entries_scanned,
                    report.content_scan.entries_not_scanned,
                    report.content_scan.matches
                ));
            } else {
                out.push_str(&format!(
                    "Content scan (external {}): status {}, {} entr(ies) scanned, {} not scanned, {} match(es).\n",
                    report.content_scan.scanners.join("+"),
                    report.content_scan.status,
                    report.content_scan.entries_scanned,
                    report.content_scan.entries_not_scanned,
                    report.content_scan.matches
                ));
            }
        }
    }
    if o.report.as_ref().is_some_and(|r| r.content_scan.requested) {
        out.push_str(pick(
            lang,
            "（extract 只保证结构与限额安全；本次内容扫描结论来自外部扫描器，unpackvet 本身不是杀毒软件，没命中不等于绝对安全，解出的程序运行前仍请确认来源可信。）\n",
            "(extract guarantees structural/limit safety only; the content-scan verdict came from the external scanner — unpackvet itself is not antivirus and no match does not mean absolutely safe. Confirm the source before running anything extracted.)\n",
        ));
    } else {
        out.push_str(pick(
            lang,
            "（extract 只保证结构与限额安全，不扫描内容查恶意软件；解出的程序运行前仍请确认来源可信。）\n",
            "(extract guarantees structural/limit safety only; contents are not scanned for malware — confirm the source before running anything extracted.)\n",
        ));
    }
    print!("{out}");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 1,000,000 x 'a' (multi-block + padding edge).
        let data = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&data),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        // Streaming in odd chunks matches one-shot.
        let mut h = Sha256::new();
        for chunk in data.chunks(7777) {
            h.update(chunk);
        }
        assert_eq!(h.hex(), sha256_hex(&data));
    }

    #[test]
    fn normalize_and_size() {
        assert_eq!(
            normalize_components("a/./b//c.txt", Policy::Default, Lang::En).unwrap(),
            vec!["a", "b", "c.txt"]
        );
        assert!(normalize_components("../evil", Policy::Default, Lang::En).is_err());
        assert!(normalize_components("a\\..\\evil", Policy::Default, Lang::En).is_err());
        assert!(normalize_components("/etc/passwd", Policy::Default, Lang::En).is_err());
        assert!(normalize_components("C:\\evil", Policy::Default, Lang::En).is_err());
        assert!(normalize_components("./", Policy::Default, Lang::En)
            .unwrap()
            .is_empty());
        assert!(normalize_components("CON.txt", Policy::Strict, Lang::En).is_err());
        // On Windows itself reserved names are refused under every
        // policy; elsewhere only strict/windows policies refuse them.
        #[cfg(not(windows))]
        assert!(normalize_components("CON.txt", Policy::Default, Lang::En).is_ok());
        #[cfg(windows)]
        assert!(normalize_components("CON.txt", Policy::Default, Lang::En).is_err());
        assert_eq!(parse_size("512MiB"), Some(512 * 1024 * 1024));
        assert_eq!(parse_size("1024"), Some(1024));
        assert_eq!(parse_size("2G"), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(parse_size("bogus"), None);
    }
}
