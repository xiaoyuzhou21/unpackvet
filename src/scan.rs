//! Optional external content scanning (ClamAV / YARA), opt-in only.
//!
//! unpackvet itself is not antivirus and never scans contents by
//! default. With `--content-scan clamav|yara|both` the user asks
//! unpackvet to hand entry contents to an external scanner they
//! installed, and to fold the result into the same report and gate.
//! Honesty rules enforced here:
//!
//! * Scanner missing / not runnable / rules file missing: the scan
//!   is reported `unavailable`, a critical finding is added and the
//!   exit code becomes 2. It is never silently skipped and never
//!   reported clean.
//! * Entries that cannot be materialised for scanning (encrypted,
//!   unsupported compression method, over the scan caps, nested
//!   archive inner contents not separately scanned, corrupt body)
//!   are counted and reported `CONTENT_NOT_SCANNED` (high); coverage
//!   `contents` becomes `partial`, never `scanned_external`.
//! * Scanner errors and timeouts are `CONTENT_SCAN_ERROR` (high)
//!   with partial coverage; a match is `MALWARE_DETECTED`
//!   (critical, ClamAV) or `YARA_MATCH` (high, YARA).
//! * Entry bytes are written only to a private temporary directory
//!   (0700 on Unix, files 0600, generated names — entry names are
//!   never used as paths) and deleted when the scan ends. This is
//!   the one documented exception to check's no-write rule, and it
//!   happens only when the user explicitly requests a scan. MCP
//!   never scans.
//! * Nested archives: the nested file itself is scanned, and its
//!   inner entries are additionally scanned recursively under the
//!   same nested limits; if that recursion cannot happen the inner
//!   contents count as not scanned (a container scanner *might*
//!   unpack it, but that is not guaranteed and is not claimed).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{
    archive_magic, bzip2, human_size, inflate, inspect_full, is_archive_name, json_str, pick,
    zip_entry_body, Budget, Entry, Finding, InspectOpts, Lang, NestedOpts, Report, RunState,
    Severity, TarParser, DEFAULT_MAX_RATIO,
};

/// Per-entry materialisation cap for scanning (256 MiB). Larger
/// entries are reported not scanned, never silently passed.
pub(crate) const SCAN_PER_ENTRY_CAP: u64 = 256 * 1024 * 1024;
/// Total materialised bytes per scan run (512 MiB, bounds memory
/// and temp-disk use; tar-family bodies are captured in memory
/// before being written out).
pub(crate) const SCAN_TOTAL_CAP: u64 = 512 * 1024 * 1024;
/// Materialised file count cap per scan run.
pub(crate) const SCAN_MAX_FILES: u64 = 100_000;
const MAX_MATCH_FINDINGS: usize = 1000;
const MAX_NOT_SCANNED_FINDINGS: usize = 100;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanKind {
    ClamAv,
    Yara,
    Both,
}

impl ScanKind {
    pub(crate) fn parse(v: &str) -> Option<ScanKind> {
        match v.to_ascii_lowercase().as_str() {
            "clamav" | "clam" | "clamscan" => Some(ScanKind::ClamAv),
            "yara" => Some(ScanKind::Yara),
            "both" => Some(ScanKind::Both),
            _ => None,
        }
    }
    fn wants_clamav(self) -> bool {
        matches!(self, ScanKind::ClamAv | ScanKind::Both)
    }
    fn wants_yara(self) -> bool {
        matches!(self, ScanKind::Yara | ScanKind::Both)
    }
    fn names(self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.wants_clamav() {
            v.push("clamav");
        }
        if self.wants_yara() {
            v.push("yara");
        }
        v
    }
}

#[derive(Clone)]
pub(crate) struct ScanOpts {
    pub kind: Option<ScanKind>,
    pub yara_rules: Option<String>,
    pub clamscan_path: Option<String>,
    pub yara_path: Option<String>,
    pub timeout_secs: u64,
}

impl Default for ScanOpts {
    fn default() -> Self {
        ScanOpts {
            kind: None,
            yara_rules: None,
            clamscan_path: None,
            yara_path: None,
            timeout_secs: 300,
        }
    }
}

impl ScanOpts {
    pub(crate) fn requested(&self) -> bool {
        self.kind.is_some()
    }
    /// Cross-flag validation shared by check and extract.
    pub(crate) fn validate(&self, lang: Lang) -> Result<(), String> {
        let Some(kind) = self.kind else {
            if self.yara_rules.is_some() || self.clamscan_path.is_some() || self.yara_path.is_some()
            {
                return Err(pick(
                    lang,
                    "--yara-rules/--clamscan-path/--yara-path 要和 --content-scan 一起用",
                    "--yara-rules/--clamscan-path/--yara-path need --content-scan",
                )
                .into());
            }
            return Ok(());
        };
        if kind.wants_yara() && self.yara_rules.is_none() {
            return Err(pick(
                lang,
                "--content-scan yara/both 需要 --yara-rules <规则文件>",
                "--content-scan yara/both needs --yara-rules <rules file>",
            )
            .into());
        }
        if !kind.wants_yara() && self.yara_rules.is_some() {
            return Err(pick(
                lang,
                "--yara-rules 只在 --content-scan yara/both 时有用",
                "--yara-rules only applies to --content-scan yara/both",
            )
            .into());
        }
        if !kind.wants_clamav() && self.clamscan_path.is_some() {
            return Err(pick(
                lang,
                "--clamscan-path 只在 --content-scan clamav/both 时有用",
                "--clamscan-path only applies to --content-scan clamav/both",
            )
            .into());
        }
        if !kind.wants_yara() && self.yara_path.is_some() {
            return Err(pick(
                lang,
                "--yara-path 只在 --content-scan yara/both 时有用",
                "--yara-path only applies to --content-scan yara/both",
            )
            .into());
        }
        Ok(())
    }
    fn clamscan_bin(&self) -> &str {
        self.clamscan_path.as_deref().unwrap_or("clamscan")
    }
    fn yara_bin(&self) -> &str {
        self.yara_path.as_deref().unwrap_or("yara")
    }
}

/// Content-scan accounting carried in every report so `ok` can
/// never be misread as "contents were scanned and are clean".
#[derive(Clone)]
pub(crate) struct ContentScan {
    pub requested: bool,
    /// not_requested | completed | partial | unavailable | error |
    /// not_scanned
    pub status: &'static str,
    pub scanners: Vec<&'static str>,
    pub entries_scanned: u64,
    pub entries_not_scanned: u64,
    pub matches: u64,
    pub note: String,
}

impl Default for ContentScan {
    fn default() -> Self {
        ContentScan {
            requested: false,
            status: "not_requested",
            scanners: Vec::new(),
            entries_scanned: 0,
            entries_not_scanned: 0,
            matches: 0,
            note: String::new(),
        }
    }
}

impl ContentScan {
    pub(crate) fn to_json(&self) -> String {
        format!(
            "{{\"requested\":{},\"status\":{},\"scanners\":[{}],\"entries_scanned\":{},\"entries_not_scanned\":{},\"matches\":{},\"note\":{}}}",
            self.requested,
            json_str(self.status),
            self.scanners
                .iter()
                .map(|s| json_str(s))
                .collect::<Vec<_>>()
                .join(","),
            self.entries_scanned,
            self.entries_not_scanned,
            self.matches,
            json_str(&self.note)
        )
    }
    /// True when a requested scan produced a gate-relevant problem
    /// (match, incomplete, error, unavailable) regardless of the
    /// finding severities — extract refuses on any of these.
    pub(crate) fn blocks_extract(&self) -> bool {
        self.requested && self.status != "completed"
    }
}

fn scan_finding(
    severity: Severity,
    code: &'static str,
    entry: String,
    message: String,
    lang: Lang,
) -> Finding {
    Finding::new(
        severity,
        code,
        entry,
        message,
        pick(
            lang,
            "不要解压/不要运行里面的程序；确认来源可信，并用你信任的杀毒软件复查后再决定",
            "do not extract or run anything inside; confirm the source is trusted and re-check with antivirus you trust before deciding",
        ),
    )
}

/// Run a child to completion with a wall-clock timeout, capturing
/// stdout/stderr to files (a chatty scanner cannot deadlock on a
/// full pipe). Returns (exit code, stdout, stderr); `Err` describes
/// spawn failure or timeout.
fn run_with_timeout(
    bin: &str,
    args: &[String],
    timeout: Duration,
    out_path: &Path,
    err_path: &Path,
) -> Result<(Option<i32>, String, String), String> {
    let out_file = fs::File::create(out_path).map_err(|e| e.to_string())?;
    let err_file = fs::File::create(err_path).map_err(|e| e.to_string())?;
    let mut child: Child = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file))
        .spawn()
        .map_err(|e| format!("{bin}: {e}"))?;
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{bin}: timed out"));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("{bin}: {e}")),
        }
    };
    let stdout = fs::read_to_string(out_path).unwrap_or_default();
    let stderr = fs::read_to_string(err_path).unwrap_or_default();
    Ok((status.code(), stdout, stderr))
}

/// Probe scanner availability with `--version`. Any spawn failure
/// or non-zero exit means unavailable — reported, never skipped.
fn probe(bin: &str, scratch: &Path) -> Result<(), String> {
    let out = scratch.join("probe.out");
    let err = scratch.join("probe.err");
    match run_with_timeout(
        bin,
        &["--version".to_string()],
        Duration::from_secs(30),
        &out,
        &err,
    ) {
        Ok((Some(0), _, _)) => Ok(()),
        Ok((code, _, stderr)) => Err(format!(
            "{bin} --version exited with {}: {}",
            code.map(|c| c.to_string())
                .unwrap_or_else(|| "signal".into()),
            stderr.trim()
        )),
        Err(e) => Err(e),
    }
}

struct TempDir {
    path: PathBuf,
}
impl TempDir {
    fn create() -> Result<TempDir, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        for attempt in 0..100u32 {
            let path = std::env::temp_dir().join(format!(
                "unpackvet-scan-{}-{}-{}",
                std::process::id(),
                nanos,
                attempt
            ));
            match fs::create_dir(&path) {
                Ok(()) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o700));
                    }
                    return Ok(TempDir { path });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
        Err("could not create a private scan temp directory".into())
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct ScanItem {
    entry_path: String,
    file_name: String,
}

struct Collector {
    files_dir: PathBuf,
    items: Vec<ScanItem>,
    not_scanned: Vec<(String, String)>,
    total_bytes: u64,
    nested_archives: u32,
    lang: Lang,
    nested: NestedOpts,
}

impl Collector {
    fn not_scanned(&mut self, entry_path: String, reason: String) {
        self.not_scanned.push((entry_path, reason));
    }

    /// Write one entry body into the scan dir under a generated
    /// name (only a sanitised extension survives, for scanner
    /// heuristics; the entry name itself is never a path).
    fn add_body(&mut self, entry_path: &str, body: &[u8]) -> Result<(), String> {
        if self.items.len() as u64 >= SCAN_MAX_FILES {
            self.not_scanned(
                entry_path.to_string(),
                pick(
                    self.lang,
                    "扫描文件数超过上限",
                    "scan file-count cap exceeded",
                )
                .into(),
            );
            return Ok(());
        }
        if body.len() as u64 > SCAN_PER_ENTRY_CAP {
            self.not_scanned(
                entry_path.to_string(),
                if self.lang.is_zh() {
                    format!(
                        "条目 {} 超过单条目扫描上限 {}",
                        human_size(body.len() as u64),
                        human_size(SCAN_PER_ENTRY_CAP)
                    )
                } else {
                    format!(
                        "entry is {}, over the per-entry scan cap {}",
                        human_size(body.len() as u64),
                        human_size(SCAN_PER_ENTRY_CAP)
                    )
                },
            );
            return Ok(());
        }
        if self.total_bytes + body.len() as u64 > SCAN_TOTAL_CAP {
            self.not_scanned(
                entry_path.to_string(),
                pick(
                    self.lang,
                    "扫描总量超过上限",
                    "total scan-size cap exceeded",
                )
                .into(),
            );
            return Ok(());
        }
        let ext = entry_path
            .rsplit('.')
            .next()
            .filter(|e| {
                !e.is_empty()
                    && e.len() <= 10
                    && e.chars().all(|c| c.is_ascii_alphanumeric())
                    && !e.contains(['/', '\\', '!'])
            })
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();
        let file_name = format!("{:06}{}", self.items.len(), ext);
        let path = self.files_dir.join(&file_name);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
        }
        f.write_all(body).map_err(|e| e.to_string())?;
        self.total_bytes += body.len() as u64;
        self.items.push(ScanItem {
            entry_path: entry_path.to_string(),
            file_name,
        });
        Ok(())
    }

    /// After scanning a body as a file, also scan inside it when it
    /// is a nested archive — or record the inner contents as not
    /// scanned when recursion cannot happen.
    fn maybe_recurse(
        &mut self,
        entry_path: &str,
        name: &str,
        body: &[u8],
        depth: u32,
    ) -> Result<(), String> {
        if !is_archive_name(name) && !archive_magic(body) {
            return Ok(());
        }
        let lang = self.lang;
        if !self.nested.enabled {
            self.not_scanned(
                entry_path.to_string(),
                pick(
                    lang,
                    "嵌套包内层内容没有单独扫描（--no-nested）；外部扫描器是否自行解包不作保证",
                    "nested archive inner contents were not scanned separately (--no-nested); whether the external scanner unpacks containers itself is not guaranteed",
                )
                .into(),
            );
            return Ok(());
        }
        if depth >= self.nested.max_depth {
            self.not_scanned(
                entry_path.to_string(),
                pick(
                    lang,
                    "嵌套层数超过上限，内层内容没有单独扫描",
                    "nesting deeper than the limit; inner contents were not scanned separately",
                )
                .into(),
            );
            return Ok(());
        }
        if self.nested_archives >= crate::NESTED_MAX_ARCHIVES {
            self.not_scanned(
                entry_path.to_string(),
                pick(
                    lang,
                    "嵌套包数量超过上限，内层内容没有单独扫描",
                    "nested-archive count cap exceeded; inner contents were not scanned separately",
                )
                .into(),
            );
            return Ok(());
        }
        self.nested_archives += 1;
        let opts = InspectOpts {
            nested: self.nested,
            verify_data: false,
            budget: Budget::permissive(),
        };
        let mut state = RunState::new(&opts.budget);
        match inspect_full(
            name,
            body,
            DEFAULT_MAX_RATIO,
            lang,
            &opts,
            depth + 1,
            &mut state,
        ) {
            Ok((inner, inner_entries)) if inner.format != "unsupported" => {
                let prefix = format!("{entry_path}!");
                self.collect(inner.format, body, &inner_entries, &prefix, depth + 1)
            }
            Ok(_) => {
                self.not_scanned(
                    entry_path.to_string(),
                    pick(
                        lang,
                        "嵌套包是不支持的格式（如 RAR/7z/xz/zstd），内层内容没有单独扫描",
                        "nested archive is an unsupported format (e.g. RAR/7z/xz/zstd); inner contents were not scanned separately",
                    )
                    .into(),
                );
                Ok(())
            }
            Err(msg) => {
                self.not_scanned(
                    entry_path.to_string(),
                    if lang.is_zh() {
                        format!("嵌套包解析失败，内层内容没有单独扫描：{msg}")
                    } else {
                        format!(
                            "nested archive failed to parse; inner contents were not scanned separately: {msg}"
                        )
                    },
                );
                Ok(())
            }
        }
    }

    fn collect(
        &mut self,
        format: &str,
        data: &[u8],
        entries: &[Entry],
        prefix: &str,
        depth: u32,
    ) -> Result<(), String> {
        let lang = self.lang;
        match format {
            "zip" => {
                for e in entries {
                    let path = format!("{prefix}{}", e.name);
                    if e.is_dir {
                        continue;
                    }
                    if !e.is_regular {
                        if is_archive_name(&e.name) {
                            self.not_scanned(
                                path,
                                pick(
                                    lang,
                                    "嵌套包条目是链接/特殊文件，没有内容可扫描",
                                    "nested-archive entry is a link/special file with no contents to scan",
                                )
                                .into(),
                            );
                        }
                        continue;
                    }
                    if e.encrypted {
                        self.not_scanned(
                            path,
                            pick(
                                lang,
                                "条目已加密，内容无法扫描",
                                "entry is encrypted; contents cannot be scanned",
                            )
                            .into(),
                        );
                        continue;
                    }
                    if e.uncompressed > SCAN_PER_ENTRY_CAP {
                        self.not_scanned(
                            path,
                            if lang.is_zh() {
                                format!(
                                    "条目解压后 {} 超过单条目扫描上限 {}",
                                    human_size(e.uncompressed),
                                    human_size(SCAN_PER_ENTRY_CAP)
                                )
                            } else {
                                format!(
                                    "entry is {} uncompressed, over the per-entry scan cap {}",
                                    human_size(e.uncompressed),
                                    human_size(SCAN_PER_ENTRY_CAP)
                                )
                            },
                        );
                        continue;
                    }
                    match zip_entry_body(data, e, SCAN_PER_ENTRY_CAP, lang) {
                        Ok(body) => {
                            self.add_body(&path, &body)?;
                            self.maybe_recurse(&path, &e.name, &body, depth)?;
                        }
                        Err(err) => {
                            self.not_scanned(
                                path,
                                if lang.is_zh() {
                                    format!("条目内容读不出来，没扫描到：{}", err.message)
                                } else {
                                    format!(
                                        "entry contents could not be read and were not scanned: {}",
                                        err.message
                                    )
                                },
                            );
                        }
                    }
                }
                Ok(())
            }
            "tar" | "tar.gz" | "tar.bz2" => {
                let remaining = SCAN_TOTAL_CAP.saturating_sub(self.total_bytes);
                let mut parser =
                    TarParser::with_capture_all(lang, SCAN_PER_ENTRY_CAP, remaining as usize);
                let stream_result: Result<(), String> = match format {
                    "tar" => {
                        parser.feed(data);
                        Ok(())
                    }
                    "tar.gz" => inflate::gunzip(data, 4 * 1024 * 1024 * 1024, |chunk| {
                        parser.feed(chunk);
                        inflate::Flow::Continue
                    })
                    .map(|_| ()),
                    _ => bzip2::bunzip2(data, 4 * 1024 * 1024 * 1024, |chunk| {
                        parser.feed(chunk);
                        inflate::Flow::Continue
                    })
                    .map(|_| ()),
                };
                if let Err(msg) = stream_result {
                    self.not_scanned(
                        prefix.trim_end_matches('!').to_string(),
                        if lang.is_zh() {
                            format!("解压流读取失败，条目内容没有扫描完：{msg}")
                        } else {
                            format!("decompression stream failed; entry contents were not fully scanned: {msg}")
                        },
                    );
                    return Ok(());
                }
                let tar_entries = match parser.finish() {
                    Ok(v) => v,
                    Err(msg) => {
                        self.not_scanned(
                            prefix.trim_end_matches('!').to_string(),
                            if lang.is_zh() {
                                format!("TAR 解析失败，条目内容没有扫描完：{msg}")
                            } else {
                                format!("TAR parse failed; entry contents were not fully scanned: {msg}")
                            },
                        );
                        return Ok(());
                    }
                };
                for e in &tar_entries {
                    let path = format!("{prefix}{}", e.name);
                    if e.is_dir {
                        continue;
                    }
                    if !e.is_regular {
                        if is_archive_name(&e.name) {
                            self.not_scanned(
                                path,
                                pick(
                                    lang,
                                    "嵌套包条目是链接/特殊文件，没有内容可扫描",
                                    "nested-archive entry is a link/special file with no contents to scan",
                                )
                                .into(),
                            );
                        }
                        continue;
                    }
                    match &e.captured_body {
                        Some(body) if body.len() as u64 == e.uncompressed => {
                            self.add_body(&path, body)?;
                            self.maybe_recurse(&path, &e.name, body, depth)?;
                        }
                        Some(_) => {
                            self.not_scanned(
                                path,
                                pick(
                                    lang,
                                    "条目实际捕获大小与声明不一致，没扫描到",
                                    "captured entry size differs from its declaration; not scanned",
                                )
                                .into(),
                            );
                        }
                        None => {
                            self.not_scanned(
                                path,
                                match e.body_unavailable {
                                    Some("too_large") => pick(
                                        lang,
                                        "条目超过单条目扫描上限，没扫描到",
                                        "entry exceeds the per-entry scan cap; not scanned",
                                    )
                                    .into(),
                                    _ => pick(
                                        lang,
                                        "条目超过扫描总量上限，没扫描到",
                                        "entry exceeds the total scan-size cap; not scanned",
                                    )
                                    .into(),
                                },
                            );
                        }
                    }
                }
                Ok(())
            }
            "gzip" | "bzip2" => {
                let e = &entries[0];
                let path = format!("{prefix}{}", e.name);
                if e.uncompressed > SCAN_PER_ENTRY_CAP {
                    self.not_scanned(
                        path,
                        pick(
                            lang,
                            "内层文件超过单条目扫描上限，没扫描到",
                            "inner file exceeds the per-entry scan cap; not scanned",
                        )
                        .into(),
                    );
                    return Ok(());
                }
                let mut body: Vec<u8> = Vec::new();
                let result = if format == "gzip" {
                    inflate::gunzip(data, SCAN_PER_ENTRY_CAP, |chunk| {
                        body.extend_from_slice(chunk);
                        inflate::Flow::Continue
                    })
                    .map(|s| s.decompressed)
                } else {
                    bzip2::bunzip2(data, SCAN_PER_ENTRY_CAP, |chunk| {
                        body.extend_from_slice(chunk);
                        inflate::Flow::Continue
                    })
                    .map(|s| s.decompressed)
                };
                match result {
                    Ok(n) if n == body.len() as u64 => {
                        self.add_body(&path, &body)?;
                        self.maybe_recurse(&path, &e.name, &body, depth)
                    }
                    Ok(_) => {
                        self.not_scanned(
                            path,
                            pick(
                                lang,
                                "内层内容读取不完整，没扫描到",
                                "inner contents were read incompletely; not scanned",
                            )
                            .into(),
                        );
                        Ok(())
                    }
                    Err(msg) => {
                        self.not_scanned(
                            path,
                            if lang.is_zh() {
                                format!("内层内容读不出来，没扫描到：{msg}")
                            } else {
                                format!(
                                    "inner contents could not be read and were not scanned: {msg}"
                                )
                            },
                        );
                        Ok(())
                    }
                }
            }
            _ => {
                self.not_scanned(
                    prefix.trim_end_matches('!').to_string(),
                    pick(
                        lang,
                        "格式不支持，内容没有扫描",
                        "unsupported format; contents were not scanned",
                    )
                    .into(),
                );
                Ok(())
            }
        }
    }
}

/// Apply a requested external content scan to a finished structural
/// report. No-op when not requested (default behaviour unchanged).
pub(crate) fn apply_content_scan(
    report: &mut Report,
    entries: &[Entry],
    data: &[u8],
    opts: &ScanOpts,
    nested: NestedOpts,
    lang: Lang,
) {
    let Some(kind) = opts.kind else {
        return;
    };
    report.content_scan.requested = true;
    report.content_scan.scanners = kind.names();

    if matches!(report.format, "unsupported" | "unknown") || data.is_empty() {
        report.content_scan.status = "not_scanned";
        report.content_scan.entries_not_scanned = report.entries;
        report.content_scan.note = pick(
            lang,
            "格式不支持或没读入，内容没有扫描（未扫描不等于干净）",
            "unsupported format or input not read; contents were not scanned (not scanned does not mean clean)",
        )
        .into();
        report.findings.push(scan_finding(
            Severity::High,
            "CONTENT_NOT_SCANNED",
            String::new(),
            report.content_scan.note.clone(),
            lang,
        ));
        report
            .findings
            .sort_by_key(|f| std::cmp::Reverse(f.severity));
        return;
    }

    // Private temp dir first: probe outputs live there too.
    let temp = match TempDir::create() {
        Ok(t) => t,
        Err(e) => {
            report.content_scan.status = "error";
            report.content_scan.note = if lang.is_zh() {
                format!("建不了扫描临时目录，内容没有扫描：{e}")
            } else {
                format!("could not create the scan temp directory; contents were not scanned: {e}")
            };
            report.findings.push(scan_finding(
                Severity::High,
                "CONTENT_SCAN_ERROR",
                String::new(),
                report.content_scan.note.clone(),
                lang,
            ));
            report
                .findings
                .sort_by_key(|f| std::cmp::Reverse(f.severity));
            return;
        }
    };

    // Availability probe: missing scanner/rules = unavailable,
    // exit 2, never a silent skip or a clean verdict.
    let mut unavailable: Option<String> = None;
    if kind.wants_clamav() {
        if let Err(e) = probe(opts.clamscan_bin(), &temp.path) {
            unavailable = Some(if lang.is_zh() {
                format!(
                    "要求用 ClamAV 扫描，但 clamscan 不可用（{e}）；内容没有扫描，未扫描不等于干净。请先安装 ClamAV，或用 --clamscan-path 指定路径"
                )
            } else {
                format!(
                    "ClamAV scanning was requested but clamscan is unavailable ({e}); contents were not scanned — not scanned does not mean clean. Install ClamAV or point --clamscan-path at it"
                )
            });
        }
    }
    if unavailable.is_none() && kind.wants_yara() {
        let rules = opts.yara_rules.as_deref().unwrap_or("");
        if !Path::new(rules).is_file() {
            unavailable = Some(if lang.is_zh() {
                format!(
                    "要求用 YARA 扫描，但规则文件「{rules}」不存在或不是普通文件；内容没有扫描，未扫描不等于干净"
                )
            } else {
                format!(
                    "YARA scanning was requested but the rules file \"{rules}\" does not exist or is not a regular file; contents were not scanned — not scanned does not mean clean"
                )
            });
        } else if let Err(e) = probe(opts.yara_bin(), &temp.path) {
            unavailable = Some(if lang.is_zh() {
                format!(
                    "要求用 YARA 扫描，但 yara 不可用（{e}）；内容没有扫描，未扫描不等于干净。请先安装 YARA，或用 --yara-path 指定路径"
                )
            } else {
                format!(
                    "YARA scanning was requested but yara is unavailable ({e}); contents were not scanned — not scanned does not mean clean. Install YARA or point --yara-path at it"
                )
            });
        }
    }
    if let Some(msg) = unavailable {
        report.content_scan.status = "unavailable";
        report.content_scan.note = msg.clone();
        report.coverage.contents = "not_checked";
        if report.exit_override.is_none() {
            report.exit_override = Some(2);
        }
        report.findings.push(scan_finding(
            Severity::Critical,
            "CONTENT_SCAN_UNAVAILABLE",
            String::new(),
            msg,
            lang,
        ));
        report
            .findings
            .sort_by_key(|f| std::cmp::Reverse(f.severity));
        return;
    }

    // Materialise entry bodies into the private temp dir.
    let files_dir = temp.path.join("files");
    if let Err(e) = fs::create_dir(&files_dir) {
        report.content_scan.status = "error";
        report.content_scan.note = format!("scan temp dir: {e}");
        report.findings.push(scan_finding(
            Severity::High,
            "CONTENT_SCAN_ERROR",
            String::new(),
            report.content_scan.note.clone(),
            lang,
        ));
        return;
    }
    let mut collector = Collector {
        files_dir: files_dir.clone(),
        items: Vec::new(),
        not_scanned: Vec::new(),
        total_bytes: 0,
        nested_archives: 0,
        lang,
        nested,
    };
    if let Err(e) = collector.collect(report.format, data, entries, "", 0) {
        report.content_scan.status = "error";
        report.content_scan.entries_scanned = collector.items.len() as u64;
        report.content_scan.note = if lang.is_zh() {
            format!("扫描材料准备失败，内容没有扫描完：{e}")
        } else {
            format!("preparing scan material failed; contents were not fully scanned: {e}")
        };
        report.coverage.contents = "partial";
        report.findings.push(scan_finding(
            Severity::High,
            "CONTENT_SCAN_ERROR",
            String::new(),
            report.content_scan.note.clone(),
            lang,
        ));
        report
            .findings
            .sort_by_key(|f| std::cmp::Reverse(f.severity));
        return;
    }

    let timeout = Duration::from_secs(opts.timeout_secs.max(1));
    let files_arg = files_dir.to_string_lossy().into_owned();
    let mut matches: Vec<(String, String, &'static str)> = Vec::new(); // entry, detail, scanner
    let mut scanner_errors: Vec<String> = Vec::new();

    if kind.wants_clamav() {
        // Raise ClamAV's own size/count limits to our caps so it
        // cannot silently skip a materialised file.
        let args: Vec<String> = vec![
            "--no-summary".into(),
            "--infected".into(),
            format!("--max-filesize={SCAN_PER_ENTRY_CAP}"),
            format!("--max-scansize={SCAN_TOTAL_CAP}"),
            format!("--max-files={SCAN_MAX_FILES}"),
            "-r".into(),
            files_arg.clone(),
        ];
        match run_with_timeout(
            opts.clamscan_bin(),
            &args,
            timeout,
            &temp.path.join("clam.out"),
            &temp.path.join("clam.err"),
        ) {
            Ok((code, stdout, stderr)) => {
                for line in stdout.lines() {
                    let Some(rest) = line.strip_suffix(" FOUND") else {
                        continue;
                    };
                    for item in &collector.items {
                        let p = files_dir.join(&item.file_name);
                        let p_str = p.to_string_lossy();
                        if let Some(sig) = rest
                            .strip_prefix(p_str.as_ref())
                            .and_then(|s| s.strip_prefix(": "))
                        {
                            matches.push((item.entry_path.clone(), sig.to_string(), "clamav"));
                        }
                    }
                }
                if !matches!(code, Some(0) | Some(1)) {
                    scanner_errors.push(if lang.is_zh() {
                        format!(
                            "clamscan 出错退出（{}）：{}；扫描结果不完整",
                            code.map(|c| c.to_string())
                                .unwrap_or_else(|| "信号终止".into()),
                            stderr.trim()
                        )
                    } else {
                        format!(
                            "clamscan exited with an error ({}): {}; scan results are incomplete",
                            code.map(|c| c.to_string())
                                .unwrap_or_else(|| "killed by signal".into()),
                            stderr.trim()
                        )
                    });
                }
            }
            Err(e) => scanner_errors.push(if lang.is_zh() {
                format!("clamscan 运行失败（{e}）；扫描结果不完整")
            } else {
                format!("clamscan failed to run ({e}); scan results are incomplete")
            }),
        }
    }
    if kind.wants_yara() {
        let rules = opts.yara_rules.clone().unwrap_or_default();
        let args: Vec<String> = vec!["-r".into(), rules, files_arg.clone()];
        match run_with_timeout(
            opts.yara_bin(),
            &args,
            timeout,
            &temp.path.join("yara.out"),
            &temp.path.join("yara.err"),
        ) {
            Ok((code, stdout, stderr)) => {
                for line in stdout.lines() {
                    let Some((rule, path)) = line.split_once(' ') else {
                        continue;
                    };
                    let path = path.trim();
                    for item in &collector.items {
                        let p = files_dir.join(&item.file_name);
                        if path == p.to_string_lossy().as_ref()
                            || Path::new(path).file_name().map(|n| n.to_string_lossy())
                                == Some(item.file_name.clone().into())
                        {
                            matches.push((item.entry_path.clone(), rule.to_string(), "yara"));
                        }
                    }
                }
                if code != Some(0) {
                    scanner_errors.push(if lang.is_zh() {
                        format!(
                            "yara 出错退出（{}）：{}；扫描结果不完整",
                            code.map(|c| c.to_string())
                                .unwrap_or_else(|| "信号终止".into()),
                            stderr.trim()
                        )
                    } else {
                        format!(
                            "yara exited with an error ({}): {}; scan results are incomplete",
                            code.map(|c| c.to_string())
                                .unwrap_or_else(|| "killed by signal".into()),
                            stderr.trim()
                        )
                    });
                }
            }
            Err(e) => scanner_errors.push(if lang.is_zh() {
                format!("yara 运行失败（{e}）；扫描结果不完整")
            } else {
                format!("yara failed to run ({e}); scan results are incomplete")
            }),
        }
    }

    // Fold results into the report and gate.
    let scanned = collector.items.len() as u64;
    let not_scanned_count = collector.not_scanned.len() as u64;
    report.content_scan.entries_scanned = scanned;
    report.content_scan.entries_not_scanned = not_scanned_count;
    report.content_scan.matches = matches.len() as u64;

    for (i, (entry, detail, scanner)) in matches.iter().enumerate() {
        if i >= MAX_MATCH_FINDINGS {
            report.findings.push(scan_finding(
                Severity::High,
                "CONTENT_SCAN_MATCH",
                String::new(),
                if lang.is_zh() {
                    format!(
                        "还有 {} 条扫描命中未逐条列出（共 {} 条）",
                        matches.len() - MAX_MATCH_FINDINGS,
                        matches.len()
                    )
                } else {
                    format!(
                        "{} further scan match(es) not listed individually ({} total)",
                        matches.len() - MAX_MATCH_FINDINGS,
                        matches.len()
                    )
                },
                lang,
            ));
            break;
        }
        if *scanner == "clamav" {
            report.findings.push(scan_finding(
                Severity::Critical,
                "MALWARE_DETECTED",
                entry.clone(),
                if lang.is_zh() {
                    format!("ClamAV 判定这个文件是恶意软件（签名 {detail}）")
                } else {
                    format!("ClamAV flags this file as malware (signature {detail})")
                },
                lang,
            ));
        } else {
            report.findings.push(scan_finding(
                Severity::High,
                "YARA_MATCH",
                entry.clone(),
                if lang.is_zh() {
                    format!("YARA 规则命中这个文件（规则 {detail}）；命中不自动等于恶意，但必须先弄清它是什么")
                } else {
                    format!("a YARA rule matches this file (rule {detail}); a match is not automatically malware, but identify it before proceeding")
                },
                lang,
            ));
        }
    }
    for (i, (entry, reason)) in collector.not_scanned.iter().enumerate() {
        if i >= MAX_NOT_SCANNED_FINDINGS {
            report.findings.push(scan_finding(
                Severity::High,
                "CONTENT_NOT_SCANNED",
                String::new(),
                if lang.is_zh() {
                    format!(
                        "还有 {} 个条目/内层内容没扫描到，未逐条列出（共 {} 个）；未扫描不等于干净",
                        collector.not_scanned.len() - MAX_NOT_SCANNED_FINDINGS,
                        collector.not_scanned.len()
                    )
                } else {
                    format!(
                        "{} further entr(ies)/inner contents were not scanned and are not listed individually ({} total); not scanned does not mean clean",
                        collector.not_scanned.len() - MAX_NOT_SCANNED_FINDINGS,
                        collector.not_scanned.len()
                    )
                },
                lang,
            ));
            break;
        }
        report.findings.push(scan_finding(
            Severity::High,
            "CONTENT_NOT_SCANNED",
            entry.clone(),
            if lang.is_zh() {
                format!("这个条目的内容没扫描到：{reason}。未扫描不等于干净")
            } else {
                format!("this entry's contents were not scanned: {reason}. Not scanned does not mean clean")
            },
            lang,
        ));
    }
    for err in &scanner_errors {
        report.findings.push(scan_finding(
            Severity::High,
            "CONTENT_SCAN_ERROR",
            String::new(),
            err.clone(),
            lang,
        ));
    }

    let complete = not_scanned_count == 0 && scanner_errors.is_empty();
    report.content_scan.status = if complete { "completed" } else { "partial" };
    report.coverage.contents = if complete {
        "scanned_external"
    } else if scanned > 0 {
        "partial"
    } else {
        "not_checked"
    };
    report.content_scan.note = if lang.is_zh() {
        format!(
            "外部扫描器（{}）扫描了 {} 个条目内容（嵌套包内层单独扫描），{} 个没扫描到，{} 条命中；条目字节只写进私有临时目录、扫完已删除。扫描结论来自外部工具，unpackvet 本身不是杀毒软件，没命中不等于绝对安全",
            report.content_scan.scanners.join("+"),
            scanned,
            not_scanned_count,
            matches.len()
        )
    } else {
        format!(
            "external scanner(s) ({}) scanned {} entr(ies) (nested inner contents scanned separately), {} not scanned, {} match(es); entry bytes went only to a private temp directory and were deleted after scanning. Scan verdicts come from the external tool — unpackvet itself is not antivirus, and no match does not mean absolutely safe",
            report.content_scan.scanners.join("+"),
            scanned,
            not_scanned_count,
            matches.len()
        )
    };
    report
        .findings
        .sort_by_key(|f| std::cmp::Reverse(f.severity));
    // temp dir deleted by Drop here.
}
