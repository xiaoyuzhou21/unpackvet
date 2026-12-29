//! Hand-written DEFLATE (RFC 1951) + gzip (RFC 1952) streaming decoder.
//!
//! Why hand-written: unpackvet ships as one small binary and adding a
//! compression crate (plus its transitive deps) for one format would
//! grow the supply-chain surface of a security gate. This decoder is
//! ~350 lines, allocation-bounded (32 KiB window + 64 KiB output
//! chunk), never writes to disk, and feeds decompressed bytes to a
//! sink callback so callers can parse tar headers and skip bodies
//! without materialising the decompressed archive.
//!
//! Safety properties: every read is bounds-checked, Huffman tables
//! are validated (over-subscribed / incomplete codes rejected except
//! the RFC-permitted single-code case), back-references cannot reach
//! before the start of the stream, total output is capped by the
//! caller, and gzip CRC32 + ISIZE are verified per member.

/// Sink decision: keep going, or stop early (not an error).
pub(crate) enum Flow {
    Continue,
    Stop,
}

pub(crate) struct GzipStats {
    pub decompressed: u64,
    #[allow(dead_code)]
    pub members: u32,
    /// True when the sink asked to stop before the stream ended
    /// (CRC/ISIZE of the unfinished member were not verified).
    pub stopped_early: bool,
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u32,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8], pos: usize) -> Self {
        BitReader {
            data,
            pos,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }
    fn bits(&mut self, n: u32) -> Result<u32, String> {
        while self.bit_cnt < n {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or_else(|| "unexpected end of deflate stream".to_string())?;
            self.pos += 1;
            self.bit_buf |= (byte as u32) << self.bit_cnt;
            self.bit_cnt += 8;
        }
        let v = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_cnt -= n;
        Ok(v)
    }
    fn align_byte(&mut self) {
        let drop = self.bit_cnt % 8;
        self.bit_buf >>= drop;
        self.bit_cnt -= drop;
    }
    /// Byte position after the deflate stream: whole bytes buffered
    /// beyond the current bit position belong to the gzip trailer.
    fn byte_pos(&self) -> usize {
        self.pos - (self.bit_cnt as usize / 8)
    }
}

/// Canonical Huffman decoder (counts + sorted symbols, puff-style).
struct Huffman {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, String> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            if l > 15 {
                return Err("huffman code length over 15".into());
            }
            counts[l as usize] += 1;
        }
        if counts[0] as usize == lengths.len() {
            return Err("huffman table is empty".into());
        }
        // Over-subscription / incompleteness check (puff.c logic).
        let mut left: i32 = 1;
        for &count in counts.iter().skip(1) {
            left <<= 1;
            left -= count as i32;
            if left < 0 {
                return Err("over-subscribed huffman code".into());
            }
        }
        // Incomplete codes are only legal for the single-code case
        // (one distance code of 1 bit) per RFC 1951 / zlib practice.
        let total: u32 = counts[1..].iter().map(|&c| c as u32).sum();
        if left > 0 && total != 1 {
            return Err("incomplete huffman code".into());
        }
        let mut offsets = [0u16; 16];
        for len in 1..15 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; total as usize];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[offsets[l as usize] as usize] = sym as u16;
                offsets[l as usize] += 1;
            }
        }
        Ok(Huffman { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader) -> Result<u16, String> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: i32 = 0;
        for len in 1..16 {
            code |= br.bits(1)? as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid huffman code in deflate stream".into())
    }
}

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u32; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u32; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

struct Inflater<'a, F: FnMut(&[u8]) -> Flow> {
    br: BitReader<'a>,
    window: [u8; 32768],
    win_pos: usize,
    total_out: u64,
    max_out: u64,
    chunk: Vec<u8>,
    sink: F,
    stopped: bool,
}

impl<'a, F: FnMut(&[u8]) -> Flow> Inflater<'a, F> {
    fn emit(&mut self, byte: u8) -> Result<(), String> {
        self.window[self.win_pos] = byte;
        self.win_pos = (self.win_pos + 1) & 32767;
        self.total_out += 1;
        if self.total_out > self.max_out {
            return Err(format!(
                "decompressed size exceeds the {}-byte safety cap",
                self.max_out
            ));
        }
        self.chunk.push(byte);
        if self.chunk.len() >= 65536 {
            self.flush();
        }
        Ok(())
    }
    fn flush(&mut self) {
        if !self.chunk.is_empty() && !self.stopped {
            if let Flow::Stop = (self.sink)(&self.chunk) {
                self.stopped = true;
            }
            self.chunk.clear();
        }
    }
    fn copy_match(&mut self, dist: usize, len: usize) -> Result<(), String> {
        if dist == 0 || dist > 32768 || (dist as u64) > self.total_out {
            return Err("deflate back-reference reaches before stream start".into());
        }
        for _ in 0..len {
            let idx = (self.win_pos + 32768 - dist) & 32767;
            let b = self.window[idx];
            self.emit(b)?;
            if self.stopped {
                return Ok(());
            }
        }
        Ok(())
    }

    fn block(&mut self, lit: &Huffman, dist_h: &Huffman) -> Result<(), String> {
        loop {
            if self.stopped {
                return Ok(());
            }
            let sym = lit.decode(&mut self.br)?;
            match sym {
                0..=255 => self.emit(sym as u8)?,
                256 => return Ok(()),
                257..=285 => {
                    let i = (sym - 257) as usize;
                    let len = LENGTH_BASE[i] as usize + self.br.bits(LENGTH_EXTRA[i])? as usize;
                    let dsym = dist_h.decode(&mut self.br)?;
                    if dsym > 29 {
                        return Err("invalid distance symbol in deflate stream".into());
                    }
                    let dist = DIST_BASE[dsym as usize] as usize
                        + self.br.bits(DIST_EXTRA[dsym as usize])? as usize;
                    self.copy_match(dist, len)?;
                }
                _ => return Err("invalid literal/length symbol in deflate stream".into()),
            }
        }
    }

    fn run(&mut self) -> Result<(), String> {
        loop {
            if self.stopped {
                return Ok(());
            }
            let bfinal = self.br.bits(1)?;
            let btype = self.br.bits(2)?;
            match btype {
                0 => {
                    self.br.align_byte();
                    // Stored: LEN/NLEN then raw bytes (via bit reader
                    // byte alignment; buffered whole bytes first).
                    let len = self.br.bits(16)? as usize;
                    let nlen = self.br.bits(16)? as usize;
                    if len != (!nlen & 0xffff) {
                        return Err("stored deflate block LEN/NLEN mismatch".into());
                    }
                    for _ in 0..len {
                        let b = self.br.bits(8)? as u8;
                        self.emit(b)?;
                        if self.stopped {
                            return Ok(());
                        }
                    }
                }
                1 => {
                    let mut lit_len = [8u8; 288];
                    lit_len[144..256].fill(9);
                    lit_len[256..280].fill(7);
                    let lit = Huffman::new(&lit_len)?;
                    // Fixed distance code is 32 five-bit codes
                    // (30-31 exist in the code but are never used);
                    // a 30-entry table would look incomplete.
                    let dist = Huffman::new(&[5u8; 32])?;
                    self.block(&lit, &dist)?;
                }
                2 => {
                    let hlit = self.br.bits(5)? as usize + 257;
                    let hdist = self.br.bits(5)? as usize + 1;
                    let hclen = self.br.bits(4)? as usize + 4;
                    if hlit > 288 || hdist > 32 {
                        return Err("dynamic huffman table too large".into());
                    }
                    let mut clen = [0u8; 19];
                    for &idx in CLEN_ORDER.iter().take(hclen) {
                        clen[idx] = self.br.bits(3)? as u8;
                    }
                    let ch = Huffman::new(&clen)?;
                    let total = hlit + hdist;
                    let mut lengths = vec![0u8; total];
                    let mut i = 0;
                    while i < total {
                        let sym = ch.decode(&mut self.br)?;
                        match sym {
                            0..=15 => {
                                lengths[i] = sym as u8;
                                i += 1;
                            }
                            16 => {
                                if i == 0 {
                                    return Err("repeat code with no previous length".into());
                                }
                                let prev = lengths[i - 1];
                                let rep = 3 + self.br.bits(2)? as usize;
                                if i + rep > total {
                                    return Err("code-length repeat overflows table".into());
                                }
                                for _ in 0..rep {
                                    lengths[i] = prev;
                                    i += 1;
                                }
                            }
                            17 => {
                                let rep = 3 + self.br.bits(3)? as usize;
                                if i + rep > total {
                                    return Err("code-length repeat overflows table".into());
                                }
                                i += rep;
                            }
                            18 => {
                                let rep = 11 + self.br.bits(7)? as usize;
                                if i + rep > total {
                                    return Err("code-length repeat overflows table".into());
                                }
                                i += rep;
                            }
                            _ => return Err("invalid code-length symbol".into()),
                        }
                    }
                    if lengths[256] == 0 {
                        return Err("dynamic table missing end-of-block code".into());
                    }
                    let lit = Huffman::new(&lengths[..hlit])?;
                    // A single 1-bit distance code is legal even when
                    // unused; Huffman::new permits that case. All-zero
                    // distance lengths with matches present will fail
                    // at decode time; with no matches zlib also errors
                    // on some streams — mirror strictness only when a
                    // match actually needs it by substituting a dummy.
                    let dist = if lengths[hlit..].iter().all(|&l| l == 0) {
                        Huffman::new(&[1u8])?
                    } else {
                        Huffman::new(&lengths[hlit..])?
                    };
                    self.block(&lit, &dist)?;
                }
                _ => return Err("reserved deflate block type".into()),
            }
            if bfinal == 1 {
                self.flush();
                return Ok(());
            }
        }
    }
}

// CRC32 (IEEE) table generated at compile time.
const fn make_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb88320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}
const CRC_TABLE: [u32; 256] = make_crc_table();

pub(crate) fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc = CRC_TABLE[((crc ^ b as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

/// Parse one gzip member header at `pos`; returns (data_start, fname).
pub(crate) fn gzip_header(data: &[u8], pos: usize) -> Result<(usize, Option<Vec<u8>>), String> {
    let bad = |m: &str| m.to_string();
    if data.len() < pos + 18 {
        return Err(bad("gzip member too short (header+trailer need 18+ bytes)"));
    }
    if data[pos] != 0x1f || data[pos + 1] != 0x8b {
        return Err(bad("not a gzip member (bad magic)"));
    }
    if data[pos + 2] != 8 {
        return Err(bad("gzip compression method is not deflate (CM!=8)"));
    }
    let flg = data[pos + 3];
    if flg & 0xe0 != 0 {
        return Err(bad("gzip header has reserved flag bits set"));
    }
    let mut p = pos + 10;
    let need = |p: usize, n: usize| -> Result<(), String> {
        if p + n + 8 > data.len() {
            Err(bad("gzip header extends past the end of the file"))
        } else {
            Ok(())
        }
    };
    if flg & 0x04 != 0 {
        need(p, 2)?;
        let xlen = u16::from_le_bytes([data[p], data[p + 1]]) as usize;
        p += 2;
        need(p, xlen)?;
        p += xlen;
    }
    let mut fname = None;
    for bit in [0x08u8, 0x10] {
        if flg & bit != 0 {
            let start = p;
            while p < data.len() && data[p] != 0 {
                p += 1;
                if p - start > 64 * 1024 {
                    return Err(bad("gzip header filename/comment too long"));
                }
            }
            need(p, 1)?;
            if bit == 0x08 {
                fname = Some(data[start..p].to_vec());
            }
            p += 1;
        }
    }
    if flg & 0x02 != 0 {
        need(p, 2)?;
        // FHCRC: low 16 bits of the CRC32 of the header so far.
        let want = u16::from_le_bytes([data[p], data[p + 1]]) as u32;
        let got = crc32_update(0xffff_ffff, &data[pos..p]) ^ 0xffff_ffff;
        if got & 0xffff != want {
            return Err(bad("gzip header CRC16 (FHCRC) mismatch"));
        }
        p += 2;
    }
    Ok((p, fname.filter(|n| !n.is_empty())))
}

/// Stream-decompress a (possibly multi-member) gzip file into `sink`.
/// Output capped at `max_out` bytes total; CRC32 and ISIZE verified
/// for every fully-read member. Trailing garbage after the last
/// member is an error (a gate should not silently ignore it), except
/// zero padding, which some tools append.
pub(crate) fn gunzip<F: FnMut(&[u8]) -> Flow>(
    data: &[u8],
    max_out: u64,
    mut sink: F,
) -> Result<GzipStats, String> {
    let mut pos = 0usize;
    let mut total: u64 = 0;
    let mut members = 0u32;
    loop {
        let (start, _fname) = gzip_header(data, pos)?;
        members += 1;
        let mut crc: u32 = 0xffff_ffff;
        let mut member_out: u64 = 0;
        let stopped;
        let end_pos;
        {
            let mut inf = Inflater {
                br: BitReader::new(data, start),
                window: [0u8; 32768],
                win_pos: 0,
                total_out: 0,
                max_out: max_out.saturating_sub(total),
                chunk: Vec::with_capacity(65536),
                sink: |chunk: &[u8]| {
                    crc = crc32_update(crc, chunk);
                    member_out += chunk.len() as u64;
                    sink(chunk)
                },
                stopped: false,
            };
            inf.run()?;
            inf.flush();
            stopped = inf.stopped;
            end_pos = inf.br.byte_pos();
            total += inf.total_out;
        }
        if stopped {
            return Ok(GzipStats {
                decompressed: total,
                members,
                stopped_early: true,
            });
        }
        // Trailer: CRC32 + ISIZE (mod 2^32).
        if end_pos + 8 > data.len() {
            return Err("gzip trailer truncated".into());
        }
        let want_crc = u32::from_le_bytes([
            data[end_pos],
            data[end_pos + 1],
            data[end_pos + 2],
            data[end_pos + 3],
        ]);
        let want_isize = u32::from_le_bytes([
            data[end_pos + 4],
            data[end_pos + 5],
            data[end_pos + 6],
            data[end_pos + 7],
        ]);
        if crc ^ 0xffff_ffff != want_crc {
            return Err("gzip CRC32 mismatch: decompressed data does not match the trailer".into());
        }
        if member_out as u32 != want_isize {
            return Err("gzip ISIZE mismatch: decompressed size does not match the trailer".into());
        }
        pos = end_pos + 8;
        if pos >= data.len() {
            break;
        }
        // Zero padding after the final member is tolerated; anything
        // else must be another member.
        if data[pos..].iter().all(|&b| b == 0) {
            break;
        }
        if members >= 1024 {
            return Err("too many gzip members".into());
        }
    }
    Ok(GzipStats {
        decompressed: total,
        members,
        stopped_early: false,
    })
}

/// Raw DEFLATE stream (ZIP method 8): decompress `data` into `sink`,
/// output capped at `max_out`. Returns (total_out, consumed_bytes);
/// consumed counts whole bytes up to the final block's last byte, so
/// callers can reject trailing garbage inside the compressed range.
pub(crate) fn inflate_raw<F: FnMut(&[u8]) -> Flow>(
    data: &[u8],
    max_out: u64,
    sink: F,
) -> Result<(u64, usize), String> {
    let mut inf = Inflater {
        br: BitReader::new(data, 0),
        window: [0u8; 32768],
        win_pos: 0,
        total_out: 0,
        max_out,
        chunk: Vec::with_capacity(65536),
        sink,
        stopped: false,
    };
    inf.run()?;
    inf.flush();
    if inf.stopped {
        return Err("inflate stopped early by sink".into());
    }
    Ok((inf.total_out, inf.br.byte_pos()))
}
