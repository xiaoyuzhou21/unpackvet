//! Hand-written bzip2 stream decoder (zero dependencies).
//!
//! Why hand-written: same rationale as `inflate.rs` — unpackvet is a
//! security gate shipped as one small binary; a compression crate
//! (plus transitive deps) for one format would grow the supply-chain
//! surface. This decoder implements the documented bzip2 container:
//! `BZh[1-9]` stream header, blocks introduced by the 48-bit pi
//! magic, Huffman-coded MTF/zero-run symbols, inverse BWT, the final
//! RLE stage, per-block CRC-32/BZIP2 and the combined stream CRC.
//! Concatenated streams are decoded in sequence (like gzip members);
//! trailing garbage after the last stream is rejected.
//!
//! Safety properties: every read is bounds-checked, Huffman tables
//! are validated (code lengths 1..=20, over-subscribed codes
//! rejected), the block buffer is bounded by the declared block size
//! (at most 900_000 symbols), `origPtr` must point inside the block,
//! total output is capped by the caller, and block + combined CRCs
//! are verified before success is reported. The pre-0.9.5
//! "randomised block" variant is rejected explicitly rather than
//! decoded wrongly.

use crate::inflate::Flow;

pub(crate) struct Bzip2Stats {
    pub decompressed: u64,
    #[allow(dead_code)]
    pub streams: u32,
    /// True when the sink asked to stop before the stream ended
    /// (block/combined CRCs of the unfinished stream unverified).
    pub stopped_early: bool,
}

const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
const END_MAGIC: u64 = 0x1772_4538_5090;

/// MSB-first bit reader over the whole input (bzip2 packs bits from
/// the most significant side, unlike DEFLATE).
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_cnt: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            bit_buf: 0,
            bit_cnt: 0,
        }
    }
    fn bits(&mut self, n: u32) -> Result<u32, String> {
        while self.bit_cnt < n {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or_else(|| "unexpected end of bzip2 stream".to_string())?;
            self.pos += 1;
            self.bit_buf = (self.bit_buf << 8) | byte as u64;
            self.bit_cnt += 8;
        }
        let shift = self.bit_cnt - n;
        let mask: u64 = if n == 64 { u64::MAX } else { (1u64 << n) - 1 };
        let v = ((self.bit_buf >> shift) & mask) as u32;
        self.bit_cnt -= n;
        self.bit_buf &= if self.bit_cnt == 0 {
            0
        } else {
            (1u64 << self.bit_cnt) - 1
        };
        Ok(v)
    }
    fn bit(&mut self) -> Result<u32, String> {
        self.bits(1)
    }
    /// Align to the next byte boundary, requiring zero padding bits
    /// (the format pads with zeroes; non-zero padding is tampering
    /// or corruption and must not pass silently).
    fn align_zero(&mut self) -> Result<(), String> {
        let pad = self.bit_cnt % 8;
        if pad > 0 {
            let v = self.bits(pad)?;
            if v != 0 {
                return Err("non-zero padding bits at end of bzip2 stream".into());
            }
        }
        Ok(())
    }
    fn byte_pos(&self) -> usize {
        self.pos - (self.bit_cnt as usize / 8)
    }
}

/// CRC-32/BZIP2: poly 0x04C11DB7, MSB-first, init/xorout 0xFFFFFFFF.
struct BzCrc {
    state: u32,
}
impl BzCrc {
    fn new() -> Self {
        BzCrc { state: 0xFFFF_FFFF }
    }
    fn update(&mut self, data: &[u8]) {
        for &b in data {
            self.state ^= (b as u32) << 24;
            for _ in 0..8 {
                self.state = if self.state & 0x8000_0000 != 0 {
                    (self.state << 1) ^ 0x04C1_1DB7
                } else {
                    self.state << 1
                };
            }
        }
    }
    fn finish(&self) -> u32 {
        self.state ^ 0xFFFF_FFFF
    }
}

/// Canonical Huffman decoder over at most 258 symbols, code lengths
/// 1..=20, decoded bit by bit (puff-style counts + sorted symbols).
struct Huffman {
    counts: [u16; 21],
    symbols: Vec<u16>,
    max_len: u32,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, String> {
        let mut counts = [0u16; 21];
        for &l in lengths {
            if l == 0 || l > 20 {
                return Err("bzip2 huffman code length out of range".into());
            }
            counts[l as usize] += 1;
        }
        // Over-subscription check; incomplete codes are tolerated at
        // table-build time (bzip2 assigns a length to every symbol,
        // so a well-formed table is complete) and rejected if an
        // undefined code is actually read.
        let mut left: i64 = 1;
        for &count in counts.iter().skip(1) {
            left <<= 1;
            left -= count as i64;
            if left < 0 {
                return Err("over-subscribed bzip2 huffman code".into());
            }
        }
        let max_len = (1..=20).rev().find(|&l| counts[l] > 0).unwrap_or(0) as u32;
        let mut offsets = [0u16; 21];
        for len in 1..20 {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            symbols[offsets[l as usize] as usize] = sym as u16;
            offsets[l as usize] += 1;
        }
        Ok(Huffman {
            counts,
            symbols,
            max_len,
        })
    }
    fn decode(&self, br: &mut BitReader) -> Result<u16, String> {
        let mut code: i64 = 0;
        let mut first: i64 = 0;
        let mut index: i64 = 0;
        for len in 1..=self.max_len {
            code |= br.bit()? as i64;
            let count = self.counts[len as usize] as i64;
            if code - first < count {
                return Ok(self.symbols[(index + (code - first)) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid bzip2 huffman code".into())
    }
}

/// Decode one block's symbol stream into the BWT buffer `ll`,
/// returning the number of symbols (nblock).
fn decode_block_symbols(
    br: &mut BitReader,
    in_use: &[u8],
    block_cap: usize,
) -> Result<Vec<u8>, String> {
    let n_in_use = in_use.len();
    let alpha_size = n_in_use + 2;
    let eob = (n_in_use + 1) as u16;
    let n_groups = br.bits(3)? as usize;
    if !(2..=6).contains(&n_groups) {
        return Err("bzip2 block has invalid huffman group count".into());
    }
    let n_selectors = br.bits(15)? as usize;
    if n_selectors == 0 || n_selectors > 32768 {
        return Err("bzip2 block has invalid selector count".into());
    }
    // Selectors are unary-coded MTF values.
    let mut selector_mtf: Vec<u8> = (0..n_groups as u8).collect();
    let mut selectors: Vec<usize> = Vec::with_capacity(n_selectors);
    for _ in 0..n_selectors {
        let mut i = 0usize;
        while br.bit()? == 1 {
            i += 1;
            if i >= n_groups {
                return Err("bzip2 selector out of range".into());
            }
        }
        let sel = selector_mtf[i];
        selector_mtf.remove(i);
        selector_mtf.insert(0, sel);
        selectors.push(sel as usize);
    }
    // Huffman length tables, delta-coded per group.
    let mut tables: Vec<Huffman> = Vec::with_capacity(n_groups);
    for _ in 0..n_groups {
        let mut curr = br.bits(5)? as i32;
        let mut lengths = vec![0u8; alpha_size];
        for len in lengths.iter_mut() {
            loop {
                if br.bit()? == 0 {
                    break;
                }
                if br.bit()? == 0 {
                    curr += 1;
                } else {
                    curr -= 1;
                }
                if !(1..=20).contains(&curr) {
                    return Err("bzip2 huffman code length out of range".into());
                }
            }
            if !(1..=20).contains(&curr) {
                return Err("bzip2 huffman code length out of range".into());
            }
            *len = curr as u8;
        }
        tables.push(Huffman::new(&lengths)?);
    }

    let mut mtf: Vec<u8> = in_use.to_vec();
    let mut ll: Vec<u8> = Vec::with_capacity(block_cap.min(900_000));
    let mut group_pos = 0usize; // symbols decoded in current group of 50
    let mut sel_idx = 0usize;
    let mut run: u64 = 0; // pending zero-run length (bijective base-2)
    let mut run_mult: u64 = 1;
    loop {
        if group_pos == 0 && sel_idx >= selectors.len() {
            return Err("bzip2 block ran out of selectors".into());
        }
        let table = &tables[selectors[sel_idx]];
        let sym = table.decode(br)?;
        group_pos += 1;
        if group_pos == 50 {
            group_pos = 0;
            sel_idx += 1;
        }
        if sym <= 1 {
            // RUNA / RUNB: digits 1 / 2 in bijective base-2.
            run += (sym as u64 + 1) * run_mult;
            run_mult *= 2;
            if run > block_cap as u64 {
                return Err("bzip2 block exceeds declared block size".into());
            }
            continue;
        }
        if run > 0 {
            let byte = mtf[0];
            if ll.len() as u64 + run > block_cap as u64 {
                return Err("bzip2 block exceeds declared block size".into());
            }
            ll.resize(ll.len() + run as usize, byte);
            run = 0;
            run_mult = 1;
        }
        if sym == eob {
            break;
        }
        let idx = (sym - 1) as usize;
        if idx >= n_in_use {
            return Err("bzip2 literal symbol out of range".into());
        }
        let byte = mtf[idx];
        mtf.remove(idx);
        mtf.insert(0, byte);
        if ll.len() >= block_cap {
            return Err("bzip2 block exceeds declared block size".into());
        }
        ll.push(byte);
    }
    Ok(ll)
}

/// Inverse BWT + final RLE stage, emitting through `emit` in chunks.
/// Returns the block CRC of the emitted bytes.
fn emit_block<F: FnMut(&[u8]) -> Flow>(
    ll: &[u8],
    orig_ptr: usize,
    sink: &mut F,
    total: &mut u64,
    max_out: u64,
    stopped: &mut bool,
) -> Result<u32, String> {
    let n = ll.len();
    let mut crc = BzCrc::new();
    if n == 0 {
        if orig_ptr != 0 {
            return Err("bzip2 origPtr out of range".into());
        }
        return Ok(crc.finish());
    }
    if orig_ptr >= n {
        return Err("bzip2 origPtr out of range".into());
    }
    // Counting sort: t_pos maps each position in the sorted rotation
    // order back to the position in ll.
    let mut cftab = [0usize; 256];
    for &b in ll {
        cftab[b as usize] += 1;
    }
    let mut sum = 0usize;
    for c in cftab.iter_mut() {
        let t = *c;
        *c = sum;
        sum += t;
    }
    let mut t_pos = vec![0u32; n];
    for (i, &b) in ll.iter().enumerate() {
        t_pos[cftab[b as usize]] = i as u32;
        cftab[b as usize] += 1;
    }

    let mut out: Vec<u8> = Vec::with_capacity(65536);
    let mut idx = orig_ptr;
    let mut run_byte: Option<u8> = None;
    let mut run_len: u32 = 0;
    let mut pending_repeat = false;
    let mut push = |byte: u8,
                    out: &mut Vec<u8>,
                    crc: &mut BzCrc,
                    total: &mut u64,
                    stopped: &mut bool|
     -> Result<(), String> {
        *total += 1;
        if *total > max_out {
            return Err(format!(
                "decompressed size exceeds the {max_out}-byte safety cap"
            ));
        }
        out.push(byte);
        if out.len() >= 65536 {
            crc.update(out);
            if !*stopped {
                if let Flow::Stop = sink(out) {
                    *stopped = true;
                }
            }
            out.clear();
        }
        Ok(())
    };
    for _ in 0..n {
        idx = t_pos[idx] as usize;
        let byte = ll[idx];
        if pending_repeat {
            // Byte after four identical bytes: count of extra copies.
            for _ in 0..byte {
                push(run_byte.unwrap(), &mut out, &mut crc, total, stopped)?;
            }
            pending_repeat = false;
            run_byte = None;
            run_len = 0;
            continue;
        }
        push(byte, &mut out, &mut crc, total, stopped)?;
        if run_byte == Some(byte) {
            run_len += 1;
        } else {
            run_byte = Some(byte);
            run_len = 1;
        }
        if run_len == 4 {
            pending_repeat = true;
        }
    }
    if pending_repeat {
        return Err("bzip2 block ends inside an RLE repeat".into());
    }
    if !out.is_empty() {
        crc.update(&out);
        if !*stopped {
            if let Flow::Stop = sink(&out) {
                *stopped = true;
            }
        }
    }
    Ok(crc.finish())
}

/// Decode a whole bzip2 file (one or more concatenated streams),
/// feeding decompressed bytes to `sink`. Output is capped at
/// `max_out`; exceeding it is an error mentioning the safety cap.
/// When the sink returns `Flow::Stop`, decoding stops at the next
/// chunk boundary and `stopped_early` is set (CRCs unverified).
pub(crate) fn bunzip2<F: FnMut(&[u8]) -> Flow>(
    data: &[u8],
    max_out: u64,
    mut sink: F,
) -> Result<Bzip2Stats, String> {
    let mut total: u64 = 0;
    let mut streams: u32 = 0;
    let mut offset = 0usize;
    loop {
        if offset >= data.len() {
            if streams == 0 {
                return Err("empty bzip2 stream".into());
            }
            break;
        }
        if data.len() - offset < 4 || &data[offset..offset + 3] != b"BZh" {
            return Err(if streams == 0 {
                "not a bzip2 stream (missing BZh header)".into()
            } else {
                "trailing garbage after bzip2 stream".into()
            });
        }
        let level = data[offset + 3];
        if !(b'1'..=b'9').contains(&level) {
            return Err("invalid bzip2 block-size digit".into());
        }
        let block_cap = (level - b'0') as usize * 100_000;
        streams += 1;
        if streams > 10_000 {
            return Err("too many concatenated bzip2 streams".into());
        }
        let mut br = BitReader::new(&data[offset + 4..]);
        let mut combined_crc: u32 = 0;
        let mut stopped = false;
        loop {
            let magic = ((br.bits(24)? as u64) << 24) | br.bits(24)? as u64;
            if magic == END_MAGIC {
                let stored_combined = br.bits(32)?;
                if stored_combined != combined_crc {
                    return Err(format!(
                        "bzip2 combined CRC mismatch (stored {stored_combined:08x}, computed {combined_crc:08x})"
                    ));
                }
                br.align_zero()?;
                offset += 4 + br.byte_pos();
                break;
            }
            if magic != BLOCK_MAGIC {
                return Err("bad bzip2 block magic (corrupt stream)".into());
            }
            let stored_crc = br.bits(32)?;
            if br.bit()? == 1 {
                return Err("randomised bzip2 block (pre-0.9.5 format) is not supported".into());
            }
            let orig_ptr = br.bits(24)? as usize;
            // Byte-use map: 16 group bits, then 16 bits per used group.
            let mut in_use: Vec<u8> = Vec::new();
            let groups = br.bits(16)?;
            for g in 0..16 {
                if groups & (1 << (15 - g)) != 0 {
                    let bits = br.bits(16)?;
                    for i in 0..16 {
                        if bits & (1 << (15 - i)) != 0 {
                            in_use.push((g * 16 + i) as u8);
                        }
                    }
                }
            }
            if in_use.is_empty() {
                return Err("bzip2 block uses no byte values".into());
            }
            let ll = decode_block_symbols(&mut br, &in_use, block_cap)?;
            let block_crc =
                emit_block(&ll, orig_ptr, &mut sink, &mut total, max_out, &mut stopped)?;
            if block_crc != stored_crc {
                return Err("bzip2 block CRC mismatch".into());
            }
            combined_crc = combined_crc.rotate_left(1) ^ block_crc;
            if stopped {
                return Ok(Bzip2Stats {
                    decompressed: total,
                    streams,
                    stopped_early: true,
                });
            }
        }
    }
    Ok(Bzip2Stats {
        decompressed: total,
        streams,
        stopped_early: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let stats = bunzip2(data, 1 << 30, |chunk| {
            out.extend_from_slice(chunk);
            Flow::Continue
        })?;
        assert_eq!(stats.decompressed, out.len() as u64);
        assert!(!stats.stopped_early);
        Ok(out)
    }

    // Samples produced by Python's bz2 module (independent encoder).
    #[test]
    fn python_samples_round_trip() {
        // bz2.compress(b"hello unpackvet\n", 9)
        let hello: &[u8] = &[
            0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xcb, 0x03, 0x2a, 0xfc,
            0x00, 0x00, 0x03, 0x51, 0x80, 0x00, 0x10, 0x40, 0x00, 0x2a, 0x4d, 0xc7, 0x00, 0x20,
            0x00, 0x22, 0x9a, 0x62, 0x61, 0xa6, 0x84, 0x00, 0x00, 0x16, 0x1e, 0x4f, 0xe6, 0x81,
            0x42, 0xb8, 0x74, 0x5d, 0xc9, 0x14, 0xe1, 0x42, 0x43, 0x2c, 0x0c, 0xab, 0xf0,
        ];
        assert_eq!(decode(hello).unwrap(), b"hello unpackvet\n");
        // bz2.compress(b"", 1): no blocks, combined CRC 0.
        let empty: &[u8] = &[
            0x42, 0x5a, 0x68, 0x31, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(decode(empty).unwrap(), b"");
        // Concatenated streams decode in sequence.
        let mut both = hello.to_vec();
        both.extend_from_slice(hello);
        assert_eq!(
            decode(&both).unwrap(),
            b"hello unpackvet\nhello unpackvet\n"
        );
    }

    #[test]
    fn corruption_is_rejected() {
        let mut bad = vec![
            0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0xcb, 0x03, 0x2a, 0xfc,
            0x00, 0x00, 0x03, 0x51, 0x80, 0x00, 0x10, 0x40, 0x00, 0x2a, 0x4d, 0xc7, 0x00, 0x20,
            0x00, 0x22, 0x9a, 0x62, 0x61, 0xa6, 0x84, 0x00, 0x00, 0x16, 0x1e, 0x4f, 0xe6, 0x81,
            0x42, 0xb8, 0x74, 0x5d, 0xc9, 0x14, 0xe1, 0x42, 0x43, 0x2c, 0x0c, 0xab, 0xf0,
        ];
        // Flip a payload byte: CRC or structure must reject it.
        bad[30] ^= 0xFF;
        assert!(decode(&bad).is_err());
        // Trailing garbage rejected.
        let mut trail = bad.clone();
        trail[30] ^= 0xFF;
        trail.extend_from_slice(b"junk");
        assert!(decode(&trail).is_err());
        // Truncation rejected.
        assert!(decode(&trail[..20]).is_err());
    }
}
