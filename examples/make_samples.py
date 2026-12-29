#!/usr/bin/env python3
"""程序化生成 unpackvet 的真实样例包（仅用 Python 标准库，可重复运行）。

用法:
    python3 examples/make_samples.py

样例写到本脚本所在目录（examples/）。脚本只“造包”，从不解压任何条目，
因此 evil.zip 里的 ../../evil.txt 只存在于压缩包内部，不会落到磁盘上。

预期退出码约定（unpackvet 的体检结论，而非本脚本的退出码）:
    0 = 无 high/critical（可有 warn，如 gbk.zip 的编码提醒）
    1 = 有 high/critical（应拦截解压）
    2 = 无法解析/不支持格式（本组样例均可正常解析，不应出现）
"""

from __future__ import annotations

import binascii
import bz2
import io
import struct
import tarfile
import zipfile
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent

# 固定时间戳，保证重复运行生成字节级一致的样例（便于 diff / 校验和比对）。
ZIP_DATE = (2026, 12, 26, 0, 0, 0)
TAR_MTIME = 0

BOMB_UNCOMPRESSED_BYTES = 16 * 1024 * 1024  # 16 MiB 全零


def _zip_info(name: str) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(filename=name, date_time=ZIP_DATE)
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16  # 普通文件 rw-r--r--
    return info


def _write_zip(path: Path, entries: list[tuple[str, bytes]]) -> None:
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name, data in entries:
            zf.writestr(_zip_info(name), data)


def make_normal() -> Path:
    """① normal.zip：正常中文 UTF-8 文件名 + 文本，应零 findings。"""
    path = OUT_DIR / "normal.zip"
    _write_zip(
        path,
        [
            (
                "中文说明.txt",
                "这是一个正常的压缩包样例。\n文件名使用 UTF-8 编码，解压前体检应判定为干净。\n".encode("utf-8"),
            ),
            (
                "数据/报告.md",
                "# 报告\n\n- 项目：unpackvet 样例\n- 状态：正常\n".encode("utf-8"),
            ),
            ("readme.txt", b"Hello, unpackvet.\n"),
        ],
    )
    return path


def _make_inner_zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(_zip_info("inner.txt"), b"nested archive payload\n")
    return buf.getvalue()


def make_evil() -> Path:
    """② evil.zip：一包集齐四类典型风险（条目只存在于包内，绝不解压）。"""
    path = OUT_DIR / "evil.zip"
    _write_zip(
        path,
        [
            # 路径穿越：解压时可能写到目标目录之外（Zip Slip）。
            ("../../evil.txt", b"path traversal payload - never extract this\n"),
            # 双扩展名伪装：看起来像 PDF，实际是 .exe。
            ("发票.pdf.exe", b"MZ fake executable payload for detection only\n"),
            # 嵌套压缩包：体检应提示内层包未被检查。
            ("inner.zip", _make_inner_zip_bytes()),
            # 大小写冲突：在大小写不敏感文件系统（Windows/macOS 默认）上互相覆盖。
            ("A.txt", b"uppercase name\n"),
            ("a.txt", b"lowercase name\n"),
        ],
    )
    return path


def _dos_datetime() -> tuple[int, int]:
    year, month, day, hour, minute, second = ZIP_DATE
    dos_time = (hour << 11) | (minute << 5) | (second // 2)
    dos_date = ((year - 1980) << 9) | (month << 5) | day
    return dos_time, dos_date


def _write_zip_raw_names(path: Path, entries: list[tuple[bytes, bytes]]) -> None:
    """手工构造 ZIP（stored 不压缩），文件名按原始字节写入、flags 恒为 0。

    zipfile 对非 ASCII 文件名强制 UTF-8 编码并置 flag bit 11，造不出
    “GBK 字节 + 无 UTF-8 flag”的老式包，所以这里直接拼本地文件头、
    中央目录与结尾记录（EOCD）。
    """
    dos_time, dos_date = _dos_datetime()
    local = bytearray()
    central = bytearray()
    for name_bytes, data in entries:
        crc = binascii.crc32(data) & 0xFFFFFFFF
        offset = len(local)
        local += struct.pack(
            "<IHHHHHIIIHH",
            0x04034B50,  # 本地文件头签名 PK\x03\x04
            20,  # version needed
            0,  # flags：bit 11 = 0，无 UTF-8 标记
            0,  # method: stored
            dos_time,
            dos_date,
            crc,
            len(data),  # compressed size
            len(data),  # uncompressed size
            len(name_bytes),
            0,  # extra field length
        )
        local += name_bytes
        local += data
        central += struct.pack(
            "<IHHHHHHIIIHHHHHII",
            0x02014B50,  # 中央目录签名 PK\x01\x02
            20,  # version made by
            20,  # version needed
            0,  # flags：bit 11 = 0
            0,  # method: stored
            dos_time,
            dos_date,
            crc,
            len(data),
            len(data),
            len(name_bytes),
            0,  # extra
            0,  # comment
            0,  # disk number start
            0,  # internal attrs
            0o644 << 16,  # external attrs
            offset,
        )
        central += name_bytes
    eocd = struct.pack(
        "<IHHHHIIH",
        0x06054B50,  # EOCD 签名 PK\x05\x06
        0,
        0,
        len(entries),
        len(entries),
        len(central),
        len(local),
        0,  # comment length
    )
    path.write_bytes(bytes(local) + bytes(central) + eocd)


def make_gbk() -> Path:
    """③ gbk.zip：GBK 编码文件名“中文发票.txt”，且不带 UTF-8 flag（bit 11 = 0）。

    与老式 Windows 中文工具（按系统代码页写名、不置 flag）产出的包一致。
    这正是“解压出乱码”的典型来源：读取方若按 CP437/UTF-8 猜测就会乱码。
    """
    path = OUT_DIR / "gbk.zip"
    gbk_name = "中文发票.txt".encode("gbk")
    _write_zip_raw_names(
        path,
        [
            (gbk_name, "发票内容（文件名是 GBK 编码、无 UTF-8 标记）。\n".encode("utf-8")),
            (b"readme.txt", b"the other entry name is plain ASCII\n"),
        ],
    )
    # 自检：flag bit 11 必须为 0，原始字节必须能按 GBK 还原。
    with zipfile.ZipFile(path) as zf:
        infos = zf.infolist()
    gbk_info = infos[0]
    assert gbk_info.flag_bits & 0x800 == 0, "gbk.zip 不应带 UTF-8 flag (bit 11)"
    assert gbk_info.filename.encode("cp437") == gbk_name
    assert gbk_info.filename.encode("cp437").decode("gbk") == "中文发票.txt"
    return path


def make_bomb() -> Path:
    """④ bomb.zip：16 MiB 全零文件，高压缩比（解压炸弹的单层形态）。"""
    path = OUT_DIR / "bomb.zip"
    _write_zip(path, [("zeros.bin", b"\x00" * BOMB_UNCOMPRESSED_BYTES)])
    return path


def make_link_tar() -> Path:
    """⑤ link.tar：含一个指向包外路径的符号链接条目。"""
    path = OUT_DIR / "link.tar"
    with tarfile.open(path, "w", format=tarfile.PAX_FORMAT) as tf:
        data = b"a normal file next to a dangerous symlink\n"
        info = tarfile.TarInfo(name="readme.txt")
        info.size = len(data)
        info.mtime = TAR_MTIME
        info.mode = 0o644
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        tf.addfile(info, io.BytesIO(data))

        link = tarfile.TarInfo(name="escape-link")
        link.type = tarfile.SYMTYPE
        link.linkname = "../../etc/passwd"  # 链接目标逃出解压目录
        link.mtime = TAR_MTIME
        link.mode = 0o777
        link.uid = link.gid = 0
        link.uname = link.gname = ""
        tf.addfile(link)
    return path


def make_normal_tar_bz2() -> Path:
    """⑥ normal.tar.bz2：正常 tar.bz2，应零 findings。"""
    path = OUT_DIR / "normal.tar.bz2"
    with tarfile.open(path, "w:bz2", format=tarfile.PAX_FORMAT) as tf:
        data = "tar.bz2 样例：内存流式解压体检，块 CRC 全校验。\n".encode("utf-8")
        info = tarfile.TarInfo(name="说明.txt")
        info.size = len(data)
        info.mtime = TAR_MTIME
        info.mode = 0o644
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        tf.addfile(info, io.BytesIO(data))
    return path


def make_sample_bz2() -> Path:
    """⑦ sample.txt.bz2：单文件 bzip2，外层体检。"""
    path = OUT_DIR / "sample.txt.bz2"
    path.write_bytes(bz2.compress(b"single-file bzip2 sample\n" * 10, 9))
    return path


# (生成函数, 预期 findings, 预期 unpackvet 退出码)
SAMPLES = [
    (
        make_normal,
        ["无 findings：中文文件名带 UTF-8 flag、路径均在包内、无可疑扩展名/嵌套/冲突"],
        0,
    ),
    (
        make_evil,
        [
            "path-traversal: ../../evil.txt（路径穿越 / Zip Slip）",
            "double-extension: 发票.pdf.exe（双扩展名伪装可执行文件）",
            "nested-archive: inner.zip（嵌套压缩包，内层未体检）",
            "case-conflict: A.txt 与 a.txt（大小写不敏感文件系统上冲突）",
        ],
        1,
    ),
    (
        make_gbk,
        [
            "encoding-risk: “中文发票.txt”为 GBK 字节且无 UTF-8 flag (bit 11=0)，"
            "按 UTF-8/CP437 解读将乱码，应提示疑似 GBK 并给出还原名（warn 级，不拦截）"
        ],
        0,
    ),
    (
        make_bomb,
        [
            f"compression-bomb / high-ratio: zeros.bin 解压后 {BOMB_UNCOMPRESSED_BYTES // (1024 * 1024)} MiB、"
            "压缩比约千倍量级，应提示炸弹风险（具体阈值以 unpackvet 规则为准）"
        ],
        1,
    ),
    (
        make_normal_tar_bz2,
        ["无 findings：tar.bz2 全量体检（流式解压、块 CRC+组合 CRC 校验）"],
        0,
    ),
    (
        make_sample_bz2,
        ["无 findings：单文件 bzip2 外层体检（整流校验、实测大小）"],
        0,
    ),
    (
        make_link_tar,
        ["symlink-escape: escape-link -> ../../etc/passwd（符号链接指向包外）"],
        1,
    ),
]


def main() -> None:
    for make, findings, expected_exit in SAMPLES:
        path = make()
        print(f"{path.name}  ({path.stat().st_size} bytes)")
        print(f"  预期退出码: {expected_exit}")
        print("  预期 findings:")
        for finding in findings:
            print(f"    - {finding}")


if __name__ == "__main__":
    main()
