#!/bin/sh
# unpackvet-check — pre-commit 入口：逐个只读体检变更的压缩包。
# pre-commit entry: read-only preflight of each changed archive.
# 需要 PATH 上有 unpackvet（cargo install unpackvet，或从 Releases 下载预构建包）。
# Requires unpackvet on PATH (cargo install unpackvet, or a Releases binary).
# pre-commit 顺序是 entry + 配置 args + 文件名；args 原样转发（如 --max-ratio 50 / --lang zh）。
# pre-commit passes entry + configured args + filenames; args are forwarded verbatim.
# 注意：.tar.gz/.tgz 是压缩 tar，unpackvet 明确不支持——跳过并大声提示，绝不假装查过。
# Note: .tar.gz/.tgz (compressed tar) is explicitly unsupported; skipped loudly, never faked.
set -u
if ! command -v unpackvet >/dev/null 2>&1; then
  echo "unpackvet-check: unpackvet 不在 PATH 上 / unpackvet not found on PATH" >&2
  echo "  安装 / install: cargo install unpackvet  (或 Releases 预构建包 / or a Releases binary)" >&2
  exit 2
fi
opts=""
while [ $# -gt 0 ]; do
  case "$1" in
    --max-ratio|--lang) opts="$opts $1 $2"; shift 2 ;;
    -*) opts="$opts $1"; shift ;;
    *) break ;;
  esac
done
status=0
for f in "$@"; do
  case "$f" in
    *.tar.gz|*.tgz)
      echo "unpackvet-check: 跳过 $f —— 压缩 tar 不在支持范围，未体检 / skipped, NOT checked (compressed tar unsupported)" >&2
      ;;
    *)
      # shellcheck disable=SC2086
      unpackvet check "$f" $opts || status=$?
      ;;
  esac
done
exit "$status"
