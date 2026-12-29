#!/bin/sh
# unpackvet-check — pre-commit 入口：逐个只读体检变更的压缩包。
# pre-commit entry: read-only preflight of each changed archive.
# 需要 PATH 上有 unpackvet（cargo install unpackvet，或从 Releases 下载预构建包）。
# Requires unpackvet on PATH (cargo install unpackvet, or a Releases binary).
# pre-commit 顺序是 entry + 配置 args + 文件名；args 原样转发
# （如 --max-ratio 50 / --fail-on warn / --lang zh）。
# pre-commit passes entry + configured args + filenames; args are forwarded verbatim.
# .tar.gz/.tgz/.tar.bz2/.tbz2 全量体检（内存流式解压，不落盘），不再跳过。
# .tar.gz/.tgz/.tar.bz2/.tbz2 are fully vetted (in-memory streaming, never to disk).
set -u
if ! command -v unpackvet >/dev/null 2>&1; then
  echo "unpackvet-check: unpackvet 不在 PATH 上 / unpackvet not found on PATH" >&2
  echo "  安装 / install: cargo install unpackvet  (或 Releases 预构建包 / or a Releases binary)" >&2
  exit 2
fi
opts=""
while [ $# -gt 0 ]; do
  case "$1" in
    --max-ratio|--lang|--fail-on)
      if [ $# -lt 2 ]; then
        echo "unpackvet-check: $1 缺少参数值 / $1 needs a value" >&2
        exit 2
      fi
      opts="$opts $1 $2"; shift 2 ;;
    -*) opts="$opts $1"; shift ;;
    *) break ;;
  esac
done
status=0
for f in "$@"; do
  # shellcheck disable=SC2086
  unpackvet check "$f" $opts
  code=$?
  # Keep the worst result: 2 (unchecked) outranks 1 (blocked).
  if [ "$code" -gt "$status" ]; then
    status=$code
  fi
done
exit "$status"
