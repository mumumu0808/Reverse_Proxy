#!/bin/bash
# 体积上限：依赖升级或误加副本让产物明显变大时，构建直接失败。
# 用法: check-size.sh <主程序或 .run> ...
# 确有必要变大时，请在同一次提交里调整上限并说明原因。
set -euo pipefail
MAX_PROGRAM=19500000 # 主程序字节数；v1.6.1 为 28.4 MB，精简后最大的是 mips，约 18.2 MB
MAX_PACKAGE=7500000  # 压缩后字节数；v1.6.1 为 10.3 MB，精简后最大的是 x86_64，约 7.0 MB

[ $# -gt 0 ] || { echo "用法: $0 <文件> ..." >&2; exit 2; }
status=0
check() { # 名称 实际 上限
  if [ "$2" -gt "$3" ]; then
    echo "体积超限: $1 为 $2 字节，上限 $3" >&2
    status=1
  else
    echo "体积检查通过: $1 $2 / $3 字节"
  fi
}
for file in "$@"; do
  [ -f "$file" ] || { echo "文件不存在: $file" >&2; exit 2; }
  size=$(wc -c < "$file" | tr -d ' ')
  case "$file" in
    *.run) check "$(basename "$file")" "$size" "$MAX_PACKAGE" ;;
    *)
      check "$(basename "$file")" "$size" "$MAX_PROGRAM"
      check "$(basename "$file")（压缩后）" "$(gzip -9c "$file" | wc -c | tr -d ' ')" "$MAX_PACKAGE" ;;
  esac
done
exit $status
