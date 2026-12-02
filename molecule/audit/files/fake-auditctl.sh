#!/bin/sh
# 커널 audit이 없는 컨테이너용 가짜 auditctl. 적재 상태는 파일 하나다.
PATH=/usr/bin:/bin
STATE=/var/lib/fake-auditctl/loaded
CALLS=/var/lib/fake-auditctl/calls
mkdir -p /var/lib/fake-auditctl
echo "auditctl $*" >> "$CALLS"
case "$1" in
  -s) echo "enabled 1"; exit 0 ;;
  -l) if [ -s "$STATE" ]; then cat "$STATE"; else echo "No rules"; fi; exit 0 ;;
  -D) : > "$STATE"; exit 0 ;;
  -R) grep -E '^-(w|a) ' "$2" > "$STATE"; exit 0 ;;
  *) exit 0 ;;
esac
