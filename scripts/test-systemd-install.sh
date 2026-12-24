#!/bin/bash
# 在一次性的 systemd 主机（CI）上验证真实安装：受限权限下能否正常运行、
# 新版本反复崩溃时能否自动恢复、卸载是否干净。会写入 /usr/bin 与 /etc，
# 因此只允许在 CI 中运行。
set -euo pipefail
cd "$(dirname "$0")/.."
[ "${CI:-}" = true ] || { echo "仅供 CI 使用：会在本机安装并卸载 andey-proxy" >&2; exit 1; }

WORK=$(mktemp -d)
VERSION=$(cat VERSION)
URL=https://127.0.0.1:16606/
fail() {
  echo "失败: $*" >&2
  sudo systemctl status andey-proxy --no-pager -l >&2 || true
  sudo journalctl -u andey-proxy --no-pager -n 80 >&2 || true
  exit 1
}
wait_http() {
  for _ in $(seq 1 60); do
    if curl -ksf -o /dev/null "$URL"; then return 0; fi
    sleep 1
  done
  fail "$1"
}

echo "== 用一次性密钥构建安装包"
openssl genpkey -algorithm ed25519 -out "$WORK/key.pem"
openssl pkey -in "$WORK/key.pem" -pubout -out "$WORK/key.pub"
RELEASE_ONLY=x86_64 RELEASE_OUT_DIR="$WORK/release" \
  RELEASE_SIGNING_KEY="$WORK/key.pem" RELEASE_SIGNING_PUBLIC_KEY="$WORK/key.pub" ./scripts/build-release.sh
RUN="$WORK/release/andey-proxy_${VERSION}_linux_x86_64.run"
ANDEY_SIGNED_RUN="$RUN" ANDEY_SIGNED_ARCH=amd64 ANDEY_SIGNED_VERSION="$VERSION" \
  ANDEY_SIGNED_PUBKEY=$(openssl pkey -in "$WORK/key.pem" -pubout -outform DER | tail -c 32 | base64) \
  go test ./internal/upgrade -run '^TestBuiltSignedPackage$' -count=1 -v

echo "== 安装并检查运行权限"
sudo sh "$RUN" --pubkey "$WORK/key.pub"
systemd-analyze verify /etc/systemd/system/andey-proxy.service
wait_http "安装后无法访问后台"
PID=$(systemctl show -p MainPID --value andey-proxy)
grep -q '^NoNewPrivs:[[:space:]]*1$' "/proc/$PID/status" || fail "未限制子进程提权"
sudo test -s /usr/share/doc/andey-proxy/files.sha256 || fail "未记录安装清单"

echo "== 新版本反复崩溃后自动恢复"
go build -ldflags "-X main.version=99.0.0" -o "$WORK/new" .
sudo systemctl stop andey-proxy
sudo mv /usr/bin/andey-proxy /usr/bin/andey-proxy.bak
sudo install -m 755 "$WORK/new" /usr/bin/andey-proxy
sudo mkdir -m 700 /etc/andey-proxy/update-rollback
sudo cp /etc/andey-proxy/config.json /etc/andey-proxy/update-rollback/config.json
sudo sh -c 'echo "{\"files\":[{\"dest\":\"/etc/andey-proxy/config.json\",\"mode\":384,\"existed\":true,\"saved\":\"config.json\"}]}" > /etc/andey-proxy/update-rollback/index.json
echo broken > /etc/andey-proxy/config.json
echo "{\"state\":\"restarting\",\"version\":\"99.0.0\"}" > /etc/andey-proxy/update-status.json'
sudo systemctl start andey-proxy
wait_http "新版本崩溃后没有恢复"
[ "$(/usr/bin/andey-proxy -v)" = "$VERSION" ] || fail "主程序不是旧版本"
sudo grep -q '"state":"failed"' /etc/andey-proxy/update-status.json || fail "未记录更新失败"
sudo systemctl restart andey-proxy
wait_http "恢复后的版本无法重启"

echo "== 重新安装时保留改过的单元"
UNIT=/etc/systemd/system/andey-proxy.service
sudo sed -i 's#^ExecStart=.*#& -listen 127.0.0.1#' "$UNIT"
sudo sh "$RUN" --pubkey "$WORK/key.pub" 2>&1 | tee "$WORK/reinstall.log"
grep -q "$UNIT 与原始版本不同" "$WORK/reinstall.log" || fail "未提示保留了改过的单元"
grep -q -- '^ExecStart=.* -listen 127.0.0.1$' "$UNIT" || fail "改过的单元被覆盖"
cmp package/systemd/andey-proxy.service /usr/share/doc/andey-proxy/andey-proxy.service.new || fail "未提供新版单元"
wait_http "保留改过的单元后无法访问后台"
sudo ss -Hltnp 'sport = :16606' | grep -q '127.0.0.1:16606' || fail "后台没有只监听 127.0.0.1"

echo "== 卸载"
sudo andey-proxy-uninstall
for path in /usr/bin/andey-proxy /etc/andey-proxy /etc/systemd/system/andey-proxy.service /usr/share/doc/andey-proxy; do
  [ ! -e "$path" ] || fail "卸载后残留 $path"
done
rm -rf "$WORK"
echo "systemd 安装测试通过"
