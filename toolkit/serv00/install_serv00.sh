#!/bin/sh
# Aether VPN - Serv00 / CT8 FreeBSD One-Click Sing-box VLESS-WS Setup

echo "=== [1/4] Enabling FreeBSD process execution (devil) ==="
devil binexec on

WORK_DIR="$HOME/domains/aether-proxy"
mkdir -p "$WORK_DIR"
cd "$WORK_DIR" || exit 1

echo "=== [2/4] Downloading Sing-box for FreeBSD ==="
FETCH_URL="https://github.com/SagerNet/sing-box/releases/download/v1.9.0/sing-box-1.9.0-freebsd-amd64.tar.gz"
fetch "$FETCH_URL" -o sing-box.tar.gz || curl -Lo sing-box.tar.gz "$FETCH_URL"
tar -xzf sing-box.tar.gz --strip-components=1
chmod +x sing-box

PORT=$(devil port list | awk '/tcp/ {print $1; exit}')
if [ -z "$PORT" ]; then
  devil port add tcp random
  PORT=$(devil port list | awk '/tcp/ {print $1; exit}')
fi

UUID=$(cat /proc/sys/kernel/random/uuid 2>/dev/null || od -x /dev/urandom | head -1 | awk '{OFS="-"; print $2$3,$4,$5,$6,$7$8$9}')
USER_HOST=$(hostname -f)

echo "=== [3/4] Writing Sing-box configuration ==="
cat <<EOF > config.json
{
  "log": { "level": "warn" },
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-in",
      "listen": "::",
      "listen_port": $PORT,
      "users": [{ "uuid": "$UUID", "flow": "" }],
      "transport": {
        "type": "ws",
        "path": "/aether"
      }
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }]
}
EOF

echo "=== [4/4] Starting service and configuring keepalive cron ==="
killall sing-box 2>/dev/null
nohup ./sing-box run -c config.json >/dev/null 2>&1 &
(crontab -l 2>/dev/null | grep -v "aether-proxy"; echo "*/10 * * * * pgrep -f sing-box >/dev/null || nohup $WORK_DIR/sing-box run -c $WORK_DIR/config.json >/dev/null 2>&1 &") | crontab -

echo "=========================================================="
echo "Aether VPN Serv00 Node Ready!"
echo "vless://$UUID@$USER_HOST:$PORT?encryption=none&security=none&type=ws&path=%2Faether#Aether-Serv00"
echo "=========================================================="
