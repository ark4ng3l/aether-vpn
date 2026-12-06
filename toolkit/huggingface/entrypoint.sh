#!/bin/bash

cat <<EOF > /tmp/config.json
{
  "log": { "level": "warn" },
  "inbounds": [
    {
      "type": "vless",
      "tag": "vless-in",
      "listen": "::",
      "listen_port": ${PORT:-7860},
      "users": [{ "uuid": "${UUID:-d342d11e-d424-4583-b36e-524ab1f0afa4}", "flow": "" }],
      "transport": {
        "type": "ws",
        "path": "${WSPATH:-/aether}"
      }
    }
  ],
  "outbounds": [{ "type": "direct", "tag": "direct" }]
}
EOF

exec /app/sing-box run -c /tmp/config.json
