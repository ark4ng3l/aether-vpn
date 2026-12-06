// Aether VPN - Serverless Cloudflare Worker (VLESS over WebSocket)
// Deploy directly on dash.cloudflare.com -> Workers & Pages
import { connect } from 'cloudflare:sockets';

// Generate your own UUID from https://www.uuidgenerator.net/
const USER_ID = 'd342d11e-d424-4583-b36e-524ab1f0afa4';
const FALLBACK_PROXY_IP = 'cdn.cloudflare.com';

export default {
  async fetch(request) {
    try {
      const upgradeHeader = request.headers.get('Upgrade');
      const url = new URL(request.url);

      if (!upgradeHeader || upgradeHeader.toLowerCase() !== 'websocket') {
        if (url.pathname === '/') {
          return new Response(
            JSON.stringify({
              service: 'Aether VPN Serverless Worker',
              status: 'active',
              protocol: 'VLESS-WS',
              usage: `vless://${USER_ID}@${url.hostname}:443?encryption=none&security=tls&type=ws&host=${url.hostname}&sni=${url.hostname}&path=%2Faether#Aether-Worker`,
            }, null, 2),
            { headers: { 'Content-Type': 'application/json; charset=utf-8' }, status: 200 }
          );
        }
        return new Response('Not Found', { status: 404 });
      }

      return await handleVlessWebSocket(request);
    } catch (err) {
      return new Response(err?.message || 'Internal Worker Error', { status: 500 });
    }
  },
};

function parseUuidHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function handleVlessWebSocket(request) {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  let remoteSocket = null;
  const expectedUuid = USER_ID.replace(/-/g, '').toLowerCase();

  server.addEventListener('message', async (event) => {
    try {
      if (remoteSocket) {
        const writer = remoteSocket.writable.getWriter();
        await writer.write(new Uint8Array(event.data));
        writer.releaseLock();
        return;
      }

      const buffer = event.data;
      if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < 24) {
        server.close(1002, 'Invalid VLESS header');
        return;
      }

      const view = new DataView(buffer);
      const version = view.getUint8(0);
      const clientUuid = parseUuidHex(new Uint8Array(buffer.slice(1, 17)));
      if (clientUuid !== expectedUuid) {
        server.close(1008, 'Unauthorized UUID');
        return;
      }

      const optLen = view.getUint8(17);
      const cmdOffset = 18 + optLen;
      const cmd = view.getUint8(cmdOffset);
      if (cmd !== 1) {
        server.close(1003, 'Only TCP supported');
        return;
      }

      let offset = cmdOffset + 1;
      const port = view.getUint16(offset);
      offset += 2;
      const addrType = view.getUint8(offset);
      offset += 1;

      let hostname = '';
      if (addrType === 1) {
        hostname = new Uint8Array(buffer.slice(offset, offset + 4)).join('.');
        offset += 4;
      } else if (addrType === 2) {
        const len = view.getUint8(offset);
        offset += 1;
        hostname = new TextDecoder().decode(buffer.slice(offset, offset + len));
        offset += len;
      } else if (addrType === 3) {
        const parts = [];
        for (let i = 0; i < 8; i++) {
          parts.push(view.getUint16(offset + i * 2).toString(16));
        }
        hostname = parts.join(':');
        offset += 16;
      } else {
        server.close(1003, 'Unsupported address type');
        return;
      }

      const initialPayload = buffer.slice(offset);
      try {
        remoteSocket = connect({ hostname, port });
      } catch {
        remoteSocket = connect({ hostname: FALLBACK_PROXY_IP, port });
      }

      const writer = remoteSocket.writable.getWriter();
      if (initialPayload.byteLength > 0) {
        await writer.write(new Uint8Array(initialPayload));
      }
      writer.releaseLock();

      server.send(new Uint8Array([version, 0]));
      remoteSocket.readable.pipeTo(
        new WritableStream({
          write(chunk) {
            server.send(chunk);
          },
          close() {
            server.close();
          },
        })
      ).catch(() => server.close());
    } catch {
      server.close();
    }
  });

  return new Response(null, { status: 101, webSocket: client });
}
