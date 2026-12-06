/**
 * Aether VPN Serverless Cloudflare Pages Worker
 * Inspired by BPB-Worker-Panel (https://github.com/bia-pain-bache/BPB-Worker-Panel)
 * Features: VLESS-over-WS proxy, KV-backed Admin API, Multi-format /sub, Private DoH (/dns-query)
 */
import { connect } from 'cloudflare:sockets';
import {
  DEFAULT_CONFIG,
  detectClientFormat,
  parseVlessHeader,
  renderServerlessSub,
  sanitizeCleanIps,
} from './_lib.js';

const KV_SETTINGS_KEY = 'aether_panel_settings';

async function loadConfig(env) {
  const base = {
    ...DEFAULT_CONFIG,
    uuid: env?.UUID || DEFAULT_CONFIG.uuid,
    proxyIp: env?.PROXY_IP || DEFAULT_CONFIG.proxyIp,
    subToken: env?.SUB_TOKEN || DEFAULT_CONFIG.subToken,
  };
  if (env?.AETHER_KV) {
    try {
      const saved = await env.AETHER_KV.get(KV_SETTINGS_KEY, { type: 'json' });
      if (saved && typeof saved === 'object') {
        return { ...base, ...saved };
      }
    } catch {
      // Fallback to env defaults if KV read fails
    }
  }
  return base;
}

async function computeAuthToken(secret, password) {
  const data = new TextEncoder().encode(`${secret}:${password}`);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function isAuthorized(request, env) {
  const adminPass = env?.ADMIN_PASS || '';
  if (!adminPass) return true; // No password configured yet -> open until ADMIN_PASS env secret is set
  const cookie = request.headers.get('Cookie') || '';
  const match = cookie.match(/aether_cf_auth=([a-f0-9]+)/);
  if (!match) return false;
  const expected = await computeAuthToken(env?.UUID || DEFAULT_CONFIG.uuid, adminPass);
  return match[1] === expected;
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);
  const cfg = await loadConfig(env);

  // 1. VLESS over WebSocket Proxy (any WS upgrade request on configured path or root)
  const upgrade = request.headers.get('Upgrade');
  if (upgrade && upgrade.toLowerCase() === 'websocket') {
    return handleVlessWebSocket(request, cfg);
  }

  // 2. Private DNS-over-HTTPS (DoH) Proxy
  if (url.pathname === '/dns-query') {
    const targetUrl = `${cfg.dohUpstream || DEFAULT_CONFIG.dohUpstream}${url.search}`;
    return fetch(targetUrl, {
      method: request.method,
      headers: {
        'Content-Type': request.headers.get('Content-Type') || 'application/dns-message',
        Accept: 'application/dns-json, application/dns-message',
      },
      body: request.method === 'POST' ? await request.arrayBuffer() : undefined,
    });
  }

  // 3. Multi-Format Serverless Subscription (/sub)
  if (url.pathname === '/sub') {
    if (cfg.subToken && url.searchParams.get('token') !== cfg.subToken) {
      return new Response('Unauthorized subscription token', { status: 401 });
    }
    const fmt = detectClientFormat(request.headers.get('User-Agent') || '', url.searchParams.get('format') || 'auto');
    const rendered = renderServerlessSub(cfg, url.hostname, fmt);
    return new Response(rendered.content, {
      status: 200,
      headers: {
        'Content-Type': rendered.contentType,
        'Profile-Title': 'base64:' + btoa('Aether Serverless Hub'),
        'Profile-Update-Interval': '6',
        'Cache-Control': 'no-cache, no-store, must-revalidate',
      },
    });
  }

  // 4. Admin Auth & Settings API
  if (url.pathname === '/api/login' && request.method === 'POST') {
    const body = await request.json().catch(() => ({}));
    const adminPass = env?.ADMIN_PASS || '';
    if (adminPass && body.password !== adminPass) {
      return Response.json({ success: false, error: 'رمز عبور نادرست است' }, { status: 401 });
    }
    const token = await computeAuthToken(env?.UUID || DEFAULT_CONFIG.uuid, adminPass);
    return Response.json(
      { success: true },
      {
        headers: {
          'Set-Cookie': `aether_cf_auth=${token}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=86400`,
        },
      }
    );
  }

  if (url.pathname === '/api/settings') {
    const authed = await isAuthorized(request, env);
    if (!authed) {
      return Response.json({ auth_required: true, authenticated: false }, { status: 401 });
    }
    if (request.method === 'GET') {
      return Response.json({
        success: true,
        authenticated: true,
        has_kv: Boolean(env?.AETHER_KV),
        hostname: url.hostname,
        config: cfg,
      });
    }
    if (request.method === 'POST') {
      if (!env?.AETHER_KV) {
        return Response.json(
          { success: false, error: 'فضای AETHER_KV متصل نیست؛ از Environment Variables استفاده کنید.' },
          { status: 400 }
        );
      }
      const body = await request.json().catch(() => ({}));
      const nextCfg = {
        ...cfg,
        uuid: typeof body.uuid === 'string' && body.uuid.length >= 32 ? body.uuid.trim() : cfg.uuid,
        proxyIp: typeof body.proxyIp === 'string' ? body.proxyIp.trim() || cfg.proxyIp : cfg.proxyIp,
        cleanIps: sanitizeCleanIps(body.cleanIps),
        wsPath: typeof body.wsPath === 'string' && body.wsPath.startsWith('/') ? body.wsPath : cfg.wsPath,
        fragmentEnabled: body.fragmentEnabled !== undefined ? Boolean(body.fragmentEnabled) : cfg.fragmentEnabled,
        fragmentLength: typeof body.fragmentLength === 'string' ? body.fragmentLength : cfg.fragmentLength,
        fragmentInterval: typeof body.fragmentInterval === 'string' ? body.fragmentInterval : cfg.fragmentInterval,
        subToken: typeof body.subToken === 'string' ? body.subToken.trim() : cfg.subToken,
        dohUpstream: typeof body.dohUpstream === 'string' ? body.dohUpstream.trim() || cfg.dohUpstream : cfg.dohUpstream,
      };
      await env.AETHER_KV.put(KV_SETTINGS_KEY, JSON.stringify(nextCfg));
      return Response.json({ success: true, config: nextCfg });
    }
  }

  // 5. Serve static Admin Panel assets from `public/`
  return next();
}

async function handleVlessWebSocket(request, cfg) {
  const pair = new WebSocketPair();
  const [client, server] = Object.values(pair);
  server.accept();

  let remoteSocket = null;
  server.addEventListener('message', async (event) => {
    try {
      if (remoteSocket) {
        const writer = remoteSocket.writable.getWriter();
        await writer.write(new Uint8Array(event.data));
        writer.releaseLock();
        return;
      }

      const parsed = parseVlessHeader(event.data, cfg.uuid);
      if (!parsed.ok) {
        server.close(1008, parsed.reason);
        return;
      }

      try {
        remoteSocket = connect({ hostname: parsed.hostname, port: parsed.port });
      } catch {
        remoteSocket = connect({ hostname: cfg.proxyIp || 'cdn.cloudflare.com', port: parsed.port });
      }

      const writer = remoteSocket.writable.getWriter();
      if (parsed.payload.byteLength > 0) {
        await writer.write(new Uint8Array(parsed.payload));
      }
      writer.releaseLock();

      server.send(new Uint8Array([parsed.version, 0]));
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
