/**
 * Aether VPN Serverless Core Helpers (Shared between Cloudflare Pages Functions & Node test suite)
 */

export const DEFAULT_CONFIG = {
  uuid: 'd342d11e-d424-4583-b36e-524ab1f0afa4',
  proxyIp: 'cdn.cloudflare.com',
  cleanIps: ['104.16.132.229', '104.17.150.1', '172.67.70.1', '188.114.96.1'],
  ports: [443, 2053, 2083, 2087, 2096, 8443],
  wsPath: '/aether',
  fragmentEnabled: true,
  fragmentLength: '10-20',
  fragmentInterval: '10-20',
  dohUpstream: 'https://cloudflare-dns.com/dns-query',
  subToken: '',
};

export function sanitizeCleanIps(input) {
  if (!input) return [...DEFAULT_CONFIG.cleanIps];
  const arr = Array.isArray(input) ? input : String(input).split(/[\s,;]+/);
  const cleaned = arr.map((s) => s.trim()).filter((s) => /^[a-zA-Z0-9.:-]+$/.test(s));
  return cleaned.length > 0 ? cleaned.slice(0, 20) : [...DEFAULT_CONFIG.cleanIps];
}

export function buildVlessUri(uuid, address, port, host, path, label) {
  const params = new URLSearchParams({
    encryption: 'none',
    security: 'tls',
    sni: host,
    fp: 'chrome',
    type: 'ws',
    host,
    path,
  });
  return `vless://${uuid}@${address}:${port}?${params.toString()}#${encodeURIComponent(label)}`;
}

export function detectClientFormat(userAgent = '', requested = 'auto') {
  const fmt = String(requested || 'auto').toLowerCase();
  if (['base64', 'raw', 'clash', 'singbox', 'xray'].includes(fmt)) return fmt;
  const ua = String(userAgent || '').toLowerCase();
  if (ua.includes('clash') || ua.includes('mihomo') || ua.includes('stash')) return 'clash';
  if (ua.includes('sing-box') || ua.includes('singbox') || ua.includes('hiddify') || ua.includes('sfa')) return 'singbox';
  return 'base64';
}

export function renderServerlessSub(cfg, hostname, format = 'base64') {
  const cleanIps = sanitizeCleanIps(cfg.cleanIps);
  const ports = Array.isArray(cfg.ports) && cfg.ports.length ? cfg.ports : [443];
  const uuid = cfg.uuid || DEFAULT_CONFIG.uuid;
  const wsPath = cfg.wsPath || '/aether';

  const entries = cleanIps.map((ip, idx) => {
    const port = ports[idx % ports.length];
    return { ip, port, label: `⚡ Aether-Edge-${idx + 1}` };
  });

  if (format === 'clash') {
    const proxyLines = entries.map((e) => [
      `  - name: "${e.label}"`,
      `    type: vless`,
      `    server: ${e.ip}`,
      `    port: ${e.port}`,
      `    uuid: ${uuid}`,
      `    udp: true`,
      `    tls: true`,
      `    network: ws`,
      `    servername: ${hostname}`,
      `    client-fingerprint: chrome`,
      `    ws-opts:`,
      `      path: ${wsPath}`,
      `      headers:`,
      `        Host: ${hostname}`,
    ].join('\n'));
    const names = entries.map((e) => `      - "${e.label}"`).join('\n');
    const yaml = [
      'mixed-port: 7890',
      'mode: rule',
      'proxies:',
      ...proxyLines,
      'proxy-groups:',
      '  - name: "🚀 Aether Select"',
      '    type: select',
      '    proxies:',
      '      - "⚡ Auto"',
      names,
      '  - name: "⚡ Auto"',
      '    type: url-test',
      '    url: https://www.gstatic.com/generate_204',
      '    interval: 300',
      '    proxies:',
      names,
      'rules:',
      '  - DOMAIN-SUFFIX,ir,DIRECT',
      '  - GEOIP,IR,DIRECT,no-resolve',
      '  - MATCH,"🚀 Aether Select"',
    ].join('\n');
    return { content: yaml, contentType: 'text/yaml; charset=utf-8' };
  }

  if (format === 'singbox') {
    const outbounds = entries.map((e, i) => ({
      type: 'vless',
      tag: `edge-${i + 1}`,
      server: e.ip,
      server_port: e.port,
      uuid,
      tls: { enabled: true, server_name: hostname, utls: { enabled: true, fingerprint: 'chrome' } },
      transport: { type: 'ws', path: wsPath, headers: { Host: hostname } },
    }));
    const tags = outbounds.map((o) => o.tag);
    const json = JSON.stringify({
      log: { level: 'warn' },
      outbounds: [
        { type: 'selector', tag: 'proxy', outbounds: ['auto', ...tags, 'direct'] },
        { type: 'urltest', tag: 'auto', outbounds: tags, url: 'https://www.gstatic.com/generate_204' },
        ...outbounds,
        { type: 'direct', tag: 'direct' },
      ],
      route: { rules: [{ domain_suffix: ['.ir'], outbound: 'direct' }], final: 'proxy' },
    }, null, 2);
    return { content: json, contentType: 'application/json; charset=utf-8' };
  }

  if (format === 'xray') {
    const first = entries[0];
    const xray = {
      log: { loglevel: 'warning' },
      inbounds: [{ tag: 'socks', port: 10808, listen: '127.0.0.1', protocol: 'socks', settings: { udp: true } }],
      outbounds: [
        {
          tag: 'proxy',
          protocol: 'vless',
          settings: { vnext: [{ address: first.ip, port: first.port, users: [{ id: uuid, encryption: 'none' }] }] },
          streamSettings: {
            network: 'ws',
            security: 'tls',
            tlsSettings: { serverName: hostname, fingerprint: 'chrome' },
            wsSettings: { path: wsPath, headers: { Host: hostname } },
            sockopt: cfg.fragmentEnabled ? { dialerProxy: 'fragment' } : undefined,
          },
        },
        ...(cfg.fragmentEnabled
          ? [{
              tag: 'fragment',
              protocol: 'freedom',
              settings: {
                domainStrategy: 'AsIs',
                fragment: {
                  packets: 'tlshello',
                  length: cfg.fragmentLength || '10-20',
                  interval: cfg.fragmentInterval || '10-20',
                },
              },
            }]
          : []),
        { tag: 'direct', protocol: 'freedom' },
      ],
    };
    return { content: JSON.stringify(xray, null, 2), contentType: 'application/json; charset=utf-8' };
  }

  const uris = entries.map((e) => buildVlessUri(uuid, e.ip, e.port, hostname, wsPath, e.label)).join('\n');
  if (format === 'raw') return { content: uris, contentType: 'text/plain; charset=utf-8' };
  const b64 = typeof btoa === 'function' ? btoa(unescape(encodeURIComponent(uris))) : Buffer.from(uris, 'utf-8').toString('base64');
  return { content: b64, contentType: 'text/plain; charset=utf-8' };
}

export function parseVlessHeader(buffer, expectedUuid) {
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < 24) {
    return { ok: false, reason: 'Invalid packet length' };
  }
  const view = new DataView(buffer);
  const version = view.getUint8(0);
  const uuidHex = Array.from(new Uint8Array(buffer.slice(1, 17)), (b) => b.toString(16).padStart(2, '0')).join('');
  const cleanExpected = expectedUuid.replace(/-/g, '').toLowerCase();
  if (uuidHex !== cleanExpected) {
    return { ok: false, reason: 'Unauthorized UUID' };
  }
  const optLen = view.getUint8(17);
  const cmdOffset = 18 + optLen;
  if (buffer.byteLength <= cmdOffset + 4) {
    return { ok: false, reason: 'Truncated address header' };
  }
  const cmd = view.getUint8(cmdOffset);
  if (cmd !== 1) return { ok: false, reason: 'Unsupported command' };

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
    for (let i = 0; i < 8; i++) parts.push(view.getUint16(offset + i * 2).toString(16));
    hostname = parts.join(':');
    offset += 16;
  } else {
    return { ok: false, reason: 'Unsupported address type' };
  }

  return { ok: true, version, hostname, port, payload: buffer.slice(offset) };
}
