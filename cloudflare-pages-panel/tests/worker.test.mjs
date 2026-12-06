import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_CONFIG,
  detectClientFormat,
  parseVlessHeader,
  renderServerlessSub,
  sanitizeCleanIps,
} from '../functions/_lib.js';

test('sanitizeCleanIps filters invalid tokens and preserves IPs', () => {
  const ips = sanitizeCleanIps('104.16.132.229, bad<ip>, 172.67.70.1');
  assert.deepEqual(ips, ['104.16.132.229', '172.67.70.1']);
});

test('renderServerlessSub generates valid Base64, Clash, Singbox, and Xray Fragment', () => {
  const cfg = { ...DEFAULT_CONFIG, cleanIps: ['104.16.132.229', '172.67.70.1'] };

  const b64 = renderServerlessSub(cfg, 'panel.example.pages.dev', 'base64');
  const decoded = Buffer.from(b64.content, 'base64').toString('utf-8');
  assert.match(decoded, /vless:\/\/d342d11e-d424-4583-b36e-524ab1f0afa4@104\.16\.132\.229:443/);

  const clash = renderServerlessSub(cfg, 'panel.example.pages.dev', 'clash');
  assert.match(clash.content, /type: vless/);
  assert.match(clash.content, /GEOIP,IR,DIRECT/);

  const sb = JSON.parse(renderServerlessSub(cfg, 'panel.example.pages.dev', 'singbox').content);
  assert.equal(sb.outbounds.some((o) => o.tag === 'edge-1'), true);

  const xr = JSON.parse(renderServerlessSub(cfg, 'panel.example.pages.dev', 'xray').content);
  assert.equal(xr.outbounds[1].settings.fragment.packets, 'tlshello');
});

test('detectClientFormat detects Clash, Sing-box, and defaults cleanly', () => {
  assert.equal(detectClientFormat('ClashMeta/2.8', 'auto'), 'clash');
  assert.equal(detectClientFormat('HiddifyNext/2.0', 'auto'), 'singbox');
  assert.equal(detectClientFormat('v2rayNG/1.8', 'auto'), 'base64');
});

test('parseVlessHeader validates UUID and parses domain + port', () => {
  const uuidBytes = Buffer.from(DEFAULT_CONFIG.uuid.replace(/-/g, ''), 'hex');
  const domain = Buffer.from('example.com', 'ascii');
  const pkt = Buffer.concat([
    Buffer.from([0]),
    uuidBytes,
    Buffer.from([0]), // optLen=0
    Buffer.from([1]), // cmd=TCP
    Buffer.from([0x01, 0xbb]), // port 443
    Buffer.from([2, domain.length]),
    domain,
    Buffer.from('HELLO'),
  ]);
  const ab = pkt.buffer.slice(pkt.byteOffset, pkt.byteOffset + pkt.byteLength);
  const res = parseVlessHeader(ab, DEFAULT_CONFIG.uuid);
  assert.equal(res.ok, true);
  assert.equal(res.hostname, 'example.com');
  assert.equal(res.port, 443);
  assert.equal(Buffer.from(res.payload).toString('ascii'), 'HELLO');

  // Wrong UUID must fail
  const badRes = parseVlessHeader(ab, '00000000-0000-0000-0000-000000000000');
  assert.equal(badRes.ok, false);
});
