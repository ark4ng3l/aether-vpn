// Aether VPN - Cloudflare Pages Serverless Subscription & Status Function
// Inspired by BPB-Worker-Panel architecture (https://github.com/bia-pain-bache/BPB-Worker-Panel)
// Place inside a Cloudflare Pages repo under `/functions/[[path]].js`

const DEFAULT_CLEAN_IPS = [
  '104.16.132.229',
  '104.17.150.1',
  '172.67.70.1',
  '188.114.96.1',
];

export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);

  const uuid = env?.UUID || 'd342d11e-d424-4583-b36e-524ab1f0afa4';
  const subToken = env?.SUB_TOKEN || '';
  const cleanIp = url.searchParams.get('ip') || env?.CLEAN_IP || DEFAULT_CLEAN_IPS[0];

  if (url.pathname === '/sub') {
    if (subToken && url.searchParams.get('token') !== subToken) {
      return new Response('Unauthorized subscription token', { status: 401 });
    }

    const host = url.hostname;
    const nodes = DEFAULT_CLEAN_IPS.map((ip, idx) => {
      const targetIp = idx === 0 ? cleanIp : ip;
      return `vless://${uuid}@${targetIp}:443?encryption=none&security=tls&sni=${host}&fp=chrome&type=ws&host=${host}&path=%2Faether#Aether-Pages-${idx + 1}`;
    });

    const encoded = btoa(nodes.join('\n'));
    return new Response(encoded, {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Profile-Title': 'base64:' + btoa('Aether Serverless Hub'),
        'Profile-Update-Interval': '6',
      },
    });
  }

  return new Response(
    JSON.stringify({
      app: 'Aether VPN Cloudflare Pages Hub',
      status: 'online',
      sub_endpoint: `${url.origin}/sub`,
      note: 'Set UUID, CLEAN_IP, and optional SUB_TOKEN in Cloudflare Pages Environment Variables.',
    }, null, 2),
    {
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8' },
    }
  );
}
