let currentCfg = null;

function notify(txt) {
  const m = document.getElementById('msg');
  m.textContent = txt;
  m.classList.remove('hidden');
  setTimeout(() => m.classList.add('hidden'), 2600);
}

function updateLinks() {
  if (!currentCfg) return;
  const origin = window.location.origin;
  const fmt = document.getElementById('fmt-select').value;
  const params = new URLSearchParams();
  if (fmt !== 'auto') params.set('format', fmt);
  if (currentCfg.subToken) params.set('token', currentCfg.subToken);
  const qs = params.toString() ? `?${params.toString()}` : '';
  document.getElementById('sub-url').value = `${origin}/sub${qs}`;
  document.getElementById('doh-url').value = `${origin}/dns-query`;
}

async function loadSettings() {
  const res = await fetch('/api/settings', { credentials: 'same-origin' });
  if (res.status === 401) {
    document.getElementById('auth-box').classList.remove('hidden');
    document.getElementById('panel-box').classList.add('hidden');
    return;
  }
  const data = await res.json();
  document.getElementById('auth-box').classList.add('hidden');
  document.getElementById('panel-box').classList.remove('hidden');
  document.getElementById('kv-badge').textContent = data.has_kv ? 'KV متصل ✓' : 'بدون KV (حالت Env)';

  currentCfg = data.config;
  document.getElementById('cfg-uuid').value = currentCfg.uuid || '';
  document.getElementById('cfg-proxyip').value = currentCfg.proxyIp || '';
  document.getElementById('cfg-wspath').value = currentCfg.wsPath || '/aether';
  document.getElementById('cfg-token').value = currentCfg.subToken || '';
  document.getElementById('cfg-cleanips').value = (currentCfg.cleanIps || []).join(', ');
  document.getElementById('cfg-doh').value = currentCfg.dohUpstream || '';
  document.getElementById('cfg-frag').checked = !!currentCfg.fragmentEnabled;
  document.getElementById('cfg-frag-len').value = currentCfg.fragmentLength || '10-20';
  document.getElementById('cfg-frag-int').value = currentCfg.fragmentInterval || '10-20';
  updateLinks();
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('btn-login').addEventListener('click', async () => {
    const password = document.getElementById('admin-pass').value;
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    if (res.ok) loadSettings();
    else notify('رمز عبور اشتباه است');
  });

  document.getElementById('fmt-select').addEventListener('change', updateLinks);
  document.getElementById('btn-copy-sub').addEventListener('click', async () => {
    const val = document.getElementById('sub-url').value;
    try { await navigator.clipboard.writeText(val); notify('لینک سابسکریپشن کپی شد!'); } catch { notify(val); }
  });

  document.getElementById('btn-save').addEventListener('click', async () => {
    const res = await fetch('/api/settings', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        uuid: document.getElementById('cfg-uuid').value,
        proxyIp: document.getElementById('cfg-proxyip').value,
        wsPath: document.getElementById('cfg-wspath').value,
        subToken: document.getElementById('cfg-token').value,
        cleanIps: document.getElementById('cfg-cleanips').value,
        dohUpstream: document.getElementById('cfg-doh').value,
        fragmentEnabled: document.getElementById('cfg-frag').checked,
        fragmentLength: document.getElementById('cfg-frag-len').value,
        fragmentInterval: document.getElementById('cfg-frag-int').value,
      }),
    });
    const out = await res.json();
    if (res.ok) {
      currentCfg = out.config;
      updateLinks();
      notify('تنظیمات در Cloudflare KV ذخیره شد!');
    } else {
      notify(out.error || 'خطا در ذخیره');
    }
  });

  loadSettings();
});
