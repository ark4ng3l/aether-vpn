/* Aether VPN v3.0 Frontend Controller - Strict CSP, Live Tunnel Control, Batch 204 & Emergency */

const state = {
  status: null,
  nodes: [],
  toolkitCode: "",
  chainJson: "",
  toastTimer: null,
  pollTimer: null,
};

function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden", "err");
  if (isError) el.classList.add("err");
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => el.classList.add("hidden"), 3000);
}

async function copyText(text, successMsg = "در کلیپ‌بورد کپی شد!") {
  if (!text) return;
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      showToast(successMsg);
      return;
    }
  } catch {
    // Fallback for plain HTTP LAN URLs
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.focus();
  ta.select();
  try {
    document.execCommand("copy");
    showToast(successMsg);
  } catch {
    showToast("امکان کپی خودکار نبود؛ متن را دستی انتخاب کنید", true);
  } finally {
    document.body.removeChild(ta);
  }
}

async function apiJson(url, options = {}) {
  const res = await fetch(url, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  if (res.status === 401) {
    showLockScreen(true);
    throw new Error("نیاز به ورود با پین امنیتی");
  }
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.detail || data.error || "خطای سرور");
  }
  return data;
}

function showLockScreen(locked) {
  document.getElementById("lock-screen").classList.toggle("hidden", !locked);
  document.getElementById("main-app").classList.toggle("hidden", locked);
}

function switchTab(tabKey) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabKey);
  });
  document.querySelectorAll(".tab-section").forEach((sec) => {
    sec.classList.toggle("hidden", sec.id !== `tab-${tabKey}`);
  });
  if (tabKey === "nodes" && state.nodes.length === 0) loadNodes(false, false);
  if (tabKey === "emergency") loadEmergency();
  if (tabKey === "custom") loadCustomPanel();
  if (tabKey === "toolkit") loadToolkit();
}

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function renderTunnelUI(tunnel) {
  if (!tunnel) return;
  const hero = document.getElementById("tunnel-hero");
  const badge = document.getElementById("tunnel-state-badge");
  const label = document.getElementById("tunnel-active-label");
  const btnStop = document.getElementById("btn-disconnect");
  const chkSys = document.getElementById("chk-sys-proxy");

  hero.classList.toggle("active", !!tunnel.running);
  btnStop.classList.toggle("hidden", !tunnel.running);
  chkSys.checked = !!tunnel.system_proxy_enabled;

  if (tunnel.running && tunnel.active) {
    badge.className = "badge badge-ok";
    badge.textContent = `متصل (${tunnel.uptime_sec}s)`;
    const chainTag = tunnel.active.chain_warp ? " + زنجیره WARP" : "";
    label.textContent = `فعال: ${tunnel.active.label}${chainTag} | پروکسی لوکال: 127.0.0.1:${tunnel.proxy_port}`;
  } else {
    badge.className = "badge badge-err";
    badge.textContent = "خاموش";
    const coreNote = tunnel.cores && tunnel.cores.xray ? "هسته Xray آماده" : "هسته Xray یافت نشد";
    label.textContent = `پورت پروکسی محلی: 127.0.0.1:${tunnel.proxy_port} (${coreNote})`;
  }

  const st = tunnel.stats || {};
  document.getElementById("stat-speed-down").textContent = `↓ ${st.down_kbps || 0} KB/s`;
  document.getElementById("stat-speed-up").textContent = `↑ ${st.up_kbps || 0} KB/s`;
  document.getElementById("stat-traffic-total").textContent = `مصرف: ↓${formatBytes(st.downlink)} / ↑${formatBytes(st.uplink)}`;

  if (Array.isArray(tunnel.logs) && tunnel.logs.length > 0) {
    const logEl = document.getElementById("tunnel-logs");
    logEl.textContent = tunnel.logs.join("\n");
    logEl.scrollTop = logEl.scrollHeight;
  }

  const coreLbl = document.getElementById("detected-core-label");
  if (coreLbl && tunnel.cores) {
    coreLbl.textContent = tunnel.cores.xray
      ? `هسته شناسایی‌شده: ${tunnel.cores.xray}`
      : "هسته xray.exe یافت نشد؛ مسیر دستی را وارد کنید.";
  }
}

async function pollTunnelStats() {
  if (!state.status || (state.status.auth_required && !state.status.is_authenticated)) return;
  try {
    const res = await apiJson("/api/tunnel/status?stats=1");
    if (res.tunnel) renderTunnelUI(res.tunnel);
  } catch {
    // Ignore transient poll errors
  }
}

function updateSubscriptionBanner() {
  if (!state.status) return;
  const ip = document.getElementById("lan-ip-select").value || state.status.lan_ip;
  const fmt = document.getElementById("sub-format-select").value;
  const settings = state.status.settings || {};
  const params = new URLSearchParams();
  if (fmt && fmt !== "auto") params.set("format", fmt);
  if (settings.sub_token_required && state.status.sub_token) {
    params.set("token", state.status.sub_token);
  }
  const qs = params.toString() ? `?${params.toString()}` : "";
  const fullUrl = `http://${ip}:${state.status.port}/api/sub${qs}`;
  document.getElementById("phone-sub-url").value = fullUrl;
  document.getElementById("sub-qr-img").src = `/api/qr?text=${encodeURIComponent(fullUrl)}`;
}

function renderWarpData(d) {
  if (!d) return;
  document.getElementById("warp-uri-input").value = d.uri || "";
  document.getElementById("warp-endpoint-badge").textContent = `Endpoint: ${d.endpoint}`;
  document.getElementById("warp-ip-badge").textContent = `IP: ${d.v4}`;
  document.getElementById("warp-reserved-badge").textContent = `Reserved: [${(d.reserved || [0, 0, 0]).join(",")}]`;
  document.getElementById("warp-noise-badge").textContent = d.noise_enabled ? "Noise: فعال" : "Noise: خاموش";
  document.getElementById("stat-warp").textContent = "آماده و متصل";

  const qrBox = document.getElementById("warp-qr-box");
  qrBox.textContent = "";
  const img = document.createElement("img");
  img.src = `/api/qr?text=${encodeURIComponent(d.uri)}`;
  img.alt = "WARP QR";
  qrBox.appendChild(img);
}

async function init() {
  try {
    const status = await fetch("/api/status", { credentials: "same-origin" }).then((r) => r.json());
    state.status = status;
    if (status.auth_required && !status.is_authenticated) {
      showLockScreen(true);
      return;
    }
    showLockScreen(false);
    document.getElementById("btn-logout").classList.toggle("hidden", !status.has_pin);
    document.getElementById("stat-ip").textContent = status.lan_ip;
    document.getElementById("stat-configs").textContent =
      status.alive_configs_count > 0
        ? `${status.alive_configs_count} سالم / ${status.cached_configs_count}`
        : `${status.cached_configs_count} کش‌شده`;

    renderTunnelUI(status.tunnel);

    const ipSelect = document.getElementById("lan-ip-select");
    ipSelect.textContent = "";
    const interfaces = status.interfaces || [];
    if (interfaces.length === 0) {
      const opt = document.createElement("option");
      opt.value = status.lan_ip;
      opt.textContent = status.lan_ip;
      ipSelect.appendChild(opt);
    } else {
      interfaces.forEach((iface) => {
        const opt = document.createElement("option");
        opt.value = iface.ip;
        const tag = iface.is_virtual ? " (مجازی/VPN)" : iface.kind === "wifi" ? " (Wi-Fi پیشنهادی)" : ` (${iface.kind})`;
        opt.textContent = `${iface.ip} — ${iface.name}${tag}`;
        if (iface.ip === status.lan_ip) opt.selected = true;
        ipSelect.appendChild(opt);
      });
    }

    const s = status.settings || {};
    document.getElementById("set-core-path").value = s.core_path || "";
    document.getElementById("set-auto-failover").checked = !!s.auto_failover;
    document.getElementById("set-auto-heal").checked = !!s.auto_heal_enabled;
    document.getElementById("set-noise").checked = !!s.noise_enabled;
    document.getElementById("set-fragment").checked = !!s.fragment_enabled;
    document.getElementById("set-frag-len").value = s.fragment_length || "10-20";
    document.getElementById("set-frag-int").value = s.fragment_interval || "10-20";
    document.getElementById("set-cdn-ip").value = s.clean_cdn_ip || "";
    document.getElementById("set-lan-auth").checked = !!s.lan_auth_enabled;
    document.getElementById("set-sub-token-req").checked = !!s.sub_token_required;
    document.getElementById("chk-chain-warp").checked = !!s.chain_warp_enabled;

    updateSubscriptionBanner();

    const warpRes = await apiJson("/api/warp/current");
    if (warpRes.data) renderWarpData(warpRes.data);

    clearInterval(state.pollTimer);
    state.pollTimer = setInterval(pollTunnelStats, 3000);
  } catch (err) {
    showToast(err.message || "خطا در بارگذاری وضعیت", true);
  }
}

async function connectTunnel(target, uri = null) {
  const chain = document.getElementById("chk-chain-warp").checked;
  try {
    showToast("در حال راه‌اندازی هسته Xray...");
    const res = await apiJson("/api/tunnel/connect", {
      method: "POST",
      body: JSON.stringify({ target, uri, chain_warp: chain }),
    });
    renderTunnelUI(res.tunnel);
    showToast("تونل با موفقیت متصل شد!");
  } catch (err) {
    showToast(err.message, true);
  }
}

async function generateWarp() {
  const btn = document.getElementById("btn-gen-warp");
  btn.disabled = true;
  btn.textContent = "⏳ در حال ساخت کلید و ثبت...";
  try {
    const res = await apiJson("/api/warp/generate", { method: "POST" });
    if (res.success && res.data) {
      renderWarpData(res.data);
      updateSubscriptionBanner();
      showToast(res.cached ? "از اکانت ذخیره شده استفاده شد" : "اکانت جدید WARP ساخته و ذخیره شد!");
    } else {
      showToast(res.error || "خطا در ساخت اکانت WARP", true);
    }
  } catch (err) {
    showToast(err.message, true);
  } finally {
    btn.disabled = false;
    btn.textContent = "✨ ساخت اکانت جدید WARP";
  }
}

async function applyWarpEndpoint() {
  const ep = document.getElementById("warp-manual-ep").value.trim();
  if (!ep) return showToast("اندپوینت را وارد کنید", true);
  try {
    const res = await apiJson("/api/warp/endpoint", {
      method: "POST",
      body: JSON.stringify({ endpoint: ep }),
    });
    renderWarpData(res.data);
    showToast(`اندپوینت WARP به ${ep} تغییر یافت!`);
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderNodesList() {
  const box = document.getElementById("nodes-list");
  const query = document.getElementById("node-search").value.trim().toLowerCase();
  const proto = document.getElementById("node-proto-filter").value;
  const aliveOnly = document.getElementById("node-alive-only").checked;

  const filtered = state.nodes.filter((n) => {
    if (proto !== "all" && n.protocol !== proto) return false;
    if (aliveOnly && n.alive !== true) return false;
    if (query) {
      const hay = `${n.remark} ${n.host} ${n.protocol} ${n.type_badge}`.toLowerCase();
      if (!hay.includes(query)) return false;
    }
    return true;
  });

  box.textContent = "";
  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "stat-label empty-msg";
    empty.textContent = "سروری با این فیلتر یافت نشد.";
    box.appendChild(empty);
    return;
  }

  filtered.forEach((item, idx) => {
    const row = document.createElement("div");
    row.className = "list-item";

    const left = document.createElement("div");
    left.className = "list-item-main";

    const num = document.createElement("span");
    num.className = "badge";
    num.textContent = String(idx + 1);

    const name = document.createElement("span");
    name.className = "truncate";
    name.style.fontWeight = "600";
    name.textContent = item.remark || "Node";

    const badge = document.createElement("span");
    badge.className = "badge badge-sky";
    badge.textContent = item.type_badge || item.protocol;

    left.appendChild(num);
    left.appendChild(name);
    left.appendChild(badge);

    if (item.alive === true && item.latency !== null) {
      const lat = document.createElement("span");
      lat.className = `badge mono ${item.latency < 550 ? "badge-ok" : "badge-warn"}`;
      const methodTag = item.probe_method === "xray-204" ? " (204)" : "";
      lat.textContent = `${item.latency} ms${methodTag}`;
      left.appendChild(lat);
    } else if (item.alive === false) {
      const dead = document.createElement("span");
      dead.className = "badge badge-err";
      dead.textContent = "Dead";
      left.appendChild(dead);
    }

    const actions = document.createElement("div");
    actions.className = "row";

    if (["vless", "vmess", "trojan", "ss", "wireguard"].includes(item.protocol)) {
      const connBtn = document.createElement("button");
      connBtn.className = "btn btn-connect btn-sm";
      connBtn.textContent = "اتصال";
      connBtn.addEventListener("click", () => connectTunnel("node", item.uri));
      actions.appendChild(connBtn);
    }

    const copyBtn = document.createElement("button");
    copyBtn.className = "btn btn-secondary btn-sm";
    copyBtn.textContent = "کپی";
    copyBtn.addEventListener("click", () => copyText(item.uri, "لینک سرور کپی شد!"));

    actions.appendChild(copyBtn);
    row.appendChild(left);
    row.appendChild(actions);
    box.appendChild(row);
  });
}

async function loadNodes(refresh = false, probe = false) {
  const box = document.getElementById("nodes-list");
  const btnRefresh = document.getElementById("btn-refresh-nodes");
  const btnProbe = document.getElementById("btn-probe-nodes");
  const btn204 = document.getElementById("btn-probe-204");
  btnRefresh.disabled = true;
  btnProbe.disabled = true;
  btn204.disabled = true;

  box.textContent = "";
  const msg = document.createElement("div");
  msg.className = "stat-label empty-msg";
  msg.textContent = probe ? "⏳ در حال تست سریع TCP/TLS سرورها..." : "⏳ در حال دریافت سرورها...";
  box.appendChild(msg);

  try {
    const res = await apiJson(`/api/subs/nodes?refresh=${refresh}&probe=${probe}&limit=100`);
    state.nodes = res.nodes || [];
    document.getElementById("stat-configs").textContent =
      res.alive_count > 0 ? `${res.alive_count} سالم / ${res.total}` : `${res.total} کش‌شده`;
    renderNodesList();
    if (probe) showToast(`تست کامل شد: ${res.alive_count} سرور سالم!`);
  } catch (err) {
    showToast(err.message, true);
  } finally {
    btnRefresh.disabled = false;
    btnProbe.disabled = false;
    btn204.disabled = false;
  }
}

async function probeNodes204() {
  const box = document.getElementById("nodes-list");
  const btn204 = document.getElementById("btn-probe-204");
  btn204.disabled = true;
  box.textContent = "";
  const msg = document.createElement("div");
  msg.className = "stat-label empty-msg";
  msg.textContent = "⏳ در حال اجرای تست واقعی HTTP 204 از داخل هسته Xray روی ۲۰ نود اول...";
  box.appendChild(msg);

  try {
    const res = await apiJson("/api/subs/probe204", {
      method: "POST",
      body: JSON.stringify({ limit: 20 }),
    });
    state.nodes = res.nodes || [];
    document.getElementById("stat-configs").textContent = `${res.alive_count} سالم / ${res.total}`;
    renderNodesList();
    showToast(`تست واقعی 204 انجام شد: ${res.alive_count} سرور واقعاً متصل شدند!`);
  } catch (err) {
    showToast(err.message, true);
  } finally {
    btn204.disabled = false;
  }
}

async function runScanner(mode) {
  const box = document.getElementById("scanner-results");
  const btnWarp = document.getElementById("btn-scan-warp");
  const btnCdn = document.getElementById("btn-scan-cdn");
  btnWarp.disabled = true;
  btnCdn.disabled = true;

  box.textContent = "";
  const wait = document.createElement("div");
  wait.className = "stat-label empty-msg";
  wait.textContent =
    mode === "warp"
      ? "⏳ در حال ارسال پکت واقعی WireGuard Handshake به رنج‌های WARP..."
      : "⏳ در حال تست واقعی TLS و /cdn-cgi/trace روی آی‌پی‌های کلودفلر...";
  box.appendChild(wait);

  try {
    const res = await apiJson(`/api/scan?mode=${mode}`);
    box.textContent = "";
    const items = res.results || [];
    if (items.length === 0) {
      const none = document.createElement("div");
      none.className = "stat-label empty-msg";
      none.textContent = "هیچ آی‌پی بدون فیلتری پاسخ نداد. دوباره اسکن کنید.";
      box.appendChild(none);
      return;
    }

    items.forEach((item) => {
      const row = document.createElement("div");
      row.className = "list-item";

      const left = document.createElement("div");
      left.className = "list-item-main";

      const ep = document.createElement("span");
      ep.className = "mono val-emerald";
      ep.style.fontWeight = "700";
      ep.textContent = item.endpoint;

      const kind = document.createElement("span");
      kind.className = "badge badge-sky";
      kind.textContent = `${item.type} • ${item.colo}`;

      const lat = document.createElement("span");
      lat.className = `badge mono ${item.latency < 260 ? "badge-ok" : "badge-warn"}`;
      lat.textContent = `${item.latency} ms`;

      left.appendChild(ep);
      left.appendChild(kind);
      left.appendChild(lat);

      const right = document.createElement("div");
      right.className = "row";

      const useBtn = document.createElement("button");
      useBtn.className = "btn btn-primary btn-sm";
      useBtn.textContent = mode === "warp" ? "اعمال روی WARP" : "تنظیم به‌عنوان CDN پیش‌فرض";
      useBtn.addEventListener("click", async () => {
        try {
          if (mode === "warp") {
            const r = await apiJson("/api/warp/endpoint", {
              method: "POST",
              body: JSON.stringify({ endpoint: item.endpoint }),
            });
            renderWarpData(r.data);
            showToast(`اندپوینت WARP روی ${item.endpoint} ست شد!`);
          } else {
            await apiJson("/api/settings", {
              method: "POST",
              body: JSON.stringify({ clean_cdn_ip: item.ip }),
            });
            document.getElementById("set-cdn-ip").value = item.ip;
            showToast(`آی‌پی تمیز CDN روی ${item.ip} ذخیره شد!`);
          }
        } catch (err) {
          showToast(err.message, true);
        }
      });

      const copyBtn = document.createElement("button");
      copyBtn.className = "btn btn-secondary btn-sm";
      copyBtn.textContent = "کپی";
      copyBtn.addEventListener("click", () => copyText(mode === "warp" ? item.endpoint : item.ip));

      right.appendChild(useBtn);
      right.appendChild(copyBtn);
      row.appendChild(left);
      row.appendChild(right);
      box.appendChild(row);
    });
    showToast(`${items.length} آی‌پی واقعی و سالم پیدا شد!`);
  } catch (err) {
    showToast(err.message, true);
  } finally {
    btnWarp.disabled = false;
    btnCdn.disabled = false;
  }
}

async function loadEmergency() {
  try {
    const res = await apiJson("/api/emergency/configs");
    document.getElementById("em-dnstt-out").textContent = `${res.dnstt.command}\n\n# Local SOCKS: ${res.dnstt.local_socks}\n# ${res.dnstt.notes}`;
    document.getElementById("em-usque-out").textContent = `${res.usque.register_cmd}\n${res.usque.connect_cmd}\n\n# Local SOCKS: ${res.usque.local_socks}`;
    state.chainJson = res.chain.config_json || "";
    document.getElementById("em-chain-out").textContent = res.chain.ready ? res.chain.config_json : res.chain.error;
  } catch (err) {
    showToast(err.message, true);
  }
}

async function loadCustomPanel() {
  try {
    const [srcRes, nodeRes] = await Promise.all([
      apiJson("/api/subs/sources"),
      apiJson("/api/custom-nodes"),
    ]);

    const srcBox = document.getElementById("sub-sources-list");
    srcBox.textContent = "";
    (srcRes.sources || []).forEach((src) => {
      const row = document.createElement("div");
      row.className = "list-item";

      const left = document.createElement("div");
      left.className = "list-item-main";
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = !!src.enabled;
      chk.addEventListener("change", async () => {
        await apiJson(`/api/subs/sources/${src.id}/toggle?enabled=${chk.checked}`, { method: "POST" });
        showToast("وضعیت منبع به‌روزرسانی شد");
      });
      const label = document.createElement("span");
      label.className = "truncate";
      label.textContent = src.name;
      left.appendChild(chk);
      left.appendChild(label);

      row.appendChild(left);
      if (!src.is_builtin) {
        const del = document.createElement("button");
        del.className = "btn btn-danger btn-sm";
        del.textContent = "حذف";
        del.addEventListener("click", async () => {
          await apiJson(`/api/subs/sources/${src.id}`, { method: "DELETE" });
          loadCustomPanel();
        });
        row.appendChild(del);
      }
      srcBox.appendChild(row);
    });

    const nodeBox = document.getElementById("custom-nodes-list");
    nodeBox.textContent = "";
    (nodeRes.nodes || []).forEach((n) => {
      const row = document.createElement("div");
      row.className = "list-item";

      const left = document.createElement("div");
      left.className = "list-item-main";
      const badge = document.createElement("span");
      badge.className = "badge badge-sky";
      badge.textContent = n.protocol.toUpperCase();
      const name = document.createElement("span");
      name.className = "truncate";
      name.textContent = n.remark;
      left.appendChild(badge);
      left.appendChild(name);

      const del = document.createElement("button");
      del.className = "btn btn-danger btn-sm";
      del.textContent = "حذف";
      del.addEventListener("click", async () => {
        await apiJson(`/api/custom-nodes/${n.id}`, { method: "DELETE" });
        loadCustomPanel();
      });

      row.appendChild(left);
      row.appendChild(del);
      nodeBox.appendChild(row);
    });
  } catch (err) {
    showToast(err.message, true);
  }
}

async function loadToolkit() {
  const grid = document.getElementById("toolkit-grid");
  if (grid.childElementCount > 0) return;
  try {
    const res = await apiJson("/api/toolkit");
    (res.items || []).forEach((item) => {
      const card = document.createElement("div");
      card.className = "list-item col-stack";

      const header = document.createElement("div");
      header.className = "row space-between";
      const title = document.createElement("strong");
      title.textContent = item.title;
      const badge = document.createElement("span");
      badge.className = "badge badge-sky";
      badge.textContent = item.badge;
      header.appendChild(title);
      header.appendChild(badge);

      const desc = document.createElement("p");
      desc.className = "panel-desc";
      desc.textContent = item.desc;

      const actions = document.createElement("div");
      actions.className = "row mt-2";

      const viewBtn = document.createElement("button");
      viewBtn.className = "btn btn-secondary btn-sm";
      viewBtn.textContent = "👁️ مشاهده و کپی کد";
      viewBtn.addEventListener("click", async () => {
        const c = await apiJson(`/api/toolkit/${item.key}/content`);
        state.toolkitCode = c.content;
        document.getElementById("toolkit-preview-title").textContent = c.filename;
        document.getElementById("toolkit-preview-code").textContent = c.content;
        document.getElementById("toolkit-preview-box").classList.remove("hidden");
      });

      const dl = document.createElement("a");
      dl.href = `/api/toolkit/${item.key}/download`;
      dl.className = "btn btn-primary btn-sm";
      dl.textContent = `📥 دانلود ${item.filename}`;

      actions.appendChild(viewBtn);
      actions.appendChild(dl);
      card.appendChild(header);
      card.appendChild(desc);
      card.appendChild(actions);
      grid.appendChild(card);
    });
  } catch (err) {
    showToast(err.message, true);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.getElementById("btn-login").addEventListener("click", async () => {
    const pin = document.getElementById("login-pin").value;
    try {
      await apiJson("/api/auth/login", { method: "POST", body: JSON.stringify({ pin }) });
      document.getElementById("login-pin").value = "";
      init();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("btn-logout").addEventListener("click", async () => {
    await apiJson("/api/auth/logout", { method: "POST" });
    showLockScreen(true);
  });

  // Tunnel controls
  document.getElementById("btn-connect-best").addEventListener("click", () => connectTunnel("best"));
  document.getElementById("btn-connect-warp").addEventListener("click", () => connectTunnel("warp"));
  document.getElementById("btn-disconnect").addEventListener("click", async () => {
    const res = await apiJson("/api/tunnel/disconnect", { method: "POST" });
    renderTunnelUI(res.tunnel);
    showToast("تونل قطع شد");
  });

  document.getElementById("chk-sys-proxy").addEventListener("change", async (e) => {
    try {
      await apiJson("/api/tunnel/system-proxy", {
        method: "POST",
        body: JSON.stringify({ enabled: e.target.checked }),
      });
      showToast(e.target.checked ? "پروکسی سیستم ویندوز فعال شد" : "پروکسی سیستم ویندوز خاموش شد");
    } catch (err) {
      e.target.checked = !e.target.checked;
      showToast(err.message, true);
    }
  });

  document.getElementById("chk-chain-warp").addEventListener("change", async (e) => {
    await apiJson("/api/settings", { method: "POST", body: JSON.stringify({ chain_warp_enabled: e.target.checked }) });
    showToast(e.target.checked ? "حالت زنجیره WARP فعال شد" : "حالت زنجیره خاموش شد");
  });

  document.getElementById("btn-test-204").addEventListener("click", async () => {
    const res = await apiJson("/api/tunnel/test204");
    if (res.success) showToast(`پاسخ 204 از داخل تونل: ${res.latency_ms} ms`);
    else showToast(res.error || "تست 204 ناموفق", true);
  });

  // WARP controls
  document.getElementById("btn-gen-warp").addEventListener("click", generateWarp);
  document.getElementById("btn-apply-ep").addEventListener("click", applyWarpEndpoint);
  document.getElementById("btn-copy-warp").addEventListener("click", () =>
    copyText(document.getElementById("warp-uri-input").value, "لینک WARP کپی شد!")
  );

  // Nodes & probing
  document.getElementById("btn-refresh-nodes").addEventListener("click", () => loadNodes(true, false));
  document.getElementById("btn-probe-nodes").addEventListener("click", () => loadNodes(false, true));
  document.getElementById("btn-probe-204").addEventListener("click", probeNodes204);
  document.getElementById("node-search").addEventListener("input", renderNodesList);
  document.getElementById("node-proto-filter").addEventListener("change", renderNodesList);
  document.getElementById("node-alive-only").addEventListener("change", renderNodesList);

  // Scanner
  document.getElementById("btn-scan-warp").addEventListener("click", () => runScanner("warp"));
  document.getElementById("btn-scan-cdn").addEventListener("click", () => runScanner("cdn"));

  // Emergency
  document.getElementById("btn-load-emergency").addEventListener("click", loadEmergency);
  document.getElementById("btn-build-dnstt").addEventListener("click", async () => {
    const res = await apiJson("/api/emergency/build", {
      method: "POST",
      body: JSON.stringify({
        kind: "dnstt",
        domain: document.getElementById("em-dnstt-domain").value,
        pubkey: document.getElementById("em-dnstt-pub").value,
        resolver: document.getElementById("em-dnstt-res").value,
      }),
    });
    document.getElementById("em-dnstt-out").textContent = `${res.result.command}\n# SOCKS: ${res.result.local_socks}`;
  });
  document.getElementById("btn-build-usque").addEventListener("click", async () => {
    const res = await apiJson("/api/emergency/build", {
      method: "POST",
      body: JSON.stringify({ kind: "usque", endpoint: document.getElementById("em-usque-ep").value }),
    });
    document.getElementById("em-usque-out").textContent = `${res.result.register_cmd}\n${res.result.connect_cmd}`;
  });
  document.getElementById("btn-copy-chain").addEventListener("click", () =>
    copyText(state.chainJson, "کانفیگ زنجیره JSON کپی شد!")
  );

  // Custom subs & nodes
  document.getElementById("btn-add-sub").addEventListener("click", async () => {
    const name = document.getElementById("new-sub-name").value.trim();
    const url = document.getElementById("new-sub-url").value.trim();
    if (!name || !url) return showToast("نام و آدرس سابسکریپشن را وارد کنید", true);
    try {
      await apiJson("/api/subs/sources", { method: "POST", body: JSON.stringify({ name, url }) });
      document.getElementById("new-sub-name").value = "";
      document.getElementById("new-sub-url").value = "";
      loadCustomPanel();
      showToast("منبع جدید اضافه شد!");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("btn-add-node").addEventListener("click", async () => {
    const uri = document.getElementById("new-node-uri").value.trim();
    if (!uri) return showToast("لینک کانفیگ را وارد کنید", true);
    try {
      await apiJson("/api/custom-nodes", { method: "POST", body: JSON.stringify({ uri }) });
      document.getElementById("new-node-uri").value = "";
      loadCustomPanel();
      showToast("کانفیگ شخصی ذخیره شد!");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("btn-copy-toolkit").addEventListener("click", () =>
    copyText(state.toolkitCode, "کد اسکریپت کپی شد!")
  );

  document.getElementById("btn-save-dpi").addEventListener("click", async () => {
    try {
      await apiJson("/api/settings", {
        method: "POST",
        body: JSON.stringify({
          core_path: document.getElementById("set-core-path").value,
          auto_failover: document.getElementById("set-auto-failover").checked,
          auto_heal_enabled: document.getElementById("set-auto-heal").checked,
          noise_enabled: document.getElementById("set-noise").checked,
          fragment_enabled: document.getElementById("set-fragment").checked,
          fragment_length: document.getElementById("set-frag-len").value,
          fragment_interval: document.getElementById("set-frag-int").value,
          clean_cdn_ip: document.getElementById("set-cdn-ip").value,
        }),
      });
      await init();
      showToast("تنظیمات هسته و شبکه ذخیره شد!");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("btn-save-security").addEventListener("click", async () => {
    const pin = document.getElementById("set-new-pin").value.trim();
    const payload = {
      lan_auth_enabled: document.getElementById("set-lan-auth").checked,
      sub_token_required: document.getElementById("set-sub-token-req").checked,
    };
    if (pin) payload.pin = pin;
    try {
      await apiJson("/api/settings", { method: "POST", body: JSON.stringify(payload) });
      document.getElementById("set-new-pin").value = "";
      await init();
      showToast("تنظیمات امنیتی اعمال شد!");
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById("btn-rotate-token").addEventListener("click", async () => {
    await apiJson("/api/settings", { method: "POST", body: JSON.stringify({ rotate_sub_token: true }) });
    await init();
    showToast("توکن جدید سابسکریپشن تولید شد!");
  });

  document.getElementById("btn-clear-pin").addEventListener("click", async () => {
    await apiJson("/api/settings", { method: "POST", body: JSON.stringify({ clear_pin: true }) });
    await init();
    showToast("قفل پین حذف شد");
  });

  document.getElementById("lan-ip-select").addEventListener("change", async (e) => {
    await apiJson("/api/settings", {
      method: "POST",
      body: JSON.stringify({ preferred_lan_ip: e.target.value }),
    });
    document.getElementById("stat-ip").textContent = e.target.value;
    updateSubscriptionBanner();
  });

  document.getElementById("sub-format-select").addEventListener("change", updateSubscriptionBanner);
  document.getElementById("btn-copy-sub").addEventListener("click", () =>
    copyText(document.getElementById("phone-sub-url").value, "لینک سابسکریپشن کپی شد!")
  );

  init();
});
