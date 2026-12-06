/* Aether VPN Frontend Controller - Strict CSP (No inline handlers, safe DOM rendering) */

const state = {
  status: null,
  nodes: [],
  toolkitCode: "",
  toastTimer: null,
};

function showToast(msg, isError = false) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.remove("hidden", "err");
  if (isError) el.classList.add("err");
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => el.classList.add("hidden"), 2800);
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
    // Fall through to legacy textarea copy for LAN HTTP contexts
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
  if (tabKey === "custom") loadCustomPanel();
  if (tabKey === "toolkit") loadToolkit();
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

    // Populate LAN interfaces selector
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

    // Populate settings inputs
    const s = status.settings || {};
    document.getElementById("set-noise").checked = !!s.noise_enabled;
    document.getElementById("set-fragment").checked = !!s.fragment_enabled;
    document.getElementById("set-frag-len").value = s.fragment_length || "10-20";
    document.getElementById("set-frag-int").value = s.fragment_interval || "10-20";
    document.getElementById("set-cdn-ip").value = s.clean_cdn_ip || "";
    document.getElementById("set-lan-auth").checked = !!s.lan_auth_enabled;
    document.getElementById("set-sub-token-req").checked = !!s.sub_token_required;

    updateSubscriptionBanner();

    // Load persisted WARP if available
    const warpRes = await apiJson("/api/warp/current");
    if (warpRes.data) {
      renderWarpData(warpRes.data);
    }
  } catch (err) {
    showToast(err.message || "خطا در بارگذاری وضعیت", true);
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
    empty.className = "stat-label";
    empty.style.textAlign = "center";
    empty.style.padding = "24px";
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
      lat.className = `badge mono ${item.latency < 250 ? "badge-ok" : "badge-warn"}`;
      lat.textContent = `${item.latency} ms`;
      left.appendChild(lat);
    } else if (item.alive === false) {
      const dead = document.createElement("span");
      dead.className = "badge badge-err";
      dead.textContent = "Dead";
      left.appendChild(dead);
    }

    const actions = document.createElement("div");
    actions.className = "row";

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
  btnRefresh.disabled = true;
  btnProbe.disabled = true;
  box.textContent = "";
  const msg = document.createElement("div");
  msg.className = "stat-label";
  msg.style.textAlign = "center";
  msg.style.padding = "24px";
  msg.textContent = probe ? "⏳ در حال تست پینگ واقعی سرورها روی اینترنت شما..." : "⏳ در حال دریافت سرورها...";
  box.appendChild(msg);

  try {
    const res = await apiJson(`/api/subs/nodes?refresh=${refresh}&probe=${probe}&limit=100`);
    state.nodes = res.nodes || [];
    document.getElementById("stat-configs").textContent =
      res.alive_count > 0 ? `${res.alive_count} سالم / ${res.total}` : `${res.total} کش‌شده`;
    renderNodesList();
    if (probe) showToast(`تست پینگ کامل شد: ${res.alive_count} سرور سالم!`);
  } catch (err) {
    showToast(err.message, true);
  } finally {
    btnRefresh.disabled = false;
    btnProbe.disabled = false;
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
  wait.className = "stat-label";
  wait.style.textAlign = "center";
  wait.style.padding = "24px";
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
      none.className = "stat-label";
      none.style.textAlign = "center";
      none.style.padding = "24px";
      none.textContent = "هیچ آی‌پی بدون فیلتری در این رنج پاسخ نداد. دوباره اسکن کنید.";
      box.appendChild(none);
      return;
    }

    items.forEach((item) => {
      const row = document.createElement("div");
      row.className = "list-item";

      const left = document.createElement("div");
      left.className = "list-item-main";

      const ep = document.createElement("span");
      ep.className = "mono";
      ep.style.color = "var(--emerald)";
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
      card.className = "list-item";
      card.style.flexDirection = "column";
      card.style.alignItems = "stretch";

      const header = document.createElement("div");
      header.className = "row";
      header.style.justifyContent = "space-between";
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
      actions.className = "row";
      actions.style.marginTop = "6px";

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

  document.getElementById("btn-gen-warp").addEventListener("click", generateWarp);
  document.getElementById("btn-apply-ep").addEventListener("click", applyWarpEndpoint);
  document.getElementById("btn-copy-warp").addEventListener("click", () =>
    copyText(document.getElementById("warp-uri-input").value, "لینک WARP کپی شد!")
  );

  document.getElementById("btn-refresh-nodes").addEventListener("click", () => loadNodes(true, false));
  document.getElementById("btn-probe-nodes").addEventListener("click", () => loadNodes(false, true));
  document.getElementById("node-search").addEventListener("input", renderNodesList);
  document.getElementById("node-proto-filter").addEventListener("change", renderNodesList);
  document.getElementById("node-alive-only").addEventListener("change", renderNodesList);

  document.getElementById("btn-scan-warp").addEventListener("click", () => runScanner("warp"));
  document.getElementById("btn-scan-cdn").addEventListener("click", () => runScanner("cdn"));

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
          noise_enabled: document.getElementById("set-noise").checked,
          fragment_enabled: document.getElementById("set-fragment").checked,
          fragment_length: document.getElementById("set-frag-len").value,
          fragment_interval: document.getElementById("set-frag-int").value,
          clean_cdn_ip: document.getElementById("set-cdn-ip").value,
        }),
      });
      await init();
      showToast("تنظیمات ضد‌فیلتر ذخیره شد!");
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
