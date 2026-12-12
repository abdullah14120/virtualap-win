const invoke = window.__TAURI__.core.invoke;

const I18N = {
  ar: {
    dir: "rtl",
    subtitle: "راوتر ويندوز الذكي",
    tab_dashboard: "لوحة التحكم",
    tab_devices: "الأجهزة والحماية",
    tab_logs: "سجل التشغيل",
    state_running: "يعمل الآن",
    state_stopped: "متوقف",
    state_busy: "جارٍ التنفيذ...",
    lbl_gateway: "البوابة (Gateway)",
    lbl_upstream_now: "مصدر الإنترنت النشط",
    lbl_clients: "الأجهزة المتصلة",
    lbl_started: "وقت التشغيل",
    sec_network: "إعدادات الشبكة والبوابة",
    btn_save: "حفظ الإعدادات",
    f_ssid: "اسم الشبكة (SSID)",
    f_pass: "كلمة المرور (8–63 حرفاً)",
    f_gw: "عنوان البوابة الثابت (Static Gateway)",
    f_dns: "خوادم الـ DNS (مفصولة بفاصلة)",
    f_upstream: "مصدر الإنترنت / VPN (Upstream)",
    f_upstream_custom: "أو قائمة Kill-Switch مخصصة (-o)",
    f_ttl: "تعديل TTL إلى 64 (TTL Fix)",
    f_ttl_desc: "إخفاء مشاركة الإنترنت عن مزوّد الخدمة عبر WinDivert",
    f_band: "النطاق الترددي المفضّل",
    f_band_desc: "تفضيل 2.4 GHz أو 5 GHz حسب دعم بطاقة الواي فاي",
    btn_start: "تشغيل نقطة الاتصال",
    btn_restart: "إعادة التشغيل",
    btn_stop: "إيقاف",
    sec_connected: "الأجهزة المتصلة حالياً",
    sec_access: "التحكم بالوصول (MAC Filter)",
    lbl_allow_only: "السماح للمصرّح لهم فقط (Allow-Only)",
    btn_refresh: "تحديث",
    btn_block: "حظر",
    btn_allow: "سماح",
    btn_remove: "إزالة",
    sec_blocked: "المحظورون (Blocklist)",
    sec_allowed: "المسموحون (Allowlist)",
    sec_logs: "سجل المحرك (logs/ap.log)",
    btn_copy: "نسخ",
    btn_clear: "مسح",
    qr_title: "رمز الاتصال السريع (Wi-Fi QR)",
    empty_clients: "لا توجد أجهزة متصلة حالياً.",
    empty_list: "القائمة فارغة.",
  },
  en: {
    dir: "ltr",
    subtitle: "Windows Smart Router",
    tab_dashboard: "Dashboard",
    tab_devices: "Devices & Access",
    tab_logs: "Logs Console",
    state_running: "RUNNING",
    state_stopped: "STOPPED",
    state_busy: "WORKING...",
    lbl_gateway: "Gateway",
    lbl_upstream_now: "Active Upstream",
    lbl_clients: "Clients",
    lbl_started: "Started At",
    sec_network: "Network & Gateway Settings",
    btn_save: "Save Config",
    f_ssid: "Network Name (SSID)",
    f_pass: "Passphrase (8–63 chars)",
    f_gw: "Static IPv4 Gateway",
    f_dns: "DNS Servers (comma-separated)",
    f_upstream: "Upstream / VPN Adapter",
    f_upstream_custom: "Or Custom Kill-Switch List (-o)",
    f_ttl: "TTL Fix (TTL = 64)",
    f_ttl_desc: "Normalize outgoing TTL via WinDivert",
    f_band: "Preferred Band",
    f_band_desc: "2.4 GHz or 5 GHz depending on Wi-Fi driver",
    btn_start: "Start Access Point",
    btn_restart: "Restart",
    btn_stop: "Stop",
    sec_connected: "Connected Devices",
    sec_access: "Access Control (MAC Filter)",
    lbl_allow_only: "Allow-Only Mode",
    btn_refresh: "Refresh",
    btn_block: "Block",
    btn_allow: "Allow",
    btn_remove: "Remove",
    sec_blocked: "Blocklist",
    sec_allowed: "Allowlist",
    sec_logs: "Engine Log (logs/ap.log)",
    btn_copy: "Copy",
    btn_clear: "Clear",
    qr_title: "Wi-Fi Quick Connect QR",
    empty_clients: "No connected clients right now.",
    empty_list: "List is empty.",
  },
};

let lang = "ar";
let busy = false;
let currentOpts = null;

const $ = (id) => document.getElementById(id);

function t(key) {
  return I18N[lang][key] || key;
}

function applyLanguage() {
  document.documentElement.lang = lang;
  document.documentElement.dir = I18N[lang].dir;
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const k = el.getAttribute("data-i18n");
    if (I18N[lang][k]) el.textContent = I18N[lang][k];
  });
}

function showToast(msg, ok = true) {
  const box = $("toast");
  box.textContent = msg;
  box.className = `toast ${ok ? "ok" : "err"}`;
  box.hidden = false;
  clearTimeout(box._timer);
  box._timer = setTimeout(() => (box.hidden = true), 5000);
}

function setBusy(state) {
  busy = state;
  $("btn-start").disabled = state;
  $("btn-restart").disabled = state;
  $("btn-stop").disabled = state;
  if (state) {
    const pill = $("status-pill");
    pill.textContent = t("state_busy");
    pill.className = "status-pill busy";
  }
}

function collectOptsFromForm() {
  const customUp = $("inp-upstream-custom").value.trim();
  const upstream = customUp || $("sel-upstream").value || "auto";
  return {
    ...(currentOpts || {
      phy_iface: "",
      channel: "",
      width: "auto",
      hidden: "0",
      security: "wpa2",
      pmf: "0",
      ipv6: "0",
      wifi_awake: "0",
    }),
    ssid: $("inp-ssid").value.trim(),
    password: $("inp-pass").value,
    ip_gw: $("inp-gw").value.trim() || "192.168.42.1",
    dns_servers: $("inp-dns").value.trim() || "1.1.1.1,8.8.8.8",
    upstream,
    band: $("sel-band").value,
    ttl_fix: $("chk-ttl").checked ? "1" : "0",
  };
}

function populateForm(opts) {
  currentOpts = opts;
  $("inp-ssid").value = opts.ssid || "";
  $("inp-pass").value = opts.password || "";
  $("inp-gw").value = opts.ip_gw || "192.168.42.1";
  $("inp-dns").value = opts.dns_servers || "1.1.1.1,8.8.8.8";
  $("sel-band").value = opts.band === "5" ? "5" : "2";
  $("chk-ttl").checked = opts.ttl_fix === "1";

  const up = opts.upstream || "auto";
  const select = $("sel-upstream");
  const hasOption = Array.from(select.options).some((o) => o.value === up);
  if (hasOption) {
    select.value = up;
    $("inp-upstream-custom").value = "";
  } else {
    select.value = "auto";
    $("inp-upstream-custom").value = up;
  }
}

async function refreshInterfaces() {
  try {
    const list = await invoke("list_interfaces");
    const select = $("sel-upstream");
    const prev = select.value;
    select.innerHTML = `<option value="auto">auto (تلقائي)</option>`;
    for (const item of list) {
      const opt = document.createElement("option");
      opt.value = item.name;
      opt.textContent = `${item.name} (${item.ip})`;
      select.appendChild(opt);
    }
    if (Array.from(select.options).some((o) => o.value === prev)) {
      select.value = prev;
    }
  } catch (err) {
    showToast(String(err), false);
  }
}

async function refreshStatus() {
  if (busy) return;
  try {
    const st = await invoke("get_status");
    const running = st.running === "1";
    const card = $("status-card");
    const pill = $("status-pill");

    card.classList.toggle("running", running);
    pill.textContent = running ? t("state_running") : t("state_stopped");
    pill.className = `status-pill ${running ? "running" : "stopped"}`;

    $("active-ssid").textContent = running ? st.ssid || "VirtualAP" : ($("inp-ssid").value || "VirtualAP");
    $("stat-gateway").textContent = st.gateway || "192.168.42.1";
    $("stat-upstream").textContent = running
      ? (st.upstream_iface || (lang === "ar" ? "بانتظار الاتصال (Kill-Switch)" : "Waiting (Kill-Switch)"))
      : "—";
    $("stat-clients").textContent = st.clients || "0";
    $("nav-clients-count").textContent = st.clients || "0";
    $("stat-started").textContent = running ? (st.started || "—") : "—";
  } catch (_) {}
}

async function refreshClientsAndLists() {
  try {
    const [clients, lists] = await Promise.all([
      invoke("list_clients"),
      invoke("get_mac_lists"),
    ]);

    const cRoot = $("clients-list");
    cRoot.innerHTML = "";
    if (clients.length === 0) {
      cRoot.innerHTML = `<div class="empty-hint">${t("empty_clients")}</div>`;
    } else {
      for (const c of clients) {
        const row = document.createElement("div");
        row.className = "device-row";
        row.innerHTML = `
          <div class="device-info">
            <div class="device-primary">${escapeHtml(c.hostname !== "-" ? c.hostname : c.ip)}</div>
            <div class="device-meta mono">${escapeHtml(c.mac)} · ${escapeHtml(c.ip)}</div>
          </div>
          <div class="device-actions">
            <button class="btn-ghost" data-act="allow" data-mac="${escapeHtml(c.mac)}" data-name="${escapeHtml(c.hostname)}">${t("btn_allow")}</button>
            <button class="btn-ghost danger-text" data-act="block" data-mac="${escapeHtml(c.mac)}" data-name="${escapeHtml(c.hostname)}">${t("btn_block")}</button>
          </div>`;
        cRoot.appendChild(row);
      }
    }

    $("chk-allow-only").checked = lists.allow_only;
    renderMacList("blocked-list", lists.blocked, "unblock");
    renderMacList("allowed-list", lists.allowed, "disallow");
  } catch (_) {}
}

function renderMacList(containerId, items, removeCmd) {
  const root = $(containerId);
  root.innerHTML = "";
  if (items.length === 0) {
    root.innerHTML = `<div class="empty-hint">${t("empty_list")}</div>`;
    return;
  }
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "device-row";
    row.innerHTML = `
      <div class="device-info">
        <div class="device-primary mono">${escapeHtml(item.mac)}</div>
        <div class="device-meta">${escapeHtml(item.name)}</div>
      </div>
      <button class="btn-ghost" data-act="${removeCmd}" data-mac="${escapeHtml(item.mac)}">${t("btn_remove")}</button>`;
    root.appendChild(row);
  }
}

async function refreshLogs() {
  try {
    const lines = await invoke("get_logs");
    const box = $("log-console");
    box.innerHTML = "";
    for (const line of lines) {
      const div = document.createElement("div");
      div.className = "log-line";
      if (line.includes("[ERROR]")) div.classList.add("log-error");
      else if (line.includes("[WARN]")) div.classList.add("log-warn");
      div.textContent = line;
      box.appendChild(div);
    }
    box.scrollTop = box.scrollHeight;
  } catch (_) {}
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

// أحداث التبويبات والأزرار
document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    const tab = btn.getAttribute("data-tab");
    $(`tab-${tab}`).classList.add("active");
    if (tab === "devices") refreshClientsAndLists();
    if (tab === "logs") refreshLogs();
  });
});

$("btn-lang").addEventListener("click", () => {
  lang = lang === "ar" ? "en" : "ar";
  applyLanguage();
  refreshStatus();
  refreshClientsAndLists();
});

$("btn-toggle-pass").addEventListener("click", () => {
  const inp = $("inp-pass");
  inp.type = inp.type === "password" ? "text" : "password";
});

$("btn-refresh-ifaces").addEventListener("click", refreshInterfaces);

$("btn-save-only").addEventListener("click", async () => {
  try {
    const opts = collectOptsFromForm();
    await invoke("save_config", { opts });
    currentOpts = opts;
    showToast(lang === "ar" ? "تم حفظ الإعدادات في ap.conf" : "Settings saved to ap.conf", true);
  } catch (err) {
    showToast(String(err), false);
  }
});

async function handleStart() {
  setBusy(true);
  try {
    const opts = collectOptsFromForm();
    const res = await invoke("start_ap", { opts });
    currentOpts = opts;
    if (res.ok) {
      showToast(lang === "ar" ? "تم تشغيل نقطة الاتصال بنجاح" : "Access point started", true);
    } else {
      showToast(res.lines.slice(-1)[0] || "Start failed", false);
    }
  } catch (err) {
    showToast(String(err), false);
  } finally {
    setBusy(false);
    await refreshStatus();
    await refreshLogs();
  }
}

$("btn-start").addEventListener("click", handleStart);
$("btn-restart").addEventListener("click", handleStart);

$("btn-stop").addEventListener("click", async () => {
  setBusy(true);
  try {
    const res = await invoke("stop_ap");
    showToast(
      res.ok ? (lang === "ar" ? "تم إيقاف نقطة الاتصال وتنظيف النظام" : "Access point stopped") : res.lines.join(" "),
      res.ok
    );
  } catch (err) {
    showToast(String(err), false);
  } finally {
    setBusy(false);
    await refreshStatus();
    await refreshClientsAndLists();
  }
});

// أحداث الأجهزة والحظر
$("tab-devices").addEventListener("click", async (e) => {
  const btn = e.target.closest("button[data-act]");
  if (!btn) return;
  const action = btn.getAttribute("data-act");
  const mac = btn.getAttribute("data-mac");
  const name = btn.getAttribute("data-name") || null;
  try {
    const res = await invoke("mac_action", { action, mac, name });
    if (!res.ok) showToast(res.lines.join(" "), false);
    await refreshClientsAndLists();
  } catch (err) {
    showToast(String(err), false);
  }
});

async function addManualMac(action) {
  const mac = $("inp-mac").value.trim();
  const name = $("inp-mac-name").value.trim() || null;
  if (!mac) return;
  try {
    const res = await invoke("mac_action", { action, mac, name });
    if (res.ok) {
      $("inp-mac").value = "";
      $("inp-mac-name").value = "";
      await refreshClientsAndLists();
    } else {
      showToast(res.lines.join(" "), false);
    }
  } catch (err) {
    showToast(String(err), false);
  }
}

$("btn-add-block").addEventListener("click", () => addManualMac("block"));
$("btn-add-allow").addEventListener("click", () => addManualMac("allow"));
$("btn-refresh-clients").addEventListener("click", refreshClientsAndLists);

$("chk-allow-only").addEventListener("change", async (e) => {
  try {
    const res = await invoke("set_allow_only", { on: e.target.checked });
    if (!res.ok) {
      showToast(res.lines.join(" "), false);
      e.target.checked = !e.target.checked;
    }
  } catch (err) {
    showToast(String(err), false);
    e.target.checked = !e.target.checked;
  }
});

// أحداث السجل والـ QR
$("btn-refresh-logs").addEventListener("click", refreshLogs);
$("btn-copy-logs").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("log-console").innerText);
  showToast(lang === "ar" ? "تم نسخ السجل" : "Logs copied", true);
});
$("btn-clear-logs").addEventListener("click", async () => {
  await invoke("clear_logs");
  await refreshLogs();
});

$("btn-qr").addEventListener("click", async () => {
  const ssid = $("inp-ssid").value.trim();
  const password = $("inp-pass").value;
  try {
    const svg = await invoke("generate_wifi_qr", { ssid, password, hidden: false });
    $("qr-plate").innerHTML = svg;
    $("qr-meta").textContent = `${ssid} · WPA2`;
    $("qr-modal").hidden = false;
  } catch (err) {
    showToast(String(err), false);
  }
});
$("btn-close-qr").addEventListener("click", () => ($("qr-modal").hidden = true));
$("qr-modal").addEventListener("click", (e) => {
  if (e.target.id === "qr-modal") $("qr-modal").hidden = true;
});

// التهيئة الأولية + التحديث الحي كل 3 ثوانٍ
(async function init() {
  applyLanguage();
  await refreshInterfaces();
  try {
    const opts = await invoke("get_config");
    populateForm(opts);
  } catch (_) {}
  await refreshStatus();
  await refreshClientsAndLists();
  setInterval(refreshStatus, 3000);
})();
