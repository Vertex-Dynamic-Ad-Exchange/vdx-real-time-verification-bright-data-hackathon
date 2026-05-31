const SIGNAL_CATEGORY = {
  ads_txt_missing:     "ads.txt",
  unauthorized_seller: "ads.txt",
  invisible_ad:        "Ad Slots",
  pixel_stuffing:      "Ad Slots",
  ad_stacking:         "Ad Slots",
  redirect_chain_long: "Redirects",
  auto_redirect_fast:  "Redirects",
  popunder_detected:   "Redirects",
  click_hijack:        "Redirects",
  ip_lookup_failed:    "IP / Traffic",
  datacenter_ip:       "IP / Traffic",
};

const TIER_COLOR = {
  clean:           { bg: "bg-green-500",  text: "text-green-50",  label: "Clean" },
  suspicious:      { bg: "bg-yellow-500", text: "text-yellow-50", label: "Suspicious" },
  high_risk:       { bg: "bg-orange-500", text: "text-orange-50", label: "High Risk" },
  confirmed_fraud: { bg: "bg-red-600",    text: "text-red-50",    label: "Confirmed Fraud" },
};

const SEVERITY_CHIP = {
  low:    "bg-yellow-100 text-yellow-800",
  medium: "bg-orange-100 text-orange-800",
  high:   "bg-red-100 text-red-800",
};

const POLL_MS = 2000;
const SOFT_TIMEOUT_MS = 120000;

let pollHandle = null;
let elapsedHandle = null;
let scanStartedAt = null;

const $ = (id) => document.getElementById(id);

document.addEventListener("DOMContentLoaded", () => {
  $("scan-form").addEventListener("submit", onSubmit);
});

async function onSubmit(ev) {
  ev.preventDefault();
  cancelPolling();
  stopElapsed();
  hideReport();
  scanStartedAt = Date.now();
  setPill("scanning", "Scanning…");
  startElapsed();

  const url = $("url-input").value.trim();
  let scanId;
  try {
    const resp = await fetch("/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!resp.ok) throw new Error(`POST /scans → ${resp.status}`);
    scanId = (await resp.json()).scan_id;
  } catch (err) {
    stopElapsed();
    setPill("error", `Submit failed: ${err.message}`);
    return;
  }
  pollHandle = setInterval(() => pollOnce(scanId), POLL_MS);
}

async function pollOnce(scanId) {
  try {
    const resp = await fetch(`/scans/${scanId}`);
    if (!resp.ok) throw new Error(`GET /scans/${scanId} → ${resp.status}`);
    const body = await resp.json();

    if (body.status === "complete") {
      cancelPolling();
      stopElapsed();
      const tier = body.report?.risk_tier ?? "clean";
      setPill("complete", TIER_COLOR[tier]?.label ?? tier, tier);
      renderReport(body.report ?? {});
      return;
    }
    if (body.status === "error") {
      cancelPolling();
      stopElapsed();
      setPill("error", "Scan failed");
      return;
    }
    if (Date.now() - scanStartedAt > SOFT_TIMEOUT_MS) {
      $("status-pill").textContent = "Taking longer than expected";
    }
  } catch (err) {
    cancelPolling();
    stopElapsed();
    setPill("error", `Poll failed: ${err.message}`);
  }
}

function cancelPolling() {
  if (pollHandle !== null) { clearInterval(pollHandle); pollHandle = null; }
}

function startElapsed() {
  elapsedHandle = setInterval(() => {
    const sec = Math.floor((Date.now() - scanStartedAt) / 1000);
    const mm = Math.floor(sec / 60);
    const ss = String(sec % 60).padStart(2, "0");
    $("elapsed").textContent = `${mm}:${ss}`;
  }, 1000);
}

function stopElapsed() {
  if (elapsedHandle !== null) { clearInterval(elapsedHandle); elapsedHandle = null; }
}

function setPill(state, label, tier) {
  const pill = $("status-pill");
  pill.className = "inline-block rounded-full px-3 py-1 text-sm";
  if (state === "idle")     pill.classList.add("bg-slate-200", "text-slate-700");
  if (state === "scanning") pill.classList.add("bg-blue-500", "text-blue-50");
  if (state === "error")    pill.classList.add("bg-red-600", "text-red-50");
  if (state === "complete") {
    const c = TIER_COLOR[tier] ?? TIER_COLOR.clean;
    pill.classList.add(c.bg, c.text);
  }
  pill.textContent = label;
}

function hideReport() { $("report").classList.add("hidden"); }
function showReport() { $("report").classList.remove("hidden"); }

function renderReport(report) {
  renderRiskBadge(report);
  renderSignalGroups(report?.signals ?? []);
  renderSlotTable(report?.slot_inventory ?? report?.ad_slots);
  renderScreenshot(report?.evidence_screenshots?.[0]);
  showReport();
}

function renderRiskBadge(report) {
  const tier = report?.risk_tier ?? "clean";
  const score = report?.risk_score ?? 0;
  const c = TIER_COLOR[tier] ?? TIER_COLOR.clean;
  const badge = $("risk-badge");
  badge.className = `rounded-lg p-6 text-center ${c.bg} ${c.text}`;
  badge.innerHTML = `
    <div class="text-5xl font-bold">${score}</div>
    <div class="mt-1 uppercase tracking-wide text-sm">${c.label}</div>`;
}

function renderSignalGroups(signals) {
  const root = $("signal-groups");
  root.innerHTML = "";
  if (!signals.length) {
    root.innerHTML =
      `<div class="rounded border border-slate-200 p-4 text-slate-500 text-sm">
        No fraud signals detected.
      </div>`;
    return;
  }
  const grouped = {};
  for (const s of signals) {
    const cat = SIGNAL_CATEGORY[s?.type] ?? "Other";
    (grouped[cat] ||= []).push(s);
  }
  for (const [cat, list] of Object.entries(grouped)) {
    const card = document.createElement("div");
    card.className = "rounded border border-slate-200 p-4 bg-white";
    card.innerHTML = `
      <h3 class="font-semibold mb-2">${escape(cat)}</h3>
      <ul class="space-y-1">
        ${list.map(s => `
          <li class="flex items-center gap-2">
            ${severityChip(s?.severity)}
            <span class="text-sm">${escape(s?.type)}</span>
          </li>`).join("")}
      </ul>`;
    root.appendChild(card);
  }
}

function severityChip(sev) {
  const cls = SEVERITY_CHIP[sev] ?? "bg-slate-100 text-slate-800";
  return `<span class="text-xs ${cls} rounded px-2 py-0.5">${escape(sev ?? "?")}</span>`;
}

function renderSlotTable(slots) {
  const root = $("slot-table");
  if (!Array.isArray(slots) || slots.length === 0) {
    root.classList.add("hidden");
    return;
  }
  root.classList.remove("hidden");
  root.innerHTML = `
    <table class="min-w-full text-sm border border-slate-200">
      <thead class="bg-slate-100">
        <tr><th class="px-3 py-2 text-left">Slot</th>
            <th class="px-3 py-2 text-left">Size</th>
            <th class="px-3 py-2 text-left">Position</th>
            <th class="px-3 py-2 text-left">Flags</th></tr>
      </thead>
      <tbody>
        ${slots.map(s => `
          <tr class="border-t border-slate-200">
            <td class="px-3 py-2">${escape(s?.slot_id ?? "?")}</td>
            <td class="px-3 py-2">${escape(s?.slot_width_px ?? "?")} × ${escape(s?.slot_height_px ?? "?")}</td>
            <td class="px-3 py-2">${s?.position_above_fold ? "above fold" : ""}</td>
            <td class="px-3 py-2">${(s?.flags ?? []).map(escape).join(", ")}</td>
          </tr>`).join("")}
      </tbody>
    </table>`;
}

function renderScreenshot(url) {
  const root = $("screenshot");
  if (!url) { root.classList.add("hidden"); return; }
  root.classList.remove("hidden");
  root.innerHTML = `
    <a href="${escape(url)}" target="_blank" rel="noopener">
      <img src="${escape(url)}" alt="page screenshot"
           class="max-h-64 rounded border border-slate-200"
           onerror="this.replaceWith(Object.assign(document.createElement('div'),{className:'text-sm text-slate-500',textContent:'Screenshot unavailable.'}))">
    </a>`;
}

function escape(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  })[c]);
}
