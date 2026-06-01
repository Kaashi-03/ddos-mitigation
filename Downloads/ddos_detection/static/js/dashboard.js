/**
 * DDoS Shield — Dashboard Frontend
 * Handles:
 *   - SocketIO live updates → metric cards, threat table, alert feed
 *   - Chart.js rolling traffic graph (last 60 seconds)
 *   - Leaflet world map with threat markers
 *   - API calls for block / whitelist / settings / retrain
 */

"use strict";

// ── Constants ──────────────────────────────────────────────────────────────
const MAX_CHART_POINTS = 60;   // 60 seconds of 1-second samples
const MAX_ALERTS       = 50;   // cap alert feed entries in DOM
const API              = "/api";

// ── State ──────────────────────────────────────────────────────────────────
let chartLabels  = [];
let chartRps     = [];
let chartBlocked = [];
let filterIP     = "";

// ── Clock ──────────────────────────────────────────────────────────────────
function updateClock() {
  const now = new Date();
  document.getElementById("clock").textContent =
    now.toTimeString().slice(0, 8) + " UTC+" +
    String(-now.getTimezoneOffset() / 60).padStart(2, "0");
}
setInterval(updateClock, 1000);
updateClock();

// ── Chart.js setup ─────────────────────────────────────────────────────────
const ctx = document.getElementById("traffic-chart").getContext("2d");

// Gradient fill under the RPS line
const gradient = ctx.createLinearGradient(0, 0, 0, 160);
gradient.addColorStop(0,   "rgba(0,229,204,0.35)");
gradient.addColorStop(1,   "rgba(0,229,204,0)");

const trafficChart = new Chart(ctx, {
  type: "line",
  data: {
    labels: chartLabels,
    datasets: [
      {
        label: "Req/s",
        data: chartRps,
        borderColor: "#00e5cc",
        backgroundColor: gradient,
        borderWidth: 2,
        pointRadius: 0,
        tension: 0.4,
        fill: true,
        yAxisID: "y",
      },
      {
        label: "Blocked",
        data: chartBlocked,
        borderColor: "#ff3b5c",
        backgroundColor: "rgba(255,59,92,0.12)",
        borderWidth: 1.5,
        pointRadius: 0,
        tension: 0.4,
        fill: true,
        yAxisID: "y1",
      },
    ],
  },
  options: {
    responsive: true,
    maintainAspectRatio: false,
    animation: { duration: 200 },
    interaction: { mode: "index", intersect: false },
    scales: {
      x: {
        ticks: { color: "#3d5280", maxTicksLimit: 10, font: { size: 10 } },
        grid:  { color: "rgba(30,48,85,0.5)" },
      },
      y: {
        position: "left",
        ticks:  { color: "#00e5cc", font: { size: 10 } },
        grid:   { color: "rgba(30,48,85,0.5)" },
        title:  { display: true, text: "Req/s", color: "#00e5cc", font: { size: 10 } },
      },
      y1: {
        position: "right",
        ticks:  { color: "#ff3b5c", font: { size: 10 } },
        grid:   { drawOnChartArea: false },
        title:  { display: true, text: "Blocked IPs", color: "#ff3b5c", font: { size: 10 } },
      },
    },
    plugins: {
      legend: { labels: { color: "#7a94c0", font: { size: 11 } } },
      tooltip: {
        backgroundColor: "#0d1525",
        borderColor: "#1e3055",
        borderWidth: 1,
        titleColor: "#e0eaff",
        bodyColor: "#7a94c0",
      },
    },
  },
});

function pushChartPoint(rps, blocked) {
  const now = new Date().toTimeString().slice(3, 8);
  chartLabels.push(now);
  chartRps.push(rps);
  chartBlocked.push(blocked);
  if (chartLabels.length > MAX_CHART_POINTS) {
    chartLabels.shift();
    chartRps.shift();
    chartBlocked.shift();
  }
  trafficChart.update("none");  // skip animation for live updates
}

// ── Leaflet Map ─────────────────────────────────────────────────────────────
const map = L.map("world-map", { zoomControl: true, scrollWheelZoom: false });
L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
  attribution: "© OpenStreetMap",
  maxZoom: 18,
}).addTo(map);
map.setView([20, 0], 2);

const markerLayer = L.layerGroup().addTo(map);

// Color by status
const STATUS_COLOR = {
  blocked:     "#ff3b5c",
  suspicious:  "#ffb300",
  normal:      "#00e5cc",
  whitelisted: "#2979ff",
};

function updateMap(points) {
  markerLayer.clearLayers();
  points.forEach(p => {
    if (!p.lat || !p.lon) return;
    const color = STATUS_COLOR[p.status] || "#00e5cc";
    const marker = L.circleMarker([p.lat, p.lon], {
      radius:      p.status === "blocked" ? 9 : p.status === "suspicious" ? 7 : 5,
      color:       color,
      fillColor:   color,
      fillOpacity: 0.7,
      weight:      p.status === "blocked" ? 2 : 1,
    });
    marker.bindPopup(
      `<strong style="color:${color}">${p.ip}</strong><br/>` +
      `${p.rps.toFixed(1)} req/s<br/>` +
      `<span style="color:${color};text-transform:uppercase;font-size:10px">${p.status}</span>`
    );
    markerLayer.addLayer(marker);
  });
}

// ── Metric Cards ─────────────────────────────────────────────────────────────
function updateMetrics(m) {
  document.getElementById("m-total").textContent   = fmt(m.total_requests);
  document.getElementById("m-blocked").textContent = m.blocked_count;
  document.getElementById("m-threats").textContent = m.threat_count;
  document.getElementById("m-ips").textContent     = m.active_ips;
  document.getElementById("m-model").textContent   = m.model_ready ? "Ready" : "Training…";
  document.getElementById("m-samples").textContent = `${fmt(m.sample_buffer)} samples`;

  // Pulse the threats card if there are active threats
  document.getElementById("card-threats").classList.toggle("pulsing", m.threat_count > 0);
}

// ── Threat Table ──────────────────────────────────────────────────────────────
function updateTable(rows) {
  const tbody = document.getElementById("threat-tbody");
  const filt  = filterIP.toLowerCase();

  const visible = filt
    ? rows.filter(r => r.ip.includes(filt))
    : rows;

  tbody.innerHTML = visible.map(r => {
    const conf   = r.ml_confidence || 0;
    const color  = conf >= 70 ? "#ff3b5c" : conf >= 40 ? "#ffb300" : "#00e5cc";
    const badge  = `<span class="badge badge-${r.status}">${r.status}</span>`;
    const bar    = `
      <div class="conf-bar-wrap">
        <div class="conf-bar-bg">
          <div class="conf-bar-fill" style="width:${conf}%;background:${color}"></div>
        </div>
        <span class="conf-pct">${conf.toFixed(0)}%</span>
      </div>`;
    const actions = r.status !== "blocked"
      ? `<button class="row-btn block" onclick="blockIP('${r.ip}')">Block</button>`
      : `<button class="row-btn" onclick="unblockIP('${r.ip}')">Unblock</button>`;
    const flag = r.flag || "🏳";
    return `<tr>
      <td><code style="color:var(--teal);font-size:11px">${r.ip}</code></td>
      <td>${flag} ${r.country || "—"}</td>
      <td>${(r.rps || 0).toFixed(1)}</td>
      <td>${bar}</td>
      <td>${badge}</td>
      <td>${actions}
          <button class="row-btn" onclick="whitelistIP('${r.ip}')">WL</button>
      </td>
    </tr>`;
  }).join("");

  // Update total RPS badge
  const totalRps = rows.reduce((s, r) => s + (r.rps || 0), 0);
  document.getElementById("traffic-rps").textContent = `${totalRps.toFixed(1)} req/s`;
}

// ── Alert Feed ────────────────────────────────────────────────────────────────
function prependAlert(a) {
  const feed = document.getElementById("alert-feed");
  const div  = document.createElement("div");
  div.className = `alert-item ${a.severity}`;
  div.innerHTML = `
    <span class="alert-severity ${a.severity}">${a.severity}</span>
    <div class="alert-body">
      <div class="alert-msg">${a.message || a.ip}</div>
      <div class="alert-ts">${fmtTime(a.timestamp)} · ${a.type} · ${(a.ml_confidence || 0).toFixed(0)}% ML</div>
    </div>`;
  feed.prepend(div);

  // Prune
  while (feed.children.length > MAX_ALERTS) {
    feed.removeChild(feed.lastChild);
  }
}

document.getElementById("clear-alerts").onclick = () => {
  document.getElementById("alert-feed").innerHTML = "";
};

// ── Access List Table ─────────────────────────────────────────────────────────
async function loadAccessList() {
  const rows = await apiFetch("/access-list");
  const tbody = document.getElementById("access-tbody");
  tbody.innerHTML = (rows || []).map(r => `<tr>
    <td><code style="color:var(--teal);font-size:11px">${r.ip}</code></td>
    <td><span class="badge badge-${r.list === 'black' ? 'blocked' : 'whitelisted'}">${r.list}list</span></td>
    <td>${r.reason}</td>
    <td style="color:var(--text-dim)">${fmtTime(r.added_at)}</td>
    <td><button class="row-btn" onclick="unblockIP('${r.ip}',true)">Remove</button></td>
  </tr>`).join("");
}

// ── API helpers ───────────────────────────────────────────────────────────────
async function apiFetch(path, opts = {}) {
  try {
    const res = await fetch(API + path, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    return res.ok ? res.json() : null;
  } catch {
    return null;
  }
}

async function blockIP(ip) {
  await apiFetch("/block", { method: "POST", body: JSON.stringify({ ip, reason: "Dashboard block" }) });
  loadAccessList();
}
async function unblockIP(ip, reload = false) {
  await apiFetch("/unblock", { method: "POST", body: JSON.stringify({ ip }) });
  if (reload) loadAccessList();
}
async function whitelistIP(ip) {
  await apiFetch("/whitelist", { method: "POST", body: JSON.stringify({ ip }) });
  loadAccessList();
}

// Manual list-manager buttons
document.getElementById("btn-block").onclick = () => {
  const ip = document.getElementById("list-ip").value.trim();
  const reason = document.getElementById("list-reason").value.trim();
  if (ip) { blockIP(ip); loadAccessList(); }
};
document.getElementById("btn-whitelist").onclick = () => {
  const ip = document.getElementById("list-ip").value.trim();
  const reason = document.getElementById("list-reason").value.trim();
  if (ip) { whitelistIP(ip); }
};
document.getElementById("btn-unblock").onclick = () => {
  const ip = document.getElementById("list-ip").value.trim();
  if (ip) { unblockIP(ip, true); }
};

// ── Settings ──────────────────────────────────────────────────────────────────
async function loadSettings() {
  const s = await apiFetch("/settings");
  if (!s) return;
  document.getElementById("s-rps").value          = s.rate_threshold_rps;
  document.getElementById("s-ml-thresh").value    = s.ml_score_threshold;
  document.getElementById("s-contamination").value= s.ml_contamination;
  document.getElementById("s-autoblock").checked  = s.auto_block_enabled;
}

document.getElementById("btn-save-settings").onclick = async () => {
  const body = {
    rate_threshold_rps:  parseFloat(document.getElementById("s-rps").value),
    ml_score_threshold:  parseFloat(document.getElementById("s-ml-thresh").value),
    ml_contamination:    parseFloat(document.getElementById("s-contamination").value),
    auto_block_enabled:  document.getElementById("s-autoblock").checked,
  };
  await apiFetch("/settings", { method: "POST", body: JSON.stringify(body) });
};

document.getElementById("btn-retrain").onclick = async () => {
  document.getElementById("btn-retrain").textContent = "Retraining…";
  await apiFetch("/ml/retrain", { method: "POST" });
  document.getElementById("btn-retrain").textContent = "Force Retrain";
};

// ── IP search filter ──────────────────────────────────────────────────────────
document.getElementById("ip-search").oninput = e => {
  filterIP = e.target.value.trim();
};

// ── SocketIO ──────────────────────────────────────────────────────────────────
const socket = io({ transports: ["websocket"] });

socket.on("connect", () => {
  const dot   = document.getElementById("ws-dot");
  const label = document.getElementById("ws-label");
  dot.className   = "status-dot online";
  label.textContent = "Live";
});

socket.on("disconnect", () => {
  const dot   = document.getElementById("ws-dot");
  const label = document.getElementById("ws-label");
  dot.className   = "status-dot offline";
  label.textContent = "Disconnected";
});

socket.on("dashboard_update", data => {
  if (data.metrics) {
    updateMetrics(data.metrics);
    pushChartPoint(
      data.top_ips.reduce((s, r) => s + (r.rps || 0), 0),
      data.metrics.blocked_count,
    );
  }
  if (data.top_ips)  updateTable(data.top_ips);
  if (data.map_data) updateMap(data.map_data);
});

socket.on("new_alert", alert => {
  prependAlert(alert);
});

// ── Formatting helpers ────────────────────────────────────────────────────────
function fmt(n) {
  if (n >= 1_000_000) return (n / 1_000_000).toFixed(1) + "M";
  if (n >= 1_000)     return (n / 1_000).toFixed(1) + "K";
  return String(n || 0);
}

function fmtTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  return d.toTimeString().slice(0, 8);
}

// ── Init ──────────────────────────────────────────────────────────────────────
(async () => {
  await Promise.all([loadSettings(), loadAccessList()]);

  // Prime the alert feed from DB on first load
  const alerts = await apiFetch("/alerts?limit=20");
  (alerts || []).reverse().forEach(prependAlert);

  // Prime map from REST (SocketIO will maintain it after)
  const mapData = await apiFetch("/map");
  if (mapData) updateMap(mapData);
})();
