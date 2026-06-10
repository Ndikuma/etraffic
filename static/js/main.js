// ── Clock ─────────────────────────────────────────────────────────────────────
function updateClock() {
  const el = document.getElementById('clock');
  if (el) el.textContent = new Date().toUTCString().replace(' GMT', ' UTC');
}
updateClock();
setInterval(updateClock, 1000);

// ── Global Realtime Dashboard WebSocket ───────────────────────────────────────
const proto = location.protocol === 'https:' ? 'wss' : 'ws';
let dashWs = null;
let dashReconnectTimer = null;

function connectDashboard() {
  dashWs = new WebSocket(`${proto}://${location.host}/ws/dashboard/`);

  dashWs.onopen = () => {
    setWsIndicator(true);
    clearTimeout(dashReconnectTimer);
  };

  dashWs.onmessage = (e) => {
    const msg = JSON.parse(e.data);
    if (msg.event === 'new_event') showToast(msg);
    if (msg.event === 'stats')     updateStatCards(msg);
    if (msg.event === 'ping_update') updatePingBadge(msg);
    if (typeof window.onDashMessage === 'function') window.onDashMessage(msg);
  };

  dashWs.onclose = () => {
    setWsIndicator(false);
    dashReconnectTimer = setTimeout(connectDashboard, 5000);
  };

  dashWs.onerror = () => dashWs.close();
}

function setWsIndicator(connected) {
  const dot   = document.getElementById('wsDot');
  const label = document.getElementById('wsLabel');
  if (!dot) return;
  if (connected) {
    dot.style.background = 'var(--green)';
    label.textContent    = 'Live';
    label.style.color    = 'var(--green)';
  } else {
    dot.style.background = 'var(--red)';
    label.textContent    = 'Reconnecting…';
    label.style.color    = 'var(--text-muted)';
  }
}

// ── Toast notifications ───────────────────────────────────────────────────────
const SEV_COLOR = {
  critical: 'var(--red)', high: 'var(--red)',
  medium: 'var(--orange)', low: 'var(--yellow)', info: 'var(--accent)'
};

function showToast(msg) {
  const container = document.getElementById('toastContainer');
  if (!container) return;
  const color = SEV_COLOR[msg.severity] || 'var(--accent)';
  const toast = document.createElement('div');
  toast.className = 'toast';
  toast.style.borderLeftColor = color;
  toast.innerHTML = `
    <div class="toast-sev" style="color:${color};">${(msg.severity||'').toUpperCase()}</div>
    <div class="toast-title">${msg.title}</div>
    <div class="toast-src">${msg.source || ''}</div>
    <button class="toast-close" onclick="this.parentElement.remove()">×</button>
  `;
  container.appendChild(toast);
  setTimeout(() => toast.classList.add('toast-show'), 10);
  setTimeout(() => { toast.classList.remove('toast-show'); setTimeout(() => toast.remove(), 400); }, 6000);
}

// ── Live stat card updates ────────────────────────────────────────────────────
function updateStatCards(msg) {
  const map = {
    'stat-total-logs':   msg.total_logs,
    'stat-alerts':       msg.alerts_count,
    'stat-http':         msg.http_detected,
    'stat-weak-tls':     msg.weak_tls,
    'stat-open-events':  msg.open_events,
    'stat-hosts-down':   msg.hosts_down,
  };
  for (const [id, val] of Object.entries(map)) {
    const el = document.getElementById(id);
    if (el && val !== undefined) el.textContent = val;
  }
}

function updatePingBadge(msg) {
  const el = document.getElementById(`ping-${msg.host}-${msg.port}`);
  if (!el) return;
  el.className = 'status-dot ' + (msg.up ? 'online' : 'offline');
}

// Start connection
connectDashboard();
