// Dashboard: fetches /api/dashboard every 15 s and updates cards, tables and charts.
// Text is always inserted with textContent (never innerHTML), so attacker-controlled
// usernames from the login form can never run as script (XSS protection).
//
// Target: ES2017+ (async/await, const/let, arrow functions).
// Minimum browser baseline: Chrome 60, Firefox 55, Safari 11, Edge 16.
(function () {
  const REFRESH_MS = 15_000;
  const COLORS = {
    green: '#2ecc8f',
    red:   '#ff5d6c',
    blue:  '#4c8dff',
    grid:  '#1d2a47',
    text:  '#7f8fb2',
  };
  const charts = {};

  Chart.defaults.color       = COLORS.text;
  Chart.defaults.borderColor = COLORS.grid;
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;

  const $ = (id) => document.getElementById(id);

  const el = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = text;
    return node;
  };

  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

  function renderStats(s) {
    ['total', 'success', 'failed', 'suspicious', 'locked'].forEach((k) => {
      $('kpi-' + k).textContent = Number(s[k]).toLocaleString();
    });
  }

  function renderThreat(t) {
    $('threat').className = 'threat threat-' + t.level;
    $('threat-level').textContent = t.label;
    $('threat-text').textContent  = t.text;
  }

  function renderRecent(rows) {
    const body = $('recent-body');
    body.textContent = '';
    if (!rows.length) {
      const tr = el('tr');
      const td = el('td', 'empty', 'No login attempts yet.');
      td.colSpan = 5;
      tr.appendChild(td);
      body.appendChild(tr);
      return;
    }
    rows.forEach((r) => {
      const tr = el('tr');
      tr.appendChild(el('td', 'mono', r.timestamp.slice(11)));
      tr.appendChild(el('td', '',     r.username));
      tr.appendChild(el('td', 'mono', r.ip_address));
      const st = el('td');
      st.appendChild(el('span', 'badge ' + (r.status === 'Success' ? 'b-green' : 'b-red'), r.status));
      tr.appendChild(st);
      tr.appendChild(el('td', '', r.failure_reason || '-'));
      body.appendChild(tr);
    });
  }

  function renderAlerts(list) {
    const ul = $('alert-list');
    ul.textContent = '';
    if (!list.length) {
      ul.appendChild(el('li', 'empty', 'No alerts yet.'));
      return;
    }
    list.forEach((a) => {
      const li  = el('li');
      const top = el('div', 'alert-top');
      top.appendChild(el('span', 'badge sev-' + a.severity, cap(a.severity)));
      top.appendChild(el('span', '', a.alert_type));
      li.appendChild(top);
      li.appendChild(el('div', 'small',          a.description));
      li.appendChild(el('div', 'muted small mono', a.timestamp + ' UTC'));
      ul.appendChild(li);
    });
  }

  function upsert(name, canvasId, config) {
    if (charts[name]) {
      charts[name].data = config.data;
      charts[name].update();
    } else {
      charts[name] = new Chart($(canvasId), config);
    }
  }

  function renderCharts(d) {
    upsert('hourly', 'chart-hourly', {
      type: 'line',
      data: {
        labels: d.hourly.labels,
        datasets: [
          { label: 'Successful', data: d.hourly.success, borderColor: COLORS.green, backgroundColor: COLORS.green, tension: 0.3, pointRadius: 2 },
          { label: 'Failed',     data: d.hourly.failed,  borderColor: COLORS.red,   backgroundColor: COLORS.red,   tension: 0.3, pointRadius: 2 },
        ],
      },
      options: {
        responsive: true, maintainAspectRatio: false,
        interaction: { mode: 'index', intersect: false },
        scales:  { y: { beginAtZero: true, ticks: { precision: 0 } } },
        plugins: { legend: { position: 'bottom' } },
      },
    });

    upsert('status', 'chart-status', {
      type: 'doughnut',
      data: {
        labels: ['Successful', 'Failed'],
        datasets: [{ data: [d.status.success, d.status.failed], backgroundColor: [COLORS.green, COLORS.red], borderColor: '#0f1729' }],
      },
      options: { responsive: true, maintainAspectRatio: false, cutout: '62%', plugins: { legend: { position: 'bottom' } } },
    });

    upsert('ips', 'chart-ips', {
      type: 'bar',
      data: {
        labels: d.top_ips.labels,
        datasets: [{ label: 'Failed attempts', data: d.top_ips.values, backgroundColor: COLORS.red }],
      },
      options: {
        indexAxis: 'y', responsive: true, maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales:  { x: { beginAtZero: true, ticks: { precision: 0 } } },
      },
    });
  }

  async function load() {
    try {
      const res = await fetch('/api/dashboard', { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
      if (!res.ok) throw new Error('HTTP ' + res.status);
      const d = await res.json();
      renderStats(d.stats);
      renderThreat(d.threat);
      renderRecent(d.recent);
      renderAlerts(d.alerts);
      renderCharts(d);
      $('updated').textContent = 'Updated ' + new Date().toLocaleTimeString();
    } catch {
      $('updated').textContent = 'Could not refresh. Retrying…';
    }
  }

  load();
  setInterval(load, REFRESH_MS);
})();
