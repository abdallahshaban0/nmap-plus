/* ── Nmap+ main.js ─────────────────────────────────────────────────────────── */

'use strict';

// ── Profile card selection ────────────────────────────────────────────────────
document.querySelectorAll('.profile-card').forEach(card => {
  card.addEventListener('click', () => {
    document.querySelectorAll('.profile-card').forEach(c => c.classList.remove('selected'));
    card.classList.add('selected');
    card.querySelector('input[type=radio]').checked = true;
  });
});

// ── Scan state ────────────────────────────────────────────────────────────────
let pollInterval = null;

function getSelectedProfile() {
  const checked = document.querySelector('input[name=scanType]:checked');
  return checked ? checked.value : 'basic';
}

// ── Start Scan ────────────────────────────────────────────────────────────────
async function startScan() {
  const target = document.getElementById('targetInput').value.trim();
  if (!target) {
    flashInput('targetInput', 'Please enter a target.');
    return;
  }

  const payload = {
    target,
    scan_type:          getSelectedProfile(),
    service_detection:  document.getElementById('optSvcDet').checked,
    os_detection:       document.getElementById('optOs').checked,
    aggressive:         document.getElementById('optAggr').checked,
  };

  // Lock UI
  const btn = document.getElementById('scanBtn');
  btn.disabled = true;
  btn.querySelector('.btn-text').textContent = 'SCANNING…';

  // Show progress panel, hide results
  showSection('progressPanel', true);
  showSection('resultsSection', false);
  clearTerminal();
  setProgress(5, 'Initializing scan…');

  if (!NMAP_AVAILABLE) {
    termLog('[DEMO MODE] Nmap not installed — using simulated scan data', false, 'demo');
    termLog('');
  }

  termLog(`[+] Target  : ${target}`);
  termLog(`[+] Profile : ${payload.scan_type.toUpperCase()}`);
  termLog(`[+] Options : svc=${payload.service_detection} os=${payload.os_detection} aggr=${payload.aggressive}`);
  termLog('');
  termLog('Submitting job to server…');

  try {
    const res  = await fetch('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Server error');
    pollJob(data.job_id);
  } catch (err) {
    termLog(`[ERROR] ${err.message}`, true);
    setProgress(0, 'Error — check the terminal.');
    unlockBtn(btn);
  }
}

// ── Poll Job Status ───────────────────────────────────────────────────────────
function pollJob(jobId) {
  let lastMsg = '';
  const stages = { queued: 10, scanning: 35, parsing: 65, analyzing: 85, done: 100 };

  pollInterval = setInterval(async () => {
    try {
      const res  = await fetch(`/api/status/${jobId}`);
      const data = await res.json();

      if (data.message && data.message !== lastMsg) {
        termLog(`[*] ${data.message}`);
        lastMsg = data.message;
      }

      const pct = stages[data.status] || 0;
      setProgress(pct, stageLabel(data.status));

      if (data.status === 'done') {
        clearInterval(pollInterval);
        termLog('');
        termLog('[✓] Scan complete. Rendering results…');
        renderResults(data.result);
        unlockBtn(document.getElementById('scanBtn'));
      } else if (data.status === 'error') {
        clearInterval(pollInterval);
        termLog(`[ERROR] ${data.message}`, true);
        setProgress(0, 'Scan failed — see terminal for details.');
        unlockBtn(document.getElementById('scanBtn'));
      }
    } catch {
      // transient network error — keep polling
    }
  }, 1500);
}

// ── Render Results ────────────────────────────────────────────────────────────
function renderResults(scan) {
  const section = document.getElementById('resultsSection');
  section.style.display = 'block';

  renderSummaryCards(scan.summary, scan.risk_score);
  renderRiskGauge(scan.risk_score);
  renderHosts(scan.hosts);
  renderActionRow(scan.id);

  section.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function renderSummaryCards(summary, riskScore) {
  const f = summary.findings;
  document.getElementById('summaryCards').innerHTML = `
    <div class="stat-card">
      <div class="stat-value">${summary.hosts_up}</div>
      <div class="stat-label">HOSTS UP</div>
    </div>
    <div class="stat-card">
      <div class="stat-value">${summary.total_open_ports}</div>
      <div class="stat-label">OPEN PORTS</div>
    </div>
    <div class="stat-card">
      <div class="stat-value">${summary.total_findings}</div>
      <div class="stat-label">FINDINGS</div>
    </div>
    <div class="stat-card stat-critical">
      <div class="stat-value">${f.Critical || 0}</div>
      <div class="stat-label">CRITICAL</div>
    </div>
    <div class="stat-card stat-high">
      <div class="stat-value">${f.High || 0}</div>
      <div class="stat-label">HIGH</div>
    </div>
    <div class="stat-card stat-medium">
      <div class="stat-value">${f.Medium || 0}</div>
      <div class="stat-label">MEDIUM</div>
    </div>
    <div class="stat-card stat-low">
      <div class="stat-value">${f.Low || 0}</div>
      <div class="stat-label">LOW</div>
    </div>
  `;
}

function renderRiskGauge(score) {
  const wrap = document.getElementById('riskGaugeWrap');
  const fill = document.getElementById('gaugeFill');
  const val  = document.getElementById('gaugeValue');
  wrap.style.display = 'block';

  const pct   = Math.min(score / 2, 100);   // normalise to 100%
  const level = scoreToLabel(score);
  const color = riskColor(level);

  setTimeout(() => {
    fill.style.width      = pct + '%';
    fill.style.background = color;
    fill.style.color      = color;
  }, 100);

  val.textContent = `${score} pts — ${level}`;
  val.style.color = color;
}

function renderHosts(hosts) {
  const container = document.getElementById('hostsContainer');
  if (!hosts || hosts.length === 0) {
    container.innerHTML = `<div class="empty-state"><div class="empty-icon">◌</div><div class="empty-text">No hosts discovered.</div></div>`;
    return;
  }

  container.innerHTML = hosts.map(host => `
    <div class="host-block">
      <div class="host-header">
        <div>
          <span class="host-ip">${esc(host.ip)}</span>
          ${host.hostname ? `<span class="host-hn">${esc(host.hostname)}</span>` : ''}
        </div>
        <div>
          ${host.os ? `<span class="badge badge-info" style="margin-right:.5rem">${esc(host.os.substring(0,40))}</span>` : ''}
          <span class="risk-badge risk-${host.risk}">${host.risk.toUpperCase()}</span>
        </div>
      </div>
      ${renderPortsTable(host.ports)}
    </div>
  `).join('');
}

function renderPortsTable(ports) {
  if (!ports || ports.length === 0)
    return `<div style="padding:1rem;opacity:.4;font-family:var(--mono);font-size:.82rem">No open ports found.</div>`;

  const rows = ports.map(p => `
    <tr>
      <td class="td-port">${p.port}</td>
      <td>${p.protocol.toUpperCase()}</td>
      <td>${esc(p.service || '—')}</td>
      <td class="td-version">${esc(p.banner || '—')}</td>
      <td><span class="risk-badge risk-${p.risk}">${p.risk}</span></td>
      <td>${renderFindings(p.findings)}</td>
    </tr>
  `).join('');

  return `
    <div style="overflow-x:auto">
    <table class="ports-table">
      <thead>
        <tr>
          <th>PORT</th><th>PROTO</th><th>SERVICE</th>
          <th>VERSION</th><th>RISK</th><th>FINDINGS</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table>
    </div>
  `;
}

function renderFindings(findings) {
  if (!findings || findings.length === 0)
    return `<span style="opacity:.4">—</span>`;
  return findings.map(f => `
    <div class="finding-row">
      <span class="finding-id">${esc(f.rule_id)}</span>
      <span class="finding-issue">${esc(f.issue)}</span>
      <div class="finding-rec">↳ ${esc(f.recommendation)}</div>
    </div>
  `).join('');
}

function renderActionRow(scanId) {
  const row = document.getElementById('actionRow');
  row.style.display = 'flex';
  row.innerHTML = `
    <a href="/report/${scanId}" class="scan-btn" style="max-width:200px;font-size:.85rem">VIEW FULL REPORT</a>
    <a href="/api/report/${scanId}/html" class="scan-btn" style="max-width:200px;font-size:.85rem;background:transparent;border-color:var(--border2);color:var(--text)">EXPORT HTML ↓</a>
    <a href="/history" class="scan-btn" style="max-width:200px;font-size:.85rem;background:transparent;border-color:var(--border2);color:var(--text)">VIEW HISTORY</a>
  `;
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function termLog(msg, isError = false, style = '') {
  const log  = document.getElementById('terminalLog');
  const line = document.createElement('div');
  line.className = 't-line' + (isError ? ' t-error' : '') + (style === 'demo' ? ' t-demo' : '');
  line.innerHTML = `<span class="t-prompt">$</span>${esc(msg)}`;
  log.appendChild(line);
  log.scrollTop = log.scrollHeight;
}

function clearTerminal() {
  document.getElementById('terminalLog').innerHTML = '';
}

function setProgress(pct, label) {
  document.getElementById('progressBar').style.width = pct + '%';
  document.getElementById('progressStatus').textContent = label;
}

function showSection(id, show) {
  document.getElementById(id).style.display = show ? 'block' : 'none';
}

function unlockBtn(btn) {
  btn.disabled = false;
  btn.querySelector('.btn-text').textContent = 'INITIALIZE SCAN';
}

function flashInput(id, msg) {
  const el = document.getElementById(id);
  el.style.borderColor = 'var(--red)';
  el.style.boxShadow   = '0 0 0 3px rgba(239,68,68,.2)';
  el.placeholder = msg;
  setTimeout(() => {
    el.style.borderColor = '';
    el.style.boxShadow   = '';
    el.placeholder = '192.168.1.1  ·  example.com  ·  10.0.0.0/24';
  }, 2500);
}

function stageLabel(status) {
  return {
    queued:    'Queued — waiting for Nmap…',
    scanning:  'Running Nmap scan…',
    parsing:   'Parsing XML output…',
    analyzing: 'Applying rule engine…',
    done:      'Complete!',
    error:     'Error — scan failed.',
  }[status] || status;
}

function scoreToLabel(score) {
  if (score >= 80) return 'Critical';
  if (score >= 40) return 'High';
  if (score >= 20) return 'Medium';
  if (score >= 5)  return 'Low';
  return 'Info';
}

function riskColor(level) {
  return {
    Critical: '#ef4444', High: '#f97316',
    Medium: '#eab308', Low: '#3b82f6', Info: '#6b7280',
  }[level] || '#6b7280';
}

function esc(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

// ── Enter key on target input ─────────────────────────────────────────────────
document.getElementById('targetInput')?.addEventListener('keydown', e => {
  if (e.key === 'Enter') startScan();
});
