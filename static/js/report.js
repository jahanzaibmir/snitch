/* Snitch — scan report */

const $ = (id) => document.getElementById(id);
const SCAN_ID = window.SCAN_ID;
const RECENT_KEY = 'snitch_recent_scans';
const DISMISS_KEY = 'snitch_dismissed_' + SCAN_ID;

const SEV_ORDER = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
const SEV_KEYS = { 1: 'CRITICAL', 2: 'HIGH', 3: 'MEDIUM', 4: 'LOW', 0: 'ALL' };

/* Severity is never carried by colour alone: every level also gets a
   distinct glyph shape and its text label. */
const SEV_ICONS = {
  CRITICAL: '<path d="M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86Z"/><path d="M12 8v4M12 16h.01"/>',
  HIGH:     '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4M12 17h.01"/>',
  MEDIUM:   '<circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>',
  LOW:      '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
};

const TOAST_ICONS = {
  ok:    '<path d="M20 6 9 17l-5-5"/>',
  error: '<circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>',
  warn:  '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4M12 17h.01"/>',
  info:  '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
};

let REPORT = null;
let CURRENT_FILTER = 'ALL';
let CURRENT_SORT = 'severity';
let SHOW_DISMISSED = false;
let DISMISSED = loadDismissed();

document.addEventListener('DOMContentLoaded', init);

async function init() {
  readStateFromUrl();
  bindShortcuts();
  initScrollEffects();

  try {
    const res = await fetch('/api/status/' + SCAN_ID);
    if (res.ok) {
      const s = await res.json();
      if (s.status === 'queued' || s.status === 'running') return watchRunningScan(s);
      if (s.status === 'failed') return showFatal('Scan failed', s.error || 'The scan did not complete.');
    }
  } catch (_) { /* fall through, try loading the report directly */ }
  loadReport();
}

/* ------------------------------------------------------------ live scan */

function watchRunningScan(first) {
  updateLoading(first);
  const timer = setInterval(async () => {
    try {
      const res = await fetch('/api/status/' + SCAN_ID);
      if (!res.ok) {
        clearInterval(timer);
        return showFatal('Scan not found', 'This scan no longer exists on the server.');
      }
      const s = await res.json();
      if (s.status === 'completed') { clearInterval(timer); loadReport(); }
      else if (s.status === 'failed') { clearInterval(timer); showFatal('Scan failed', s.error || ''); }
      else updateLoading(s);
    } catch (_) { /* keep watching */ }
  }, 1000);
}

function updateLoading(s) {
  $('loading-text').textContent = stageTitle(s.stage);
  $('loading-track').classList.remove('hidden');
  $('loading-fill').style.width = clampPct(s.progress) + '%';
  if (s.message) {
    $('loading-msg').textContent = s.message;
    $('loading-msg').classList.remove('hidden');
  }
}

function stageTitle(stage) {
  if (stage === 'clone') return 'Cloning repository…';
  if (stage === 'files') return 'Scanning files…';
  if (stage === 'git_history') return 'Scanning git history…';
  if (stage === 'done') return 'Finishing up…';
  return 'Loading report…';
}

function clampPct(p) { return Math.max(1, Math.min(99, Number(p) || 0)); }

/* --------------------------------------------------------------- loading */

async function loadReport() {
  try {
    const res = await fetch('/api/report/' + SCAN_ID);
    if (res.status === 404) {
      return showFatal('Report not available',
        'This report does not exist. If you just started the scan, give it a moment and refresh.');
    }
    if (!res.ok) {
      return showFatal('Could not load report', 'Server error ' + res.status + '. Refresh the page to retry.');
    }
    REPORT = await res.json();
    render();
    syncRecentSeverity();
  } catch (_) {
    showFatal('Connection problem',
      'Could not reach the Snitch server. Make sure it is still running, then refresh.');
  }
}

function showFatal(title, detail) {
  $('loading-state').classList.add('hidden');
  $('report-content').classList.add('hidden');
  $('error-state').classList.remove('hidden');
  $('error-title').textContent = title;
  $('error-detail').textContent = detail || '';
}

function render() {
  $('loading-state').classList.add('hidden');
  $('error-state').classList.add('hidden');
  $('report-content').classList.remove('hidden');
  $('report-id-badge').textContent = SCAN_ID;

  renderHeader();
  renderScoreboard();
  renderDonut();
  renderCategories();
  renderStats();
  renderTopFiles();
  renderFindings();
  restoreUiFromState();
}

/* Writes the top severity back onto the landing page's recent-scan chip. */
function syncRecentSeverity() {
  const s = REPORT.summary || {};
  const sev = s.critical ? 'critical' : s.high ? 'high'
            : s.medium ? 'medium' : s.low ? 'low' : 'clean';
  try {
    const list = JSON.parse(localStorage.getItem(RECENT_KEY));
    if (!Array.isArray(list)) return;
    const hit = list.find((x) => x.id === SCAN_ID);
    if (!hit) return;
    hit.sev = sev;
    hit.label = REPORT.source || hit.label;
    localStorage.setItem(RECENT_KEY, JSON.stringify(list));
  } catch (_) { /* storage blocked, non-fatal */ }
}

/* ---------------------------------------------------------------- header */

function renderHeader() {
  const s = REPORT.summary || {};

  $('report-source').textContent = REPORT.source || 'Unknown source';
  $('report-source').title = REPORT.source || '';

  const st = REPORT.stats || {};
  const bits = [];
  if (REPORT.generated_at) bits.push(fmtDate(REPORT.generated_at));
  if (st.files_scanned != null) bits.push(st.files_scanned.toLocaleString() + ' files scanned');
  if (REPORT.git_history_scanned) bits.push('git history included');
  bits.push((s.total || 0) + ((s.total || 0) === 1 ? ' finding' : ' findings'));
  $('report-meta').innerHTML = bits
    .map((b) => `<span>${escapeHtml(b)}</span>`)
    .join('<span class="dot">·</span>');

  const risk = s.critical ? ['critical', 'Critical risk, act now']
    : s.high   ? ['high', 'High risk']
    : s.medium ? ['medium', 'Medium risk']
    : s.low    ? ['low', 'Low risk']
    :            ['clean', 'Clean, no secrets found'];
  $('report-risk').innerHTML =
    `<span class="risk-chip ${risk[0]}"><span class="risk-dot"></span>${risk[1]}</span>`;

  $('exec-summary').textContent = execSummary(s);
}

function execSummary(s) {
  const total = s.total || 0;
  if (!total) {
    return 'Nothing actionable turned up. No credential patterns matched in the working tree'
      + (REPORT.git_history_scanned ? ' or anywhere in the commit history.' : '.');
  }
  const urgent = (s.critical || 0) + (s.high || 0);
  const files = countUniqueFiles();
  const where = files === 1 ? 'a single file' : `${files} files`;

  if (urgent) {
    return `${total} potential ${total === 1 ? 'secret' : 'secrets'} across ${where}, `
      + `of which ${urgent} ${urgent === 1 ? 'needs' : 'need'} rotating now. `
      + `Start at the top of the list, it is ordered by severity.`;
  }
  return `${total} low-confidence ${total === 1 ? 'match' : 'matches'} across ${where}. `
    + `Nothing looks urgent, but check the entropy score on each before dismissing it.`;
}

/* Weighted so one CRITICAL already reads as serious, and three max it out. */
function riskScore(s) {
  if (!s.total) return 0;
  const raw = (s.critical || 0) * 40 + (s.high || 0) * 18 + (s.medium || 0) * 6 + (s.low || 0) * 2;
  return Math.max(1, Math.min(100, Math.round(raw)));
}

function renderScoreboard() {
  const s = REPORT.summary || {};
  countUp($('risk-score'), riskScore(s));
  for (const [key, id] of [
    ['critical', 'cnt-critical'], ['high', 'cnt-high'], ['medium', 'cnt-medium'],
    ['low', 'cnt-low'], ['total', 'cnt-total'],
  ]) {
    const el = $(id);
    const v = s[key] || 0;
    countUp(el, v);
    const cell = el.closest('.score-cell');
    if (cell && key !== 'total') cell.classList.toggle('zero', v === 0);
  }
}

/* Short count-up so the numbers settle rather than snap. */
function countUp(el, target) {
  if (!el) return;
  if (reducedMotion() || target <= 0) { el.textContent = target; return; }
  const duration = 620;
  const start = performance.now();
  const step = (now) => {
    const t = Math.min(1, (now - start) / duration);
    el.textContent = Math.round((1 - Math.pow(1 - t, 3)) * target);
    if (t < 1) requestAnimationFrame(step);
    else el.textContent = target;
  };
  requestAnimationFrame(step);
}

/* ----------------------------------------------------------------- donut */

function sevColors() {
  const cs = getComputedStyle(document.documentElement);
  const read = (n, f) => (cs.getPropertyValue(n) || '').trim() || f;
  return {
    CRITICAL: read('--sev-critical', '#EE8B7D'),
    HIGH:     read('--sev-high',     '#E0A362'),
    MEDIUM:   read('--sev-medium',   '#CDB86D'),
    LOW:      read('--sev-low',      '#A2B5C5'),
    track:    read('--inset-deep',   '#2C2927'),
    ink:      read('--ink',          '#F5F2ED'),
    muted:    read('--muted',        '#ABA49A'),
  };
}

function renderDonut() {
  const canvas = $('donut-chart');
  if (!canvas) return;

  const c = sevColors();
  const s = REPORT.summary || {};
  const data = [
    { key: 'CRITICAL', label: 'Critical', value: s.critical || 0, color: c.CRITICAL },
    { key: 'HIGH',     label: 'High',     value: s.high || 0,     color: c.HIGH },
    { key: 'MEDIUM',   label: 'Medium',   value: s.medium || 0,   color: c.MEDIUM },
    { key: 'LOW',      label: 'Low',      value: s.low || 0,      color: c.LOW },
  ];
  const total = s.total || 0;

  const dpr = window.devicePixelRatio || 1;
  const size = 160;
  canvas.width = size * dpr;
  canvas.height = size * dpr;
  canvas.style.width = canvas.style.height = size + 'px';

  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  const cx = size / 2, cy = size / 2, r = 62, w = 14;

  const draw = (progress) => {
    ctx.clearRect(0, 0, size, size);
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.strokeStyle = c.track;
    ctx.lineWidth = w;
    ctx.stroke();

    let start = -Math.PI / 2;
    for (const d of data) {
      if (!d.value || !total) continue;
      const angle = (d.value / total) * Math.PI * 2 * progress;
      ctx.beginPath();
      ctx.arc(cx, cy, r, start + 0.02, start + angle - 0.02);
      ctx.strokeStyle = d.color;
      ctx.lineWidth = w;
      ctx.lineCap = 'butt';
      ctx.stroke();
      start += angle;
    }

    ctx.fillStyle = c.ink;
    ctx.font = '500 30px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(String(total), cx, cy - 6);
    ctx.fillStyle = c.muted;
    ctx.font = '500 9px Inter, sans-serif';
    ctx.fillText(total === 1 ? 'FINDING' : 'FINDINGS', cx, cy + 15);
  };

  /* The ring sweeps round on first paint. */
  if (reducedMotion()) draw(1);
  else {
    const begin = performance.now();
    const step = (now) => {
      const t = Math.min(1, (now - begin) / 700);
      draw(1 - Math.pow(1 - t, 3));
      if (t < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  $('donut-legend').innerHTML = data.map((d) => `
    <div class="legend-item" onclick="filterBySeverity('${d.key}')" title="Filter by ${d.label.toLowerCase()}">
      <span class="legend-swatch" style="background:${d.color}"></span>
      ${d.label}<b>${d.value}</b>
    </div>`).join('');
}

/* -------------------------------------------------------- sidebar cards */

function renderCategories() {
  const cats = Object.entries(REPORT.categories || {}).sort((a, b) => b[1] - a[1]);
  if (!cats.length) {
    $('category-bars').innerHTML = '<p class="empty-note">No categories</p>';
    return;
  }
  const max = Math.max(...cats.map((c) => c[1]));
  $('category-bars').innerHTML = cats.map(([name, count], i) => `
    <div class="cat-row">
      <div class="cat-top">
        <span class="cat-name">${escapeHtml(name)}</span>
        <span class="cat-count">${count}</span>
      </div>
      <div class="cat-track">
        <div class="cat-fill" style="--i:${i}" data-w="${((count / max) * 100).toFixed(1)}"></div>
      </div>
    </div>`).join('');

  requestAnimationFrame(() => {
    document.querySelectorAll('.cat-fill').forEach((el) => { el.style.width = el.dataset.w + '%'; });
  });
}

function renderStats() {
  const st = REPORT.stats || {};
  const tiles = [
    [st.files_scanned ?? 0, 'Files scanned'],
    [st.files_skipped ?? 0, 'Files skipped'],
    [REPORT.git_history_scanned ? 'Yes' : 'No', 'Git history'],
    [countUniqueFiles(), 'Files w/ findings'],
  ];
  $('stat-grid').innerHTML = tiles.map(([v, l]) => `
    <div class="stat-tile">
      <span class="st-val">${escapeHtml(String(v))}</span>
      <span class="st-lbl">${l}</span>
    </div>`).join('');
}

function countUniqueFiles() {
  return new Set((REPORT.findings || []).map((f) => f.file)).size;
}

function renderTopFiles() {
  const counts = {};
  for (const f of REPORT.findings || []) counts[f.file] = (counts[f.file] || 0) + 1;
  const top = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 6);
  $('top-files').innerHTML = top.length
    ? top.map(([file, n]) => `
        <div class="tf-row" title="${escapeHtml(file)}" onclick="searchFor('${escapeHtml(file)}')">
          <span class="tf-name">${escapeHtml(shortenPath(file, 32))}</span>
          <span class="tf-count">${n}</span>
        </div>`).join('')
    : '<p class="empty-note">No affected files</p>';
}

/* -------------------------------------------------------------- findings */

function findingKey(f) {
  return String(f.id || `${f.fingerprint || ''}:${f.file || ''}:${f.line || ''}`);
}

function sortedFindings() {
  const list = (REPORT.findings || []).slice();
  const sev = (f) => SEV_ORDER[(f.severity || 'LOW').toUpperCase()] ?? 9;

  if (CURRENT_SORT === 'file') {
    list.sort((a, b) => String(a.file || '').localeCompare(String(b.file || '')) || (a.line || 0) - (b.line || 0));
  } else if (CURRENT_SORT === 'entropy') {
    list.sort((a, b) => ((b.entropy || {}).score || 0) - ((a.entropy || {}).score || 0));
  } else if (CURRENT_SORT === 'category') {
    list.sort((a, b) => String(a.category || '').localeCompare(String(b.category || '')) || sev(a) - sev(b));
  } else {
    list.sort((a, b) => sev(a) - sev(b) || String(a.file || '').localeCompare(String(b.file || '')));
  }
  return list;
}

function renderFindings() {
  const findings = REPORT.findings || [];
  const s = REPORT.summary || {};
  const counts = {
    ALL: s.total || 0, CRITICAL: s.critical || 0, HIGH: s.high || 0,
    MEDIUM: s.medium || 0, LOW: s.low || 0,
  };

  document.querySelectorAll('.filter-btn').forEach((btn) => {
    const sev = btn.dataset.sev || 'ALL';
    const span = btn.querySelector('.filter-count');
    if (span) span.textContent = counts[sev] ?? '';
    const empty = sev !== 'ALL' && !counts[sev];
    btn.disabled = empty;
    btn.title = empty ? `No ${sev.toLowerCase()} findings` : '';
  });

  $('filter-bar').classList.toggle('hidden', counts.ALL === 0);

  if (!findings.length) {
    $('findings-list').innerHTML = '';
    $('no-findings').classList.remove('hidden');
    return;
  }

  $('no-findings').classList.add('hidden');
  $('findings-list').innerHTML = sortedFindings().map((f, i) => findingCard(f, i)).join('');
  requestAnimationFrame(() => {
    document.querySelectorAll('.ent-meter span').forEach((el) => { el.style.width = el.dataset.w + '%'; });
  });
  applyFilters();
}

function findingCard(f, i) {
  const sev = (f.severity || 'LOW').toUpperCase();
  const ent = f.entropy || {};
  const key = findingKey(f);
  const haystack = `${f.file || ''} ${f.name || ''} ${f.category || ''} ${f.pattern_id || ''}`.toLowerCase();
  const dismissed = DISMISSED.includes(key);

  const chips = [];
  if (f.in_git_history) chips.push('<span class="chip">git history</span>');
  if (f.in_comment) chips.push('<span class="chip">in comment</span>');
  chips.push(`<span class="chip chip-entropy">H ${fmtEntropy(ent.score)}</span>`);

  return `
  <div class="finding${dismissed ? ' is-dismissed' : ''}" style="--i:${Math.min(i, 14)}"
       data-sev="${sev.toLowerCase()}" data-key="${escapeHtml(key)}"
       data-dismissed="${dismissed ? '1' : '0'}" data-search="${escapeHtml(haystack)}">
    <button class="finding-head" onclick="toggleFinding(this)" aria-expanded="false">
      <span class="sev-badge ${sev.toLowerCase()}">
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${SEV_ICONS[sev] || SEV_ICONS.LOW}</svg>
        ${sev}
      </span>
      <span class="finding-title">
        <span class="finding-name">${escapeHtml(f.name || f.pattern_id || 'Finding')}</span>
        <span class="finding-loc">${escapeHtml(f.file || '')}${f.line ? ':' + f.line : ''}</span>
      </span>
      <span class="finding-right">
        ${chips.join('')}
        <svg class="chev" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>
      </span>
    </button>
    <div class="finding-body-wrap">
      <div class="finding-body"><div class="finding-body-inner">${findingBody(f, key)}</div></div>
    </div>
  </div>`;
}

function findingBody(f, key) {
  const ent = f.entropy || {};
  const entPct = Math.max(0, Math.min(100, (Number(ent.score) || 0) / 6 * 100));

  let html = `
    <div class="f-row">
      <span class="f-label">Matched value</span>
      <code class="f-value">${escapeHtml(f.redacted_value || '***')}</code>
    </div>`;

  if (f.line_content) {
    html += `
    <div class="f-row">
      <span class="f-label">Line ${f.line || ''}</span>
      <pre class="f-line">${highlightMatch(trimLine(f.line_content), f.redacted_value)}</pre>
    </div>`;
  }

  html += `
    <div class="f-row">
      <span class="f-label">Entropy</span>
      <span class="f-ent">
        <b>${fmtEntropy(ent.score)}</b>
        <span class="ent-label">${escapeHtml(ent.label || 'n/a')}</span>
        <span class="ent-meter"><span data-w="${entPct.toFixed(0)}"></span></span>
        ${ent.is_likely_real
          ? '<span class="ent-real">likely a real secret</span>'
          : '<span class="ent-fp">likely a placeholder</span>'}
      </span>
    </div>`;

  if (f.in_git_history && f.commit_hash) {
    html += `
    <div class="f-commit">
      <span class="f-label">Found in git history</span>
      <code>${escapeHtml(f.commit_hash)}</code>
      ${f.commit_message ? `<span class="commit-msg">“${escapeHtml(f.commit_message)}”</span>` : ''}
      ${f.commit_author ? `<span class="commit-meta">${escapeHtml(f.commit_author)}${f.commit_date ? ' · ' + escapeHtml(fmtDate(f.commit_date)) : ''}</span>` : ''}
    </div>`;
  }

  if (f.remediation) {
    html += `
    <div class="f-remedy">
      <span class="f-label">How to fix</span>
      <p>${escapeHtml(f.remediation)}</p>
      ${f.in_git_history ? `
        <div class="f-purge">
          <span class="f-label">Purge it from history</span>
          <pre>${escapeHtml(purgeCommand(f))}</pre>
        </div>` : ''}
    </div>`;
  }

  const safeKey = escapeHtml(key);
  html += `
    <div class="f-actions">
      <button class="f-btn" onclick="copyText(this, ${jsStr(f.file || '')}, 'File path copied')">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect width="13" height="13" x="9" y="9" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
        Copy path
      </button>
      <button class="f-btn" onclick="copyText(this, ${jsStr(f.file + ':' + (f.line || 1))}, 'Location copied')">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 21s-8-4.5-8-10a8 8 0 0 1 16 0c0 5.5-8 10-8 10Z"/><circle cx="12" cy="11" r="3"/></svg>
        Copy location
      </button>
      ${f.in_git_history ? `
      <button class="f-btn" onclick="copyText(this, ${jsStr(purgeCommand(f))}, 'Purge command copied')">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 17h16M4 7h16M7 4l-3 3 3 3"/></svg>
        Copy purge command
      </button>` : ''}
      <button class="f-btn danger" onclick="toggleDismiss('${safeKey}', this)">
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>
        <span>${DISMISSED.includes(key) ? 'Restore' : 'Dismiss'}</span>
      </button>
    </div>`;

  return html;
}

function purgeCommand(f) {
  const path = (f.file || '').replace(/'/g, "'\\''");
  return `git filter-repo --path '${path}' --invert-paths\n`
    + `# then force-push and rotate the credential anyway, it is already public`;
}

/* Underline the visible head/tail of the redacted value inside the source line. */
function highlightMatch(line, redacted) {
  const safe = escapeHtml(line);
  if (!redacted) return safe;
  const head = String(redacted).split(/[•*]/)[0];
  // Needs a real prefix like "ghp_" — the dashes of a PEM header are not one.
  if (head && head.length >= 4 && /[A-Za-z0-9]{3}/.test(head)) {
    const idx = safe.indexOf(escapeHtml(head));
    if (idx !== -1) {
      const tail = safe.slice(idx);
      const end = tail.search(/["'\s]|$/);
      const cut = end === -1 ? tail.length : end;
      return safe.slice(0, idx) + '<mark>' + tail.slice(0, cut) + '</mark>' + tail.slice(cut);
    }
  }
  return safe;
}

/* ------------------------------------------------------------- filtering */

window.setFilter = function (sev, btn) {
  CURRENT_FILTER = sev;
  document.querySelectorAll('.filter-btn').forEach((b) => b.classList.remove('active'));
  if (btn) btn.classList.add('active');
  else {
    const match = document.querySelector(`.filter-btn[data-sev="${sev}"]`);
    if (match) match.classList.add('active');
  }
  applyFilters();
  writeStateToUrl();
};

window.filterBySeverity = function (sev) {
  const btn = document.querySelector(`.filter-btn[data-sev="${sev}"]`);
  if (btn && btn.disabled) return toast(`No ${sev.toLowerCase()} findings.`, 'info');
  setFilter(sev, btn);
  announce(`Filtered to ${sev.toLowerCase()} findings`);
};

window.jumpToSeverity = function (sev) {
  filterBySeverity(sev);
  $('findings-list').scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'start' });
};

window.searchFor = function (term) {
  $('search-input').value = term;
  applyFilters();
  writeStateToUrl();
  $('findings-list').scrollIntoView({ behavior: reducedMotion() ? 'auto' : 'smooth', block: 'start' });
};

window.setSort = function (value) {
  CURRENT_SORT = value || 'severity';
  renderFindings();
  writeStateToUrl();
};

window.applyFilters = function () {
  const term = ($('search-input').value || '').trim().toLowerCase();
  let visible = 0;

  document.querySelectorAll('.finding').forEach((el) => {
    const okSev = CURRENT_FILTER === 'ALL' || el.dataset.sev === CURRENT_FILTER.toLowerCase();
    const okSearch = !term || (el.dataset.search || '').includes(term);
    const okDismiss = SHOW_DISMISSED || el.dataset.dismissed !== '1';
    const show = okSev && okSearch && okDismiss;
    el.classList.toggle('hidden', !show);
    if (show) visible++;
  });

  const hasFindings = document.querySelectorAll('.finding').length > 0;
  $('no-matches').classList.toggle('hidden', !(hasFindings && visible === 0));
  writeStateToUrl();
};

window.toggleFinding = function (btn) {
  const card = btn.closest('.finding');
  if (!card) return;
  const open = !card.classList.contains('open');
  card.classList.toggle('open', open);
  btn.setAttribute('aria-expanded', open ? 'true' : 'false');
};

window.expandAll = function (open) {
  document.querySelectorAll('.finding').forEach((card) => {
    card.classList.toggle('open', !!open);
    const head = card.querySelector('.finding-head');
    if (head) head.setAttribute('aria-expanded', open ? 'true' : 'false');
  });
  announce(open ? 'All findings expanded' : 'All findings collapsed');
};

/* --------------------------------------------------------- dismiss state */

function loadDismissed() {
  try {
    const raw = JSON.parse(localStorage.getItem(DISMISS_KEY));
    return Array.isArray(raw) ? raw : [];
  } catch (_) { return []; }
}

function saveDismissed() {
  try { localStorage.setItem(DISMISS_KEY, JSON.stringify(DISMISSED)); } catch (_) { /* blocked */ }
}

window.toggleDismiss = function (key, btn) {
  const card = document.querySelector(`.finding[data-key="${CSS.escape(key)}"]`);
  const was = DISMISSED.includes(key);

  if (was) DISMISSED = DISMISSED.filter((k) => k !== key);
  else DISMISSED.push(key);
  saveDismissed();

  const label = btn && btn.querySelector('span');
  if (label) label.textContent = was ? 'Dismiss' : 'Restore';
  if (!card) return;

  card.dataset.dismissed = was ? '0' : '1';
  card.classList.toggle('is-dismissed', !was);

  if (!was && !SHOW_DISMISSED) {
    card.classList.add('dismissing');
    setTimeout(() => { applyFilters(); card.classList.remove('dismissing'); }, 240);
    toast('Finding dismissed. Use "Show dismissed" to bring it back.', 'ok');
  } else {
    applyFilters();
    if (was) toast('Finding restored.', 'ok');
  }
  updateDismissButton();
};

/* Blurs live secret values so the report is safe to put on a shared screen.
   Hovering any single value still reveals it. */
window.toggleMask = function () {
  const on = document.body.classList.toggle('mask-secrets');
  try { localStorage.setItem('snitch_mask', on ? '1' : '0'); } catch (_) { /* blocked */ }
  updateMaskButton();
  announce(on ? 'Secret values blurred' : 'Secret values visible');
};

function updateMaskButton() {
  const btn = $('mask-btn');
  if (!btn) return;
  const on = document.body.classList.contains('mask-secrets');
  btn.textContent = on ? 'Unblur values' : 'Blur values';
  btn.classList.toggle('on', on);
}

function restoreMask() {
  let on = false;
  try { on = localStorage.getItem('snitch_mask') === '1'; } catch (_) { /* blocked */ }
  document.body.classList.toggle('mask-secrets', on);
  updateMaskButton();
}

window.toggleDismissed = function () {
  SHOW_DISMISSED = !SHOW_DISMISSED;
  updateDismissButton();
  applyFilters();
};

function updateDismissButton() {
  const btn = $('show-dismissed');
  if (!btn) return;
  const n = DISMISSED.length;
  btn.textContent = SHOW_DISMISSED ? `Hide dismissed (${n})` : `Show dismissed (${n})`;
  btn.classList.toggle('on', SHOW_DISMISSED);
  btn.classList.toggle('hidden', n === 0);
}

/* ------------------------------------------------------------ URL state */

function readStateFromUrl() {
  const q = new URLSearchParams(location.search);
  const sev = (q.get('sev') || 'ALL').toUpperCase();
  if (SEV_ORDER[sev] !== undefined || sev === 'ALL') CURRENT_FILTER = sev;
  const sort = q.get('sort');
  if (['severity', 'file', 'entropy', 'category'].includes(sort)) CURRENT_SORT = sort;
}

function restoreUiFromState() {
  const q = new URLSearchParams(location.search);
  const term = q.get('q');
  if (term) $('search-input').value = term;
  $('sort-select').value = CURRENT_SORT;

  document.querySelectorAll('.filter-btn').forEach((b) => {
    b.classList.toggle('active', (b.dataset.sev || 'ALL') === CURRENT_FILTER);
  });
  updateDismissButton();
  restoreMask();
  applyFilters();
}

/* Keeps the address bar in step so a filtered view can be shared as a link. */
function writeStateToUrl() {
  if (!REPORT) return;
  const q = new URLSearchParams();
  if (CURRENT_FILTER !== 'ALL') q.set('sev', CURRENT_FILTER);
  if (CURRENT_SORT !== 'severity') q.set('sort', CURRENT_SORT);
  const term = ($('search-input').value || '').trim();
  if (term) q.set('q', term);
  const qs = q.toString();
  history.replaceState(null, '', location.pathname + (qs ? '?' + qs : ''));
}

/* --------------------------------------------------------------- exports */

window.toggleExportMenu = function (e) {
  if (e) e.stopPropagation();
  const menu = $('export-menu');
  const open = menu.classList.toggle('hidden');
  $('export-btn').setAttribute('aria-expanded', String(!open));
  if (!open) {
    const close = () => { menu.classList.add('hidden'); $('export-btn').setAttribute('aria-expanded', 'false'); };
    setTimeout(() => document.addEventListener('click', close, { once: true }), 0);
  }
};

window.downloadJSON = function () {
  window.open('/api/report/' + SCAN_ID + '/download/json', '_blank');
};

window.exportCSV = function () {
  const header = ['severity', 'name', 'category', 'file', 'line', 'entropy_score', 'entropy_label',
                  'likely_real', 'in_git_history', 'in_comment', 'commit_hash', 'redacted_value', 'remediation'];
  const rows = exportableFindings().map((f) => {
    const e = f.entropy || {};
    return [f.severity, f.name || f.pattern_id, f.category, f.file, f.line,
            e.score, e.label, e.is_likely_real ? 'yes' : 'no',
            f.in_git_history ? 'yes' : 'no', f.in_comment ? 'yes' : 'no',
            f.commit_hash, f.redacted_value, f.remediation].map(csvCell).join(',');
  });
  // BOM so Excel reads UTF-8 correctly.
  download('\uFEFF' + [header.join(','), ...rows].join('\r\n'),
           `snitch-${SCAN_ID}.csv`, 'text/csv;charset=utf-8');
  toast(`Exported ${rows.length} findings to CSV.`, 'ok');
};

window.exportMarkdown = function () {
  const s = REPORT.summary || {};
  const list = exportableFindings();
  const L = [];
  L.push(`# Snitch scan report`, '');
  L.push(`**Source:** ${REPORT.source || 'unknown'}  `);
  L.push(`**Scanned:** ${fmtDate(REPORT.generated_at) || 'unknown'}  `);
  L.push(`**Risk score:** ${riskScore(s)} / 100`, '');
  L.push(`| Severity | Count |`, `| --- | --- |`);
  L.push(`| Critical | ${s.critical || 0} |`, `| High | ${s.high || 0} |`,
         `| Medium | ${s.medium || 0} |`, `| Low | ${s.low || 0} |`,
         `| **Total** | **${s.total || 0}** |`, '');
  L.push(`## Findings`, '');
  if (!list.length) L.push('No secrets found.', '');
  for (const f of list) {
    const e = f.entropy || {};
    L.push(`### ${f.severity} — ${f.name || f.pattern_id}`, '');
    L.push(`- **File:** \`${f.file}${f.line ? ':' + f.line : ''}\``);
    L.push(`- **Category:** ${f.category || 'n/a'}`);
    L.push(`- **Entropy:** ${fmtEntropy(e.score)} (${e.label || 'n/a'})${e.is_likely_real ? ', likely real' : ', likely a placeholder'}`);
    L.push(`- **Value:** \`${f.redacted_value || '***'}\``);
    if (f.in_git_history && f.commit_hash) L.push(`- **In git history:** \`${f.commit_hash}\``);
    if (f.remediation) L.push(`- **Fix:** ${f.remediation}`);
    L.push('');
  }
  L.push('---', '', '_Generated by Snitch._');
  download(L.join('\n'), `snitch-${SCAN_ID}.md`, 'text/markdown;charset=utf-8');
  toast('Exported Markdown summary.', 'ok');
};

/* SARIF 2.1.0 so the report can be uploaded to GitHub code scanning. */
window.exportSARIF = function () {
  const list = exportableFindings();
  const levelFor = (sev) => ({ CRITICAL: 'error', HIGH: 'error', MEDIUM: 'warning', LOW: 'note' }[sev] || 'note');

  const ruleIds = [...new Set(list.map((f) => f.pattern_id || f.name || 'secret'))];
  const rules = ruleIds.map((id) => {
    const sample = list.find((f) => (f.pattern_id || f.name || 'secret') === id) || {};
    return {
      id: String(id),
      name: String(sample.name || id),
      shortDescription: { text: String(sample.name || id) },
      fullDescription: { text: sample.remediation || 'Potential hardcoded credential.' },
      defaultConfiguration: { level: levelFor((sample.severity || 'LOW').toUpperCase()) },
      properties: { tags: ['security', String(sample.category || 'secret')] },
    };
  });

  const sarif = {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'Snitch', informationUri: 'https://github.com/jahanzaibmir/snitch', rules } },
      results: list.map((f) => ({
        ruleId: String(f.pattern_id || f.name || 'secret'),
        level: levelFor((f.severity || 'LOW').toUpperCase()),
        message: { text: `${f.name || 'Potential secret'} detected in ${f.file}` },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: String(f.file || '').replace(/^\/+/, '') },
            region: { startLine: Math.max(1, Number(f.line) || 1) },
          },
        }],
        properties: {
          severity: f.severity,
          entropy: (f.entropy || {}).score,
          inGitHistory: !!f.in_git_history,
        },
      })),
    }],
  };
  download(JSON.stringify(sarif, null, 2), `snitch-${SCAN_ID}.sarif`, 'application/json');
  toast('Exported SARIF for code scanning.', 'ok');
};

/* Dismissed findings are deliberately left out of every export. */
function exportableFindings() {
  return sortedFindings().filter((f) => !DISMISSED.includes(findingKey(f)));
}

function download(text, filename, mime) {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function csvCell(v) {
  if (v === null || v === undefined) return '';
  const s = String(v);
  // Neutralise spreadsheet formula injection in exported cells.
  const safe = /^[=+\-@\t\r]/.test(s) ? "'" + s : s;
  return '"' + safe.replace(/"/g, '""') + '"';
}

/* --------------------------------------------------------------- copying */

async function writeClipboard(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (_) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      return ok;
    } catch (__) { return false; }
  }
}

window.copyLink = async function (btn) {
  const ok = await writeClipboard(window.location.href);
  flashButton(btn, ok ? 'Copied' : 'Press Ctrl+C');
  toast(ok ? 'Report link copied.' : 'Could not reach the clipboard.', ok ? 'ok' : 'error');
};

window.copyText = async function (btn, text, label) {
  const ok = await writeClipboard(text);
  if (btn) {
    btn.classList.toggle('done', ok);
    setTimeout(() => btn.classList.remove('done'), 1400);
  }
  toast(ok ? label : 'Could not reach the clipboard.', ok ? 'ok' : 'error');
};

function flashButton(btn, text) {
  if (!btn) return;
  const label = btn.querySelector('span');
  if (!label) return;
  const original = label.textContent;
  label.textContent = text;
  btn.classList.add('is-done');
  setTimeout(() => { label.textContent = original; btn.classList.remove('is-done'); }, 1600);
}

/* ---------------------------------------------------------------- toasts */

function toast(message, kind = 'info', ms = 3400) {
  const stack = $('toast-stack');
  if (!stack) return;
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.innerHTML =
    `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${TOAST_ICONS[kind] || TOAST_ICONS.info}</svg>` +
    `<span>${escapeHtml(message)}</span>`;
  stack.appendChild(el);
  const close = () => {
    el.classList.add('closing');
    setTimeout(() => el.remove(), 320);
  };
  el.addEventListener('click', close);
  setTimeout(close, ms);
}

function announce(msg) {
  const el = $('live-region');
  if (el) el.textContent = msg;
}

/* ------------------------------------------------------- scroll + chrome */

function initScrollEffects() {
  const bar = $('scroll-progress');
  const nav = $('nav');
  const top = $('to-top');
  let ticking = false;
  const update = () => {
    const y = window.scrollY;
    const max = document.documentElement.scrollHeight - window.innerHeight;
    if (bar) bar.style.transform = `scaleX(${max > 0 ? Math.min(1, y / max) : 0})`;
    if (nav) nav.classList.toggle('is-scrolled', y > 8);
    if (top) top.classList.toggle('show', y > window.innerHeight * 0.6);
    ticking = false;
  };
  window.addEventListener('scroll', () => {
    if (!ticking) { ticking = true; requestAnimationFrame(update); }
  }, { passive: true });
  update();
}

window.scrollToTop = function () {
  window.scrollTo({ top: 0, behavior: reducedMotion() ? 'auto' : 'smooth' });
};

window.openShortcuts = function () { $('shortcuts').classList.remove('hidden'); };
window.closeShortcuts = function () { $('shortcuts').classList.add('hidden'); };

function bindShortcuts() {
  document.addEventListener('keydown', (e) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '');

    if (e.key === 'Escape') {
      if (!$('shortcuts').classList.contains('hidden')) return closeShortcuts();
      if (document.activeElement === $('search-input')) {
        $('search-input').value = '';
        applyFilters();
        $('search-input').blur();
      }
      return;
    }
    if (typing || e.metaKey || e.ctrlKey || e.altKey) return;

    if (e.key === '/') { e.preventDefault(); $('search-input').focus(); }
    else if (e.key === '?') { e.preventDefault(); openShortcuts(); }
    else if (e.key === 'e' || e.key === 'E') expandAll(true);
    else if (e.key === 'c' || e.key === 'C') expandAll(false);
    else if (e.key === 'y' || e.key === 'Y') copyLink(null);
    else if (SEV_KEYS[e.key] !== undefined) filterBySeverity(SEV_KEYS[e.key]);
  });
}

/* --------------------------------------------------------------- helpers */

function reducedMotion() {
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function fmtEntropy(v) {
  const n = Number(v);
  return Number.isFinite(n) ? n.toFixed(2) : '—';
}

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

/* Safe JS string literal for inline on* handlers. */
function jsStr(s) {
  return "'" + String(s ?? '')
    .replace(/\\/g, '\\\\').replace(/'/g, "\\'")
    .replace(/\n/g, '\\n').replace(/\r/g, '')
    .replace(/</g, '\\x3C').replace(/"/g, '&quot;') + "'";
}

function trimLine(s) {
  s = String(s).trim();
  return s.length > 400 ? s.slice(0, 400) + '…' : s;
}

function shortenPath(p, max) {
  p = String(p);
  if (p.length <= max) return p;
  return p.slice(0, Math.ceil(max / 2) - 1) + '…' + p.slice(-Math.floor(max / 2));
}

function fmtDate(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (isNaN(d.getTime())) return '';
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}
