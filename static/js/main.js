/* Snitch — landing page */

const $ = (id) => document.getElementById(id);
const MAX_UPLOAD_MB = 50;
const POLL_INTERVAL_MS = 900;
const POLL_TIMEOUT_MS = 15 * 60 * 1000;
const RECENT_KEY = 'snitch_recent_scans';
const RECENT_LIMIT = 6;

let pollTimer = null;
let elapsedTimer = null;
let scanStartedAt = 0;
let selectedFile = null;
let scanning = false;
let activeScanId = null;

document.addEventListener('DOMContentLoaded', () => {
  renderRecent();
  loadPatternStats();
  initReveal();
  initScrollEffects();
  initSpotlight();
  initGlobalDrop();
  initShortcuts();
});

/* The stat strip reports the real catalogue rather than a number baked
   into the markup that drifts every time a pattern is added. */
async function loadPatternStats() {
  try {
    const res = await fetch('/api/patterns');
    if (!res.ok) return;
    const data = await res.json();
    const set = (sel, value) => {
      const el = document.querySelector(sel);
      if (!el || value == null) return;
      el.dataset.count = String(value);
      // The fetch can land after a counter already settled (reduced motion, or
      // the strip was scrolled past). Correct the number that is on screen.
      if (el.dataset.done || reducedMotion()) settleCounter(el);
    };
    set('[data-stat="patterns"]', data.total);
    set('[data-stat="categories"]', Object.keys(data.categories || {}).length);
    set('[data-stat="severities"]', Object.keys(data.severities || {}).length);
  } catch (_) { /* the markup defaults stand in */ }
}

/* ------------------------------------------------------------- animation */

/* Scroll reveal — "Subtle" tier: y 12px, 350ms, power1.out, trigger near the fold. */
function initReveal() {
  const items = document.querySelectorAll('[data-reveal]');
  if (!items.length) return;

  if (reducedMotion() || !('IntersectionObserver' in window)) {
    items.forEach((el) => el.classList.add('is-visible'));
    document.querySelectorAll('[data-count]').forEach(settleCounter);
    return;
  }

  const io = new IntersectionObserver((entries) => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      entry.target.classList.add('is-visible');
      entry.target.querySelectorAll('[data-count]').forEach(animateCounter);
      if (entry.target.matches('[data-count]')) animateCounter(entry.target);
      io.unobserve(entry.target);
    }
  }, { rootMargin: '0px 0px -10% 0px', threshold: 0.01 });

  items.forEach((el) => io.observe(el));
}

function settleCounter(el) {
  el.textContent = (el.dataset.count || '0') + (el.dataset.suffix || '');
}

/* Counters ease toward their value so the stat strip lands rather than snaps. */
function animateCounter(el) {
  if (el.dataset.done) return;
  el.dataset.done = '1';
  const target = Number(el.dataset.count) || 0;
  const suffix = el.dataset.suffix || '';
  if (reducedMotion()) return settleCounter(el);

  const duration = 1100;
  const start = performance.now();
  const step = (now) => {
    const t = Math.min(1, (now - start) / duration);
    el.textContent = Math.round((1 - Math.pow(1 - t, 3)) * target) + suffix;
    if (t < 1) requestAnimationFrame(step);
    else el.textContent = target + suffix;
  };
  requestAnimationFrame(step);
}

/* Scroll progress rail, nav shadow, and the back-to-top button. */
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

function scrollToTop() {
  window.scrollTo({ top: 0, behavior: reducedMotion() ? 'auto' : 'smooth' });
}

/* Cursor-tracked spotlight on the feature cards. */
function initSpotlight() {
  if (reducedMotion() || !window.matchMedia('(hover: hover)').matches) return;
  document.querySelectorAll('[data-spotlight]').forEach((card) => {
    card.addEventListener('pointermove', (e) => {
      const r = card.getBoundingClientRect();
      card.style.setProperty('--mx', `${e.clientX - r.left}px`);
      card.style.setProperty('--my', `${e.clientY - r.top}px`);
    });
  });
}

function reducedMotion() {
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/* ---------------------------------------------------------------- toasts */

const TOAST_ICONS = {
  ok:    '<path d="M20 6 9 17l-5-5"/>',
  error: '<circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>',
  warn:  '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4M12 17h.01"/>',
  info:  '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
};

function toast(message, kind = 'info', ms = 3600) {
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
    el.addEventListener('animationend', () => el.remove(), { once: true });
    setTimeout(() => el.remove(), 400);
  };
  el.addEventListener('click', close);
  setTimeout(close, ms);
}

/* ------------------------------------------------------------------ tabs */

function switchTab(tab) {
  const isUrl = tab === 'url';
  $('tab-row').dataset.tab = tab;
  $('tab-url').classList.toggle('active', isUrl);
  $('tab-upload').classList.toggle('active', !isUrl);
  $('tab-url').setAttribute('aria-selected', String(isUrl));
  $('tab-upload').setAttribute('aria-selected', String(!isUrl));
  $('panel-url').classList.toggle('active', isUrl);
  $('panel-upload').classList.toggle('active', !isUrl);
  hideError();
}

function showError(msg) {
  const box = $('scan-error');
  box.innerHTML =
    '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/></svg>' +
    `<span>${escapeHtml(msg)}</span>`;
  box.classList.remove('hidden');
}
function hideError() { $('scan-error').classList.add('hidden'); }

/* ------------------------------------------------------------- URL input */

const URL_RE = /^(https?:\/\/|git@)?([\w.-]+\.[a-z]{2,})(\/[\w.\-/]+)+?(\.git)?\/?$/i;

function normaliseUrl(raw) {
  const v = raw.trim().replace(/\/+$/, '');
  if (!v) return '';
  if (/^(https?:\/\/|git@)/i.test(v)) return v;
  return 'https://' + v;          // let people paste "github.com/user/repo"
}

function validateUrlField() {
  const input = $('repo-url');
  const hint = $('url-hint');
  const raw = input.value.trim();
  input.classList.remove('is-valid', 'is-invalid');
  if (!raw) {
    hint.textContent = 'Public GitHub and GitLab repositories. For private code, use the upload tab.';
    return;
  }
  if (URL_RE.test(raw)) {
    input.classList.add('is-valid');
    hint.textContent = 'Looks like a repository. Press Enter to scan.';
  } else {
    input.classList.add('is-invalid');
    hint.textContent = 'That does not look like a repository URL yet.';
  }
}

async function pasteFromClipboard() {
  try {
    const text = await navigator.clipboard.readText();
    if (!text) return toast('Clipboard is empty.', 'warn');
    $('repo-url').value = text.trim();
    validateUrlField();
    $('repo-url').focus();
  } catch (_) {
    toast('Your browser blocked clipboard access. Paste with Ctrl+V.', 'warn');
  }
}

/* --------------------------------------------------------- URL repo scan */

async function startUrlScan() {
  if (scanning) return;
  hideError();

  const url = normaliseUrl($('repo-url').value);
  if (!url) return showError('Enter a repository URL first.');
  if (!/^(https?:\/\/|git@)/i.test(url)) {
    return showError('URL must start with https:// or git@ for SSH.');
  }

  scanning = true;
  showOverlay('Starting scan…', 1);
  try {
    const res = await fetch('/api/scan/url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || 'Could not start the scan.');
    rememberScan(data.scan_id, url);
    pollScan(data.scan_id);
  } catch (err) {
    scanning = false;
    hideOverlay();
    showError(err.message || 'Something went wrong.');
  }
}

/* ----------------------------------------------------------- file upload */

function handleFileSelect(e) { setSelectedFile(e.target.files && e.target.files[0]); }

/* Dropping a file anywhere on the page selects it and switches to the upload tab. */
function initGlobalDrop() {
  const zone = $('drop-zone');
  let depth = 0;

  const show = () => zone && zone.classList.add('drag');
  const hide = () => zone && zone.classList.remove('drag');

  window.addEventListener('dragenter', (e) => {
    if (!e.dataTransfer || ![...e.dataTransfer.types].includes('Files')) return;
    e.preventDefault();
    if (++depth === 1) { switchTab('upload'); show(); }
  });
  window.addEventListener('dragover', (e) => {
    if (e.dataTransfer && [...e.dataTransfer.types].includes('Files')) e.preventDefault();
  });
  window.addEventListener('dragleave', () => { if (--depth <= 0) { depth = 0; hide(); } });
  window.addEventListener('drop', (e) => {
    if (!e.dataTransfer || !e.dataTransfer.files.length) return;
    e.preventDefault();
    depth = 0; hide();
    switchTab('upload');
    setSelectedFile(e.dataTransfer.files[0]);
  });
}

function setSelectedFile(file) {
  hideError();
  selectedFile = file || null;
  const chip = $('file-selected');
  const btn = $('upload-btn');

  if (!selectedFile) {
    chip.classList.add('hidden');
    chip.innerHTML = '';
    btn.disabled = true;
    return;
  }
  if (selectedFile.size > MAX_UPLOAD_MB * 1024 * 1024) {
    selectedFile = null;
    chip.classList.add('hidden');
    chip.innerHTML = '';
    btn.disabled = true;
    return showError('File is too large. The limit is ' + MAX_UPLOAD_MB + ' MB.');
  }

  const kb = selectedFile.size / 1024;
  const size = kb >= 1024 ? (kb / 1024).toFixed(1) + ' MB' : Math.round(kb) + ' KB';
  chip.innerHTML =
    '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/></svg>' +
    '<div class="fs-info"><div class="fs-name">' + escapeHtml(selectedFile.name) + '</div>' +
    '<div class="fs-size">' + size + '</div></div>' +
    '<button class="fs-remove" onclick="clearSelectedFile()" title="Remove file" aria-label="Remove file">' +
      '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>' +
    '</button>';
  chip.classList.remove('hidden');
  btn.disabled = false;
}

function clearSelectedFile() {
  setSelectedFile(null);
  $('file-input').value = '';
}

function startUploadScan() {
  if (scanning || !selectedFile) return;
  hideError();
  scanning = true;

  const fd = new FormData();
  fd.append('file', selectedFile);
  showOverlay('Uploading file…', 2);

  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/api/scan/upload');
  xhr.upload.onprogress = (e) => {
    if (e.lengthComputable) {
      updateOverlay('Uploading file…', Math.max(2, Math.round((e.loaded / e.total) * 7)));
    }
  };
  xhr.onload = () => {
    let data = {};
    try { data = JSON.parse(xhr.responseText); } catch (_) { /* ignore */ }
    if (xhr.status >= 200 && xhr.status < 300) {
      rememberScan(data.scan_id, selectedFile.name);
      pollScan(data.scan_id);
    } else {
      scanning = false;
      hideOverlay();
      showError(data.detail || 'Upload failed.');
    }
  };
  xhr.onerror = () => {
    scanning = false;
    hideOverlay();
    showError('Network error while uploading.');
  };
  xhr.send(fd);
}

/* --------------------------------------------------------------- polling */

function pollScan(scanId) {
  activeScanId = scanId;
  const startedAt = Date.now();
  updateOverlay('Scanning…', 8);

  pollTimer = setInterval(async () => {
    if (Date.now() - startedAt > POLL_TIMEOUT_MS) {
      stopPoll(); scanning = false; hideOverlay();
      showError('Scan timed out. Try a smaller repository, or upload a ZIP of it.');
      return;
    }
    try {
      const res = await fetch('/api/status/' + scanId);
      if (res.status === 404) {
        stopPoll(); scanning = false; hideOverlay();
        showError('Scan not found. Please try again.');
        return;
      }
      const s = await res.json();
      if (s.status === 'completed') {
        stopPoll();
        updateOverlay('Scan complete, building report…', 100);
        setTimeout(() => { window.location.href = '/report/' + scanId; }, 450);
      } else if (s.status === 'failed') {
        stopPoll(); scanning = false; hideOverlay();
        showError(s.error || 'Scan failed.');
      } else {
        updateOverlay(stageTitle(s.stage), clampPct(s.progress));
        setOverlayMsg(s.message);
      }
    } catch (_) { /* transient network hiccup, keep polling */ }
  }, POLL_INTERVAL_MS);
}

function stopPoll() {
  if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
}

/* Stops waiting on this page. The scan keeps running server side. */
function cancelScan() {
  stopPoll();
  scanning = false;
  hideOverlay();
  if (activeScanId) {
    toast('Still scanning in the background. Find it under Recent scans.', 'info', 5200);
  }
}

function stageTitle(stage) {
  if (stage === 'clone') return 'Cloning repository…';
  if (stage === 'files') return 'Scanning files…';
  if (stage === 'git_history') return 'Scanning git history…';
  return 'Scanning…';
}
function clampPct(p) { return Math.max(1, Math.min(99, Number(p) || 0)); }

/* --------------------------------------------- recent scans (localStorage) */

function loadRecent() {
  try {
    const raw = JSON.parse(localStorage.getItem(RECENT_KEY));
    return Array.isArray(raw) ? raw : [];
  } catch (_) { return []; }
}

function rememberScan(id, label) {
  if (!id) return;
  let recent = loadRecent().filter((x) => x.id !== id);
  recent.unshift({ id: id, label: String(label || id), at: Date.now(), sev: null });
  recent = recent.slice(0, RECENT_LIMIT);
  try { localStorage.setItem(RECENT_KEY, JSON.stringify(recent)); } catch (_) { /* full or blocked */ }
  renderRecent();
}

function renderRecent() {
  const wrap = $('recent-scans');
  const list = $('recent-list');
  if (!wrap || !list) return;

  const recent = loadRecent();
  if (!recent.length) {
    wrap.classList.add('hidden');
    list.innerHTML = '';
    return;
  }

  wrap.classList.remove('hidden');
  list.innerHTML = recent.map((x, i) =>
    `<button class="recent-chip" style="--i:${i}" onclick="openRecent('${escapeHtml(x.id)}')" title="${escapeHtml(x.label)}">` +
      `<span class="rc-sev ${escapeHtml(x.sev || '')}"></span>` +
      `<span class="rc-label">${escapeHtml(x.label)}</span>` +
      `<span class="rc-date">${escapeHtml(fmtRecent(x.at))}</span>` +
    `</button>`
  ).join('');
}

function openRecent(id) {
  if (id && /^[a-f0-9]{12}$/.test(id)) window.location.href = '/report/' + id;
}

function clearRecentScans() {
  try { localStorage.removeItem(RECENT_KEY); } catch (_) { /* ignore */ }
  renderRecent();
  toast('Scan history cleared.', 'ok');
}

function fmtRecent(t) {
  const d = new Date(t);
  if (isNaN(d.getTime())) return '';
  return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

/* --------------------------------------------------------------- overlay */

function showOverlay(title, pct) {
  $('scan-overlay').classList.remove('hidden');
  document.body.classList.add('is-scanning');
  setOverlayMsg('');
  updateOverlay(title, pct);
  scanStartedAt = Date.now();
  clearInterval(elapsedTimer);
  elapsedTimer = setInterval(tickElapsed, 1000);
  tickElapsed();
}

function hideOverlay() {
  $('scan-overlay').classList.add('hidden');
  document.body.classList.remove('is-scanning');
  clearInterval(elapsedTimer);
}

function tickElapsed() {
  const el = $('overlay-elapsed');
  if (!el) return;
  const s = Math.floor((Date.now() - scanStartedAt) / 1000);
  el.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')} elapsed`;
}

function updateOverlay(title, pct) {
  $('overlay-stage').textContent = title;
  $('progress-fill').style.width = (pct || 0) + '%';
  $('overlay-pct').textContent = Math.round(pct || 0) + '%';
}

function setOverlayMsg(msg) {
  const el = $('overlay-msg');
  el.textContent = msg || '';
  el.classList.toggle('hidden', !msg);
}

/* ------------------------------------------------------------- shortcuts */

function initShortcuts() {
  const input = $('repo-url');
  input.addEventListener('input', validateUrlField);
  input.addEventListener('keydown', (e) => { if (e.key === 'Enter') startUrlScan(); });

  document.addEventListener('keydown', (e) => {
    const typing = /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement?.tagName || '');
    if ((e.key === 'k' && (e.metaKey || e.ctrlKey)) || (e.key === '/' && !typing)) {
      e.preventDefault();
      switchTab('url');
      input.focus();
      input.select();
    } else if (e.key === 'Escape' && scanning) {
      cancelScan();
    }
  });
}

/* --------------------------------------------------------------- helpers */

function escapeHtml(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}
