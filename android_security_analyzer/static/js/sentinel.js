/**
 * sentinel.js — NVID Android Security Intelligence
 * Theme switching · Sidebar · Toast notifications · Upload interactions
 * Animated counters · Chart helpers · History table · Report accordions
 */

/* ================================================================
   THEME
   ================================================================ */
const THEMES = ['midnight', 'emerald', 'light'];
const THEME_KEY = 'sentinel-theme';

function getSystemTheme() {
  return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'midnight';
}

function getSavedTheme() {
  return localStorage.getItem(THEME_KEY) || null;
}

function applyTheme(theme, save = true) {
  if (!THEMES.includes(theme)) theme = 'midnight';
  document.documentElement.setAttribute('data-theme', theme);
  if (save) localStorage.setItem(THEME_KEY, theme);

  // Sync all theme-btn active states
  document.querySelectorAll('.theme-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.theme === theme);
    btn.setAttribute('aria-pressed', btn.dataset.theme === theme ? 'true' : 'false');
  });

  // Sync settings-page theme-option cards
  document.querySelectorAll('.theme-option').forEach(opt => {
    opt.classList.toggle('active', opt.dataset.theme === theme);
    opt.setAttribute('aria-pressed', opt.dataset.theme === theme ? 'true' : 'false');
  });

  // Re-render any existing charts with new palette
  if (window._sentinelCharts) {
    window._sentinelCharts.forEach(chart => {
      if (typeof chart.recolorForTheme === 'function') chart.recolorForTheme(theme);
    });
  }
}

// Run before first paint to prevent flash of wrong theme
(function initTheme() {
  const saved = getSavedTheme();
  const theme = saved || getSystemTheme();
  document.documentElement.setAttribute('data-theme', theme);
  // Reveal the page (html starts visibility:hidden in CSS)
  document.documentElement.classList.add('theme-ready');
})();

/* ================================================================
   SIDEBAR
   ================================================================ */
const SIDEBAR_KEY = 'sentinel-sidebar-collapsed';

function getSidebar()    { return document.getElementById('sidebar'); }
function getMainWrap()   { return document.getElementById('mainWrap'); }
function getBackdrop()   { return document.getElementById('sidebarBackdrop'); }

function isMobile() { return window.innerWidth < 769; }

function setSidebarCollapsed(collapsed) {
  const sb = getSidebar();
  const mw = getMainWrap();
  if (!sb) return;
  if (isMobile()) {
    // On mobile: slide in/out
    sb.classList.toggle('mobile-open', !collapsed);
    getBackdrop()?.classList.toggle('active', !collapsed);
  } else {
    sb.classList.toggle('collapsed', collapsed);
    mw?.classList.toggle('sidebar-collapsed', collapsed);
    localStorage.setItem(SIDEBAR_KEY, collapsed ? '1' : '0');
  }
}

function toggleSidebar() {
  const sb = getSidebar();
  if (!sb) return;
  if (isMobile()) {
    const open = sb.classList.contains('mobile-open');
    setSidebarCollapsed(open); // collapse if open
  } else {
    const collapsed = sb.classList.contains('collapsed');
    setSidebarCollapsed(!collapsed);
  }
}

function initSidebar() {
  const sb = getSidebar();
  const mw = getMainWrap();
  if (!sb) return;

  // Restore desktop state
  if (!isMobile()) {
    const saved = localStorage.getItem(SIDEBAR_KEY);
    if (saved === '1') {
      sb.classList.add('collapsed');
      mw?.classList.add('sidebar-collapsed');
    }
  }

  // Toggle button
  document.getElementById('sidebarToggle')?.addEventListener('click', toggleSidebar);
  document.getElementById('mobileMenuBtn')?.addEventListener('click', toggleSidebar);
  getBackdrop()?.addEventListener('click', () => setSidebarCollapsed(true));

  // Close mobile sidebar on nav click
  sb.querySelectorAll('.nav-item').forEach(link => {
    link.addEventListener('click', () => {
      if (isMobile()) setSidebarCollapsed(true);
    });
  });
}

/* ================================================================
   TOAST NOTIFICATIONS
   ================================================================ */
function showToast(message, type = 'info', duration = 4500) {
  let stack = document.getElementById('flashStack');
  if (!stack) {
    stack = document.createElement('div');
    stack.id = 'flashStack';
    stack.className = 'flash-stack';
    stack.setAttribute('role', 'status');
    stack.setAttribute('aria-live', 'polite');
    document.body.appendChild(stack);
  }

  const icons = { success: '✓', error: '✕', warning: '⚠', info: 'ℹ', message: 'ℹ' };
  const toast = document.createElement('div');
  toast.className = `flash-toast ${type}`;
  toast.setAttribute('role', 'alert');
  toast.innerHTML = `
    <span class="flash-icon" aria-hidden="true">${icons[type] || icons.info}</span>
    <span class="flash-text">${escHtml(message)}</span>
    <button class="flash-close" aria-label="Dismiss notification">✕</button>
  `;

  const close = () => {
    toast.classList.add('hide');
    toast.addEventListener('animationend', () => toast.remove(), { once: true });
  };

  toast.querySelector('.flash-close').addEventListener('click', close);
  stack.appendChild(toast);

  if (duration > 0) setTimeout(close, duration);
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/* ================================================================
   ANIMATED COUNTERS
   ================================================================ */
function animateCounter(el) {
  const target = parseInt(el.dataset.count, 10);
  if (isNaN(target)) return;
  const duration = 900;
  const start = performance.now();
  const startVal = 0;

  function step(now) {
    const elapsed = now - start;
    const progress = Math.min(elapsed / duration, 1);
    // Ease out cubic
    const eased = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(startVal + (target - startVal) * eased);
    if (progress < 1) requestAnimationFrame(step);
    else el.textContent = target;
  }
  requestAnimationFrame(step);
}

function initCounters() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    // Just show final values without animation
    document.querySelectorAll('[data-count]').forEach(el => {
      el.textContent = el.dataset.count;
    });
    return;
  }

  const observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        animateCounter(entry.target);
        observer.unobserve(entry.target);
      }
    });
  }, { threshold: 0.3 });

  document.querySelectorAll('[data-count]').forEach(el => observer.observe(el));
}

/* ================================================================
   PROGRESS BARS (animated on load)
   ================================================================ */
function initProgressBars() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;

  const observer = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
      if (entry.isIntersecting) {
        const fill = entry.target;
        const target = fill.dataset.width || fill.style.width;
        fill.style.width = '0%';
        requestAnimationFrame(() => {
          fill.style.transition = 'width 1.2s cubic-bezier(0.4,0,0.2,1)';
          fill.style.width = target;
        });
        observer.unobserve(fill);
      }
    });
  }, { threshold: 0.2 });

  document.querySelectorAll('.ba-fill').forEach(el => {
    const w = el.style.width;
    if (w) {
      el.dataset.width = w;
      el.style.width = '0%';
      observer.observe(el);
    }
  });
}

/* ================================================================
   REPORT SECTION ACCORDIONS
   ================================================================ */
function initReportAccordions() {
  document.querySelectorAll('.report-section-header').forEach(header => {
    const section = header.closest('.report-section');
    if (!section) return;

    header.setAttribute('role', 'button');
    header.setAttribute('tabindex', '0');

    const toggle = () => section.classList.toggle('collapsed');
    header.addEventListener('click', toggle);
    header.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
    });
  });

  // Feature blocks (feat-block-header)
  document.querySelectorAll('.feat-block-header').forEach(header => {
    const block = header.closest('.feat-block');
    if (!block) return;

    header.setAttribute('role', 'button');
    header.setAttribute('tabindex', '0');

    const toggle = () => block.classList.toggle('open');
    header.addEventListener('click', toggle);
    header.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
    });
  });
}

/* ================================================================
   UPLOAD ZONE
   ================================================================ */
function initUploadZone() {
  const zone = document.getElementById('uploadZone');
  const input = document.getElementById('apkInput');
  const preview = document.getElementById('filePreview');
  const previewName = document.getElementById('previewName');
  const previewSize = document.getElementById('previewSize');
  const previewStatus = document.getElementById('previewStatus');
  const analyzeBtn = document.getElementById('analyzeBtn');
  const clearBtn = document.getElementById('clearFileBtn');

  if (!zone || !input) return;

  const MAX_SIZE = 100 * 1024 * 1024; // 100 MB

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / 1048576).toFixed(1) + ' MB';
  }

  function validateFile(file) {
    if (!file) return null;
    const ext = file.name.split('.').pop().toLowerCase();
    if (ext !== 'apk') return { valid: false, reason: 'Only .apk files are accepted' };
    if (file.size > MAX_SIZE) return { valid: false, reason: 'File exceeds 100 MB limit' };
    if (file.size === 0) return { valid: false, reason: 'File appears to be empty' };
    return { valid: true };
  }

  function showFile(file) {
    if (!file || !preview) return;
    const result = validateFile(file);
    previewName.textContent = file.name;
    previewSize.textContent = formatBytes(file.size);
    if (result.valid) {
      previewStatus.textContent = 'Ready';
      previewStatus.className = 'file-preview-status valid';
      if (analyzeBtn) analyzeBtn.disabled = false;
    } else {
      previewStatus.textContent = result.reason;
      previewStatus.className = 'file-preview-status invalid';
      if (analyzeBtn) analyzeBtn.disabled = true;
    }
    preview.classList.add('visible');
  }

  function clearFile() {
    input.value = '';
    if (preview) preview.classList.remove('visible');
    if (analyzeBtn) analyzeBtn.disabled = true;
  }

  // Click zone → trigger file picker
  zone.addEventListener('click', e => {
    if (e.target === clearBtn || clearBtn?.contains(e.target)) return;
    input.click();
  });

  input.addEventListener('change', () => {
    if (input.files[0]) showFile(input.files[0]);
  });

  clearBtn?.addEventListener('click', e => {
    e.stopPropagation();
    clearFile();
  });

  // Drag & Drop
  zone.addEventListener('dragover', e => {
    e.preventDefault();
    zone.classList.add('dragover');
  });
  zone.addEventListener('dragleave', e => {
    if (!zone.contains(e.relatedTarget)) zone.classList.remove('dragover');
  });
  zone.addEventListener('drop', e => {
    e.preventDefault();
    zone.classList.remove('dragover');
    const file = e.dataTransfer.files[0];
    if (file) {
      // Create a DataTransfer to assign to the file input
      try {
        const dt = new DataTransfer();
        dt.items.add(file);
        input.files = dt.files;
      } catch (_) {
        // Safari fallback: just show the preview
      }
      showFile(file);
    }
  });

  // Keyboard accessibility for zone
  zone.setAttribute('tabindex', '0');
  zone.setAttribute('role', 'button');
  zone.setAttribute('aria-label', 'Upload APK file. Click or drag and drop.');
  zone.addEventListener('keydown', e => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); }
  });
}

/* ================================================================
   SCAN OVERLAY (indeterminate progress while analyzing)
   ================================================================ */
function initScanOverlay() {
  const form = document.getElementById('uploadForm');
  const overlay = document.getElementById('scanOverlay');
  const stageEl = document.getElementById('scanStage');
  const analyzeBtn = document.getElementById('analyzeBtn');

  if (!form || !overlay) return;

  const STAGES = [
    'Validating APK structure…',
    'Extracting application metadata…',
    'Analyzing permissions and components…',
    'Scanning bytecode for API calls…',
    'Running classifier…',
    'Preparing security report…',
  ];

  let stageIdx = 0;
  let stageTimer = null;

  function advanceStage() {
    if (stageIdx < STAGES.length - 1) stageIdx++;
    if (stageEl) stageEl.textContent = STAGES[stageIdx];
  }

  form.addEventListener('submit', e => {
    const input = document.getElementById('apkInput');
    if (!input || !input.files[0]) return; // let HTML5 validation handle it

    const result = validateUploadedFile(input.files[0]);
    if (!result.valid) {
      e.preventDefault();
      showToast(result.reason, 'error');
      return;
    }

    // Show overlay
    overlay.classList.add('active');
    if (stageEl) stageEl.textContent = STAGES[0];
    stageIdx = 0;

    // Disable button to prevent double-submit
    if (analyzeBtn) {
      analyzeBtn.disabled = true;
      analyzeBtn.innerHTML = `<span class="spinner"></span> Analyzing…`;
    }

    // Cycle through stage labels
    stageTimer = setInterval(advanceStage, 2200);
  });

  function validateUploadedFile(file) {
    const ext = file.name.split('.').pop().toLowerCase();
    if (ext !== 'apk') return { valid: false, reason: 'Only .apk files are accepted.' };
    if (file.size === 0) return { valid: false, reason: 'The file appears to be empty.' };
    if (file.size > 100 * 1024 * 1024) return { valid: false, reason: 'File exceeds 100 MB limit.' };
    return { valid: true };
  }

  // Allow closing overlay via Escape (in case of navigating away)
  document.addEventListener('keydown', e => {
    if (e.key === 'Escape' && overlay.classList.contains('active')) {
      overlay.classList.remove('active');
      clearInterval(stageTimer);
      if (analyzeBtn) { analyzeBtn.disabled = false; analyzeBtn.innerHTML = '<span>🔍</span> Analyze APK'; }
    }
  });
}

/* ================================================================
   BATCH UPLOAD FILE LIST
   ================================================================ */
function initBatchUpload() {
  const zone = document.getElementById('batchUploadZone');
  const input = document.getElementById('batchInput');
  const listEl = document.getElementById('batchFileList');
  const countEl = document.getElementById('batchCount');
  const analyzeBtn = document.getElementById('batchAnalyzeBtn');
  const clearAllBtn = document.getElementById('batchClearAll');

  if (!zone || !input) return;

  let selectedFiles = [];
  const MAX_SIZE = 100 * 1024 * 1024;

  function formatBytes(b) {
    if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
    return (b / 1048576).toFixed(1) + ' MB';
  }

  function renderList() {
    if (!listEl) return;
    listEl.innerHTML = '';

    if (selectedFiles.length === 0) {
      listEl.innerHTML = '<p class="text-muted text-sm" style="padding:8px 0">No files selected yet.</p>';
      if (analyzeBtn) analyzeBtn.disabled = true;
      if (countEl) countEl.textContent = '0 files';
      return;
    }

    const validCount = selectedFiles.filter(f => f._valid).length;
    if (countEl) countEl.textContent = `${selectedFiles.length} file${selectedFiles.length !== 1 ? 's' : ''} (${validCount} valid)`;
    if (analyzeBtn) analyzeBtn.disabled = validCount === 0;

    selectedFiles.forEach((file, idx) => {
      const item = document.createElement('div');
      item.className = 'batch-file-item' + (file._valid ? '' : ' invalid');
      item.innerHTML = `
        <span style="font-size:20px;flex-shrink:0">📦</span>
        <span class="batch-file-name" title="${escHtml(file.name)}">${escHtml(file.name)}</span>
        <span class="batch-file-size">${formatBytes(file.size)}</span>
        ${file._valid
          ? '<span class="badge badge-ok">APK</span>'
          : `<span class="badge badge-critical" title="${escHtml(file._reason)}">Invalid</span>`}
        <button class="batch-file-remove" aria-label="Remove ${escHtml(file.name)}" data-idx="${idx}">✕</button>
      `;
      listEl.appendChild(item);
    });

    // Remove buttons
    listEl.querySelectorAll('.batch-file-remove').forEach(btn => {
      btn.addEventListener('click', () => {
        selectedFiles.splice(parseInt(btn.dataset.idx, 10), 1);
        syncInputFiles();
        renderList();
      });
    });
  }

  function syncInputFiles() {
    try {
      const dt = new DataTransfer();
      selectedFiles.filter(f => f._valid).forEach(f => dt.items.add(f));
      input.files = dt.files;
    } catch (_) {}
  }

  function addFiles(fileList) {
    Array.from(fileList).forEach(file => {
      const ext = file.name.split('.').pop().toLowerCase();
      const valid = ext === 'apk' && file.size > 0 && file.size <= MAX_SIZE;
      const reason = ext !== 'apk' ? 'Not an APK' : file.size === 0 ? 'Empty file' : file.size > MAX_SIZE ? 'Too large' : '';
      // Avoid duplicates by name
      if (!selectedFiles.find(f => f.name === file.name)) {
        file._valid = valid;
        file._reason = reason;
        selectedFiles.push(file);
      }
    });
    syncInputFiles();
    renderList();
  }

  zone.addEventListener('click', e => {
    if (e.target === clearAllBtn || clearAllBtn?.contains(e.target)) return;
    input.click();
  });
  zone.setAttribute('tabindex', '0');
  zone.setAttribute('role', 'button');
  zone.addEventListener('keydown', e => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); }
  });

  input.addEventListener('change', () => {
    if (input.files.length) addFiles(input.files);
  });

  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('dragover'); });
  zone.addEventListener('dragleave', e => { if (!zone.contains(e.relatedTarget)) zone.classList.remove('dragover'); });
  zone.addEventListener('drop', e => {
    e.preventDefault();
    zone.classList.remove('dragover');
    if (e.dataTransfer.files.length) addFiles(e.dataTransfer.files);
  });

  clearAllBtn?.addEventListener('click', e => {
    e.stopPropagation();
    selectedFiles = [];
    input.value = '';
    renderList();
  });

  // Scan overlay for batch
  const batchForm = document.getElementById('batchForm');
  const batchOverlay = document.getElementById('scanOverlay');
  batchForm?.addEventListener('submit', e => {
    const validCount = selectedFiles.filter(f => f._valid).length;
    if (validCount === 0) {
      e.preventDefault();
      showToast('Please add at least one valid .apk file.', 'error');
      return;
    }
    if (batchOverlay) batchOverlay.classList.add('active');
    if (analyzeBtn) { analyzeBtn.disabled = true; analyzeBtn.innerHTML = '<span class="spinner"></span> Scanning…'; }
  });

  renderList();
}

/* ================================================================
   HISTORY TABLE: search, sort, filter
   ================================================================ */
function initHistoryTable() {
  const table = document.getElementById('historyTable');
  if (!table) return;

  const tbody = table.querySelector('tbody');
  const rows  = Array.from(tbody?.querySelectorAll('tr[data-risk]') || []);
  if (!rows.length) return;

  const searchInput = document.getElementById('historySearch');
  const filterBtns  = document.querySelectorAll('.filter-chip[data-risk]');
  let activeFilter  = 'all';

  function getRowText(row) {
    return row.textContent.toLowerCase();
  }

  function applyFilters() {
    const q = searchInput ? searchInput.value.toLowerCase().trim() : '';
    rows.forEach(row => {
      const riskLevel = (row.dataset.risk || '').toLowerCase();
      const text = getRowText(row);
      const matchesFilter = activeFilter === 'all' || riskLevel === activeFilter;
      const matchesSearch = !q || text.includes(q);
      row.style.display = (matchesFilter && matchesSearch) ? '' : 'none';
    });
    updateEmptyState();
  }

  function updateEmptyState() {
    const visibleRows = rows.filter(r => r.style.display !== 'none');
    let noResultsRow = tbody.querySelector('.no-results-row');
    if (visibleRows.length === 0) {
      if (!noResultsRow) {
        noResultsRow = document.createElement('tr');
        noResultsRow.className = 'no-results-row';
        noResultsRow.innerHTML = `<td colspan="8" style="text-align:center;padding:32px;color:var(--text-muted);font-size:0.875rem">No matching scans found.</td>`;
        tbody.appendChild(noResultsRow);
      }
    } else {
      noResultsRow?.remove();
    }
  }

  searchInput?.addEventListener('input', applyFilters);

  filterBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      activeFilter = btn.dataset.risk || 'all';
      filterBtns.forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      applyFilters();
    });
  });

  // Column sorting
  table.querySelectorAll('th[data-sort]').forEach(th => {
    th.addEventListener('click', () => {
      const key  = th.dataset.sort;
      const desc = th.classList.contains('asc');
      table.querySelectorAll('th[data-sort]').forEach(t => t.classList.remove('asc', 'desc'));
      th.classList.add(desc ? 'desc' : 'asc');

      const sorted = [...rows].sort((a, b) => {
        const aVal = a.querySelector(`td[data-${key}]`)?.dataset[key] ?? a.cells[thIndex(table, th)]?.textContent ?? '';
        const bVal = b.querySelector(`td[data-${key}]`)?.dataset[key] ?? b.cells[thIndex(table, th)]?.textContent ?? '';
        const aNum = parseFloat(aVal);
        const bNum = parseFloat(bVal);
        if (!isNaN(aNum) && !isNaN(bNum)) return desc ? aNum - bNum : bNum - aNum;
        return desc ? aVal.localeCompare(bVal) : bVal.localeCompare(aVal);
      });

      sorted.forEach(row => tbody.appendChild(row));
    });
  });
}

function thIndex(table, th) {
  return Array.from(table.querySelectorAll('th')).indexOf(th);
}

/* ================================================================
   MODAL (clear history confirmation)
   ================================================================ */
function initModals() {
  document.querySelectorAll('[data-modal-open]').forEach(btn => {
    const modalId = btn.dataset.modalOpen;
    const modal   = document.getElementById(modalId);
    if (!modal) return;

    btn.addEventListener('click', () => {
      modal.classList.add('active');
      modal.querySelector('[autofocus]')?.focus();
    });

    modal.addEventListener('click', e => {
      if (e.target === modal) modal.classList.remove('active');
    });

    modal.querySelectorAll('[data-modal-close]').forEach(closeBtn => {
      closeBtn.addEventListener('click', () => modal.classList.remove('active'));
    });
  });

  document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
      document.querySelectorAll('.modal-overlay.active').forEach(m => m.classList.remove('active'));
    }
  });
}

/* ================================================================
   COPY TO CLIPBOARD
   ================================================================ */
function initCopyButtons() {
  document.querySelectorAll('[data-copy]').forEach(btn => {
    btn.addEventListener('click', async () => {
      const text = btn.dataset.copy;
      try {
        await navigator.clipboard.writeText(text);
        const orig = btn.textContent;
        btn.textContent = 'Copied!';
        setTimeout(() => { btn.textContent = orig; }, 1800);
      } catch (_) {
        showToast('Could not copy to clipboard.', 'error');
      }
    });
  });
}

/* ================================================================
   CHART HELPERS
   Provides theme-aware color accessors and chart factory functions.
   ================================================================ */
window._sentinelCharts = [];

function getCSSVar(name) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

function getThemeChartColors() {
  return {
    critical: getCSSVar('--risk-critical'),
    high:     getCSSVar('--risk-high'),
    medium:   getCSSVar('--risk-medium'),
    low:      getCSSVar('--risk-low'),
    info:     getCSSVar('--risk-info'),
    accent:   getCSSVar('--accent-primary'),
    violet:   getCSSVar('--accent-violet'),
    border:   getCSSVar('--border-subtle'),
    text:     getCSSVar('--text-muted'),
    bg:       getCSSVar('--bg-panel'),
  };
}

function baseChartDefaults() {
  const c = getThemeChartColors();
  return {
    plugins: {
      legend: {
        labels: { color: c.text, font: { family: "'Inter', sans-serif", size: 12 }, padding: 16 }
      },
      tooltip: {
        backgroundColor: getCSSVar('--bg-card'),
        titleColor: getCSSVar('--text-primary'),
        bodyColor: getCSSVar('--text-secondary'),
        borderColor: getCSSVar('--border-muted'),
        borderWidth: 1,
        padding: 12,
        cornerRadius: 8,
      }
    },
    animation: {
      duration: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : 700,
    }
  };
}

/**
 * Create a doughnut chart for risk distribution.
 * @param {string} canvasId
 * @param {{ critical:number, high:number, medium:number, low:number }} data
 */
function createRiskDoughnut(canvasId, data) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || typeof Chart === 'undefined') return null;

  const c = getThemeChartColors();
  const chart = new Chart(canvas, {
    type: 'doughnut',
    data: {
      labels: ['Critical', 'High', 'Medium', 'Low / Benign'],
      datasets: [{
        data: [data.critical || 0, data.high || 0, data.medium || 0, data.low || 0],
        backgroundColor: [c.critical, c.high, c.medium, c.low],
        borderColor:      getCSSVar('--bg-card'),
        borderWidth: 3,
        hoverOffset: 6,
      }]
    },
    options: {
      ...baseChartDefaults(),
      cutout: '68%',
      plugins: {
        ...baseChartDefaults().plugins,
        legend: {
          position: 'bottom',
          labels: { ...baseChartDefaults().plugins.legend.labels, usePointStyle: true, pointStyleWidth: 8 }
        }
      },
      responsive: true,
      maintainAspectRatio: false,
    }
  });

  chart.recolorForTheme = () => {
    const nc = getThemeChartColors();
    chart.data.datasets[0].backgroundColor = [nc.critical, nc.high, nc.medium, nc.low];
    chart.data.datasets[0].borderColor = getCSSVar('--bg-card');
    chart.options.plugins.legend.labels.color = nc.text;
    chart.options.plugins.tooltip.backgroundColor = getCSSVar('--bg-card');
    chart.options.plugins.tooltip.titleColor = getCSSVar('--text-primary');
    chart.options.plugins.tooltip.bodyColor = getCSSVar('--text-secondary');
    chart.options.plugins.tooltip.borderColor = getCSSVar('--border-muted');
    chart.update('none');
  };

  window._sentinelCharts.push(chart);
  return chart;
}

/**
 * Create a bar chart for daily scan activity.
 * @param {string} canvasId
 * @param {{ labels: string[], values: number[] }} data
 */
function createActivityBar(canvasId, data) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || typeof Chart === 'undefined') return null;

  const c = getThemeChartColors();
  const chart = new Chart(canvas, {
    type: 'bar',
    data: {
      labels: data.labels || [],
      datasets: [{
        label: 'Scans',
        data: data.values || [],
        backgroundColor: c.accent + 'aa',
        borderColor: c.accent,
        borderWidth: 1,
        borderRadius: 4,
        borderSkipped: false,
      }]
    },
    options: {
      ...baseChartDefaults(),
      scales: {
        x: {
          grid: { color: getCSSVar('--border-subtle'), drawBorder: false },
          ticks: { color: c.text, font: { size: 11 }, maxRotation: 0 }
        },
        y: {
          grid: { color: getCSSVar('--border-subtle'), drawBorder: false },
          ticks: { color: c.text, font: { size: 11 }, stepSize: 1, precision: 0 },
          beginAtZero: true,
        }
      },
      responsive: true,
      maintainAspectRatio: false,
    }
  });

  chart.recolorForTheme = () => {
    const nc = getThemeChartColors();
    chart.data.datasets[0].backgroundColor = nc.accent + 'aa';
    chart.data.datasets[0].borderColor = nc.accent;
    chart.options.scales.x.grid.color = getCSSVar('--border-subtle');
    chart.options.scales.x.ticks.color = nc.text;
    chart.options.scales.y.grid.color = getCSSVar('--border-subtle');
    chart.options.scales.y.ticks.color = nc.text;
    chart.options.plugins.tooltip.backgroundColor = getCSSVar('--bg-card');
    chart.update('none');
  };

  window._sentinelCharts.push(chart);
  return chart;
}

/**
 * Create a horizontal bar chart for SHAP feature contributions.
 * @param {string} canvasId
 * @param {{ labels:string[], values:number[], directions:string[] }} data
 */
function createSHAPChart(canvasId, data) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || typeof Chart === 'undefined') return null;

  const c = getThemeChartColors();
  const colors = data.directions.map(d => d === 'increases risk' ? c.critical + 'cc' : c.low + 'cc');
  const borders = data.directions.map(d => d === 'increases risk' ? c.critical : c.low);

  const chart = new Chart(canvas, {
    type: 'bar',
    data: {
      labels: data.labels || [],
      datasets: [{
        label: 'SHAP contribution',
        data: data.values || [],
        backgroundColor: colors,
        borderColor: borders,
        borderWidth: 1,
        borderRadius: 3,
      }]
    },
    options: {
      ...baseChartDefaults(),
      indexAxis: 'y',
      scales: {
        x: {
          grid: { color: getCSSVar('--border-subtle'), drawBorder: false },
          ticks: { color: c.text, font: { size: 10 } }
        },
        y: {
          grid: { display: false },
          ticks: { color: getCSSVar('--text-secondary'), font: { size: 11 } }
        }
      },
      plugins: {
        ...baseChartDefaults().plugins,
        legend: { display: false }
      },
      responsive: true,
      maintainAspectRatio: false,
    }
  });

  chart.recolorForTheme = () => {
    const nc = getThemeChartColors();
    const nc2 = data.directions.map(d => d === 'increases risk' ? nc.critical + 'cc' : nc.low + 'cc');
    const nb  = data.directions.map(d => d === 'increases risk' ? nc.critical : nc.low);
    chart.data.datasets[0].backgroundColor = nc2;
    chart.data.datasets[0].borderColor = nb;
    chart.options.scales.x.grid.color = getCSSVar('--border-subtle');
    chart.options.scales.x.ticks.color = nc.text;
    chart.options.scales.y.ticks.color = getCSSVar('--text-secondary');
    chart.options.plugins.tooltip.backgroundColor = getCSSVar('--bg-card');
    chart.update('none');
  };

  window._sentinelCharts.push(chart);
  return chart;
}

/* ================================================================
   SETTINGS PAGE
   ================================================================ */
function initSettingsPage() {
  document.querySelectorAll('.theme-option').forEach(opt => {
    opt.setAttribute('role', 'radio');
    opt.setAttribute('tabindex', '0');

    const apply = () => applyTheme(opt.dataset.theme);
    opt.addEventListener('click', apply);
    opt.addEventListener('keydown', e => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); apply(); }
    });
  });

  // Mark currently active on page load
  const cur = getSavedTheme() || getSystemTheme();
  applyTheme(cur, false);
}

/* ================================================================
   THEME BUTTONS (topbar)
   ================================================================ */
function initThemeButtons() {
  document.querySelectorAll('.theme-btn').forEach(btn => {
    btn.setAttribute('role', 'radio');
    btn.setAttribute('title', btn.dataset.theme.charAt(0).toUpperCase() + btn.dataset.theme.slice(1) + ' theme');
    btn.addEventListener('click', () => applyTheme(btn.dataset.theme));
  });
}

/* ================================================================
   FLASH MESSAGES passed from Flask via data attribute
   ================================================================ */
function renderServerFlashes() {
  const container = document.getElementById('serverFlashes');
  if (!container) return;

  container.querySelectorAll('[data-flash]').forEach(el => {
    const msg  = el.dataset.flash;
    const type = el.dataset.type || 'info';
    if (msg) showToast(msg, type, 5000);
  });
}

/* ================================================================
   FOCUS TRAP for modals (accessibility)
   ================================================================ */
function trapFocus(modal) {
  const focusable = modal.querySelectorAll(
    'a[href],button:not([disabled]),textarea,input,select,[tabindex]:not([tabindex="-1"])'
  );
  if (!focusable.length) return;
  const first = focusable[0];
  const last  = focusable[focusable.length - 1];

  modal.addEventListener('keydown', e => {
    if (e.key !== 'Tab') return;
    if (e.shiftKey) {
      if (document.activeElement === first) { last.focus(); e.preventDefault(); }
    } else {
      if (document.activeElement === last) { first.focus(); e.preventDefault(); }
    }
  });
}

/* ================================================================
   BATCH RESULTS TABLE (search + sort, no server round-trip)
   ================================================================ */
function initBatchResultsTable() {
  const table = document.getElementById('batchResultsTable');
  if (!table) return;

  const tbody  = table.querySelector('tbody');
  const rows   = Array.from(tbody?.querySelectorAll('tr[data-pkg]') || []);
  const search = document.getElementById('batchSearch');

  if (!rows.length) return;

  search?.addEventListener('input', () => {
    const q = search.value.toLowerCase();
    rows.forEach(row => {
      row.style.display = !q || row.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
  });

  table.querySelectorAll('th[data-sort]').forEach(th => {
    th.addEventListener('click', () => {
      const key  = th.dataset.sort;
      const desc = th.classList.contains('asc');
      table.querySelectorAll('th[data-sort]').forEach(t => t.classList.remove('asc','desc'));
      th.classList.add(desc ? 'desc' : 'asc');

      const col = Array.from(table.querySelectorAll('th')).indexOf(th);
      const sorted = [...rows].sort((a, b) => {
        const av = a.cells[col]?.dataset?.val ?? a.cells[col]?.textContent ?? '';
        const bv = b.cells[col]?.dataset?.val ?? b.cells[col]?.textContent ?? '';
        const an = parseFloat(av), bn = parseFloat(bv);
        if (!isNaN(an) && !isNaN(bn)) return desc ? an - bn : bn - an;
        return desc ? av.localeCompare(bv) : bv.localeCompare(av);
      });
      sorted.forEach(row => tbody.appendChild(row));
    });
  });
}

/* ================================================================
   BOOT
   ================================================================ */
document.addEventListener('DOMContentLoaded', () => {
  // Theme
  const saved = getSavedTheme() || getSystemTheme();
  applyTheme(saved, false);

  // Layout
  initSidebar();
  initThemeButtons();
  initModals();
  initCopyButtons();
  initCounters();
  initProgressBars();
  initReportAccordions();

  // Upload pages
  initUploadZone();
  initScanOverlay();
  initBatchUpload();

  // Data tables
  initHistoryTable();
  initBatchResultsTable();

  // Settings page
  initSettingsPage();

  // Server-rendered flash messages
  renderServerFlashes();

  // Focus traps for any open modals
  document.querySelectorAll('.modal-overlay.active').forEach(trapFocus);
  document.querySelectorAll('[data-modal-open]').forEach(btn => {
    const modal = document.getElementById(btn.dataset.modalOpen);
    if (modal) {
      const origOpen = modal.classList.contains;
      modal.addEventListener('transitionend', () => {
        if (modal.classList.contains('active')) trapFocus(modal);
      });
    }
  });

  // Respect system theme change at runtime
  window.matchMedia('(prefers-color-scheme: light)').addEventListener('change', e => {
    if (!getSavedTheme()) applyTheme(e.matches ? 'light' : 'midnight', false);
  });
});
