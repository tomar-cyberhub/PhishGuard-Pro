/**
 * PhishGuard Pro - Application Controller
 */

document.addEventListener('DOMContentLoaded', () => {
  let isServerConnected = false;
  let currentResult = null;
  let originalInput = null;
  let generation = 0;
  const maxEmailBytes = 1_048_576;

  function invalidateResults() {
    generation++;
    originalInput = null;
    currentResult = null;
    resultsContainer.style.display = 'none';
  }

  // DOM Elements
  const rawEmailInput = document.getElementById('raw-email-input');
  const analyzeBtn = document.getElementById('analyze-btn');
  const sampleSelect = document.getElementById('sample-select');
  const fileInput = document.getElementById('file-input');
  const dropzone = document.getElementById('dropzone');
  const clearBtn = document.getElementById('clear-btn');
  const themeToggle = document.getElementById('theme-toggle');
  const serverPill = document.getElementById('server-pill');
  const resultsContainer = document.getElementById('results-section');

  let savedTheme = 'light';
  try {
    savedTheme = localStorage.getItem('phishguard-theme') || 'light';
  } catch (_) {}
  document.body.setAttribute('data-theme', savedTheme === 'dark' ? 'dark' : 'light');
  if (themeToggle) themeToggle.textContent = savedTheme === 'dark' ? '☀️ Light' : '🌙 Dark';

  // Check backend server availability
  checkServerHealth();

  // Populate sample dropdown
  populateSamples();

  // Event Listeners
  rawEmailInput.addEventListener('input', invalidateResults);
  analyzeBtn.addEventListener('click', () => runAnalysis());
  clearBtn.addEventListener('click', () => clearAll());
  sampleSelect.addEventListener('change', (e) => loadSample(e.target.value));

  // Tab switching
  document.querySelectorAll('.tab-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab-pane').forEach(p => p.classList.remove('active'));

      btn.classList.add('active');
      const targetPane = document.getElementById(btn.getAttribute('data-tab'));
      if (targetPane) targetPane.classList.add('active');
    });
  });

  // Drag and drop handlers
  if (dropzone) {
    dropzone.addEventListener('click', () => fileInput.click());
    dropzone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropzone.classList.add('dragover');
    });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
    dropzone.addEventListener('drop', (e) => {
      e.preventDefault();
      dropzone.classList.remove('dragover');
      if (e.dataTransfer.files.length > 0) {
        readFile(e.dataTransfer.files[0]);
      }
    });
  }

  if (fileInput) {
    fileInput.addEventListener('change', (e) => {
      if (e.target.files.length > 0) {
        readFile(e.target.files[0]);
      }
    });
  }

  // Theme toggle
  if (themeToggle) {
    themeToggle.addEventListener('click', () => {
      const nextTheme = document.body.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.body.setAttribute('data-theme', nextTheme);
      themeToggle.textContent = nextTheme === 'dark' ? '☀️ Light' : '🌙 Dark';
      try { localStorage.setItem('phishguard-theme', nextTheme); } catch (_) {}
    });
  }

  // Export buttons
  document.getElementById('export-stix-btn')?.addEventListener('click', () => {
    if (currentResult) ExportUtils.exportStixJson(currentResult);
  });
  document.getElementById('export-csv-btn')?.addEventListener('click', () => {
    if (currentResult) ExportUtils.exportCsvIocs(currentResult);
  });
  document.getElementById('export-html-btn')?.addEventListener('click', () => {
    if (currentResult) ExportUtils.exportIncidentReportHtml(currentResult);
  });
  document.getElementById('copy-iocs-btn')?.addEventListener('click', () => {
    if (currentResult) {
      navigator.clipboard.writeText(currentResult.extractedIocs.join('\n'));
      showToast('IOCs copied to clipboard!', 'success');
    }
  });

  // Load sample 1 by default for instant delight
  setTimeout(() => {
    if (!generation && !rawEmailInput.value) loadSample('m365');
  }, 100);

  // Core Functions
  async function checkServerHealth() {
    serverPill.textContent = 'Client Engine Active';
    const location = window.location;
    if (location?.protocol !== 'http:' || !['127.0.0.1', 'localhost'].includes(location.hostname)) return;
    try {
      const res = await fetch('/api/health', { redirect: 'error' });
      if (res.ok && (await res.json()).service === 'PhishGuard Pro Engine') {
        isServerConnected = true;
        serverPill.innerHTML = '<span class="status-dot"></span> Java 21+ Engine Online';
        serverPill.style.color = '#34d399';
      }
    } catch (e) {
      isServerConnected = false;
      serverPill.innerHTML = '<span class="status-dot" style="background:#06b6d4;box-shadow:0 0 8px #06b6d4;"></span> Client Engine Active';
      serverPill.style.color = '#38bdf8';
    }
  }

  function populateSamples() {
    sampleSelect.innerHTML = '<option value="">-- Choose Sample Threat Scenario --</option>';
    window.EMAIL_SAMPLES.forEach(s => {
      const opt = document.createElement('option');
      opt.value = s.id;
      opt.textContent = `${s.name} [${s.category}]`;
      sampleSelect.appendChild(opt);
    });
  }

  function loadSample(sampleId) {
    if (!sampleId) return;
    const sample = window.EMAIL_SAMPLES.find(s => s.id === sampleId);
    if (sample) {
      originalInput = sample.content;
      rawEmailInput.value = originalInput;
      sampleSelect.value = sampleId;
      showToast(`Loaded: ${sample.name}`, 'info');
      runAnalysis();
    }
  }

  function readFile(file) {
    invalidateResults();
    if (file.size > maxEmailBytes) {
      showToast('Email input exceeds the 1 MiB limit.', 'danger');
      return;
    }
    const request = generation;
    const reader = new FileReader();
    reader.onerror = reader.onabort = () => {
      if (request === generation) showToast('Could not read email file.', 'danger');
    };
    reader.onload = (e) => {
      if (request !== generation) return;
      originalInput = e.target.result;
      rawEmailInput.value = originalInput;
      showToast(`Loaded ${file.name} (${Math.round(file.size / 1024)} KB)`, 'success');
      runAnalysis();
    };
    reader.readAsText(file);
  }

  async function runAnalysis() {
    const raw = originalInput ?? rawEmailInput.value;
    const request = ++generation;
    currentResult = null;
    resultsContainer.style.display = 'none';
    if (raw.length > maxEmailBytes || (raw.length > maxEmailBytes / 3 && new TextEncoder().encode(raw).length > maxEmailBytes)) {
      showToast('Email input exceeds the 1 MiB limit.', 'danger');
      return;
    }
    if (!raw.trim()) {
      showToast('Please paste an email or choose a sample to analyze.', 'warning');
      return;
    }

    showToast('Analyzing threat vectors...', 'info');

    try {
      let result;
      if (isServerConnected) {
        try {
          const res = await fetch('/api/analyze', {
            method: 'POST',
            redirect: 'error',
            headers: { 'Content-Type': 'text/plain; charset=UTF-8' },
            body: raw
          });
          if (!res.ok) throw new Error('Server returned ' + res.status);
          result = await res.json();
        } catch (err) {
          if (request !== generation) return;
          console.warn('Server analysis failed', err);
          showToast('Server unavailable. Running browser analysis.', 'warning');
        }
      }
      if (!result) result = await ClientAnalyzer.analyze(raw);
      if (request !== generation) return;
      renderResults(result);
      currentResult = result;
      resultsContainer.style.display = 'block';
      resultsContainer.scrollIntoView({ behavior: 'smooth', block: 'start' });
      showToast(`Analysis Complete: ${result.threatLevel}`, result.overallScore >= 70 ? 'danger' : 'success');
    } catch (e) {
      if (request !== generation) return;
      console.error(e);
      showToast('Analysis error: ' + e.message, 'danger');
    }
  }

  function renderResults(res) {
    // 1. Overview & Gauge
    Charts.updateGauge(res.overallScore, res.threatLevel);
    Charts.updateSubScores(res.headerScore, res.urlScore, res.contentScore, res.attachmentScore);

    document.getElementById('summary-text').textContent = res.summary;
    document.getElementById('meta-subject').textContent = res.subject || '(None)';
    document.getElementById('meta-from').textContent = res.from || '(None)';
    document.getElementById('meta-to').textContent = res.to || '(None)';
    document.getElementById('meta-returnpath').textContent = res.returnPath || '(None)';

    // Update tab badges
    document.getElementById('badge-headers').textContent = res.headerFindings.length;
    document.getElementById('badge-urls').textContent = res.urlFindings.length;
    document.getElementById('badge-content').textContent = res.contentFindings.length;
    document.getElementById('badge-attachments').textContent = res.attachmentFindings.length;
    document.getElementById('badge-mitre').textContent = res.mitreTechniques.length;

    // 2. Render Headers Tab
    renderHeadersTab(res);

    // 3. Render URLs Tab
    renderUrlsTab(res);

    // 4. Render Content Tab
    renderContentTab(res);

    // 5. Render Attachments Tab
    renderAttachmentsTab(res);

    // 6. Render MITRE & Playbook Tab
    renderMitreTab(res);

    // 7. Render Export Tab
    renderExportTab(res);
  }

  function renderHeadersTab(res) {
    const tbody = document.getElementById('headers-tbody');
    tbody.innerHTML = '';

    res.headerFindings.forEach(hf => {
      const tr = document.createElement('tr');
      let statusColor = '#10b981';
      if (hf.status === 'FAIL') statusColor = '#ef4444';
      else if (hf.status === 'WARNING') statusColor = '#f59e0b';
      else if (['NOT_FOUND', 'NEUTRAL', 'REPORTED_PASS'].includes(hf.status)) statusColor = '#64748b';

      tr.innerHTML = `
        <td><strong style="color:var(--text-primary);">${escapeHtml(hf.checkName)}</strong></td>
        <td><span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:0.75rem;font-weight:700;background:${statusColor}22;color:${statusColor};border:1px solid ${statusColor};">${escapeHtml(hf.status)}</span></td>
        <td><span style="font-family:var(--font-mono);color:${hf.scoreImpact > 0 ? '#ef4444' : '#10b981'};">+${hf.scoreImpact}</span></td>
        <td style="color:var(--text-secondary);font-size:0.85rem;">${escapeHtml(hf.details)}</td>
      `;
      tbody.appendChild(tr);
    });

    // Relay Hops timeline
    const hopsContainer = document.getElementById('relay-hops-container');
    hopsContainer.innerHTML = '';

    if (!res.relayHops || res.relayHops.length === 0) {
      hopsContainer.innerHTML = '<p style="color:var(--text-muted);font-size:0.9rem;">No transit hops detected.</p>';
    } else {
      res.relayHops.forEach((hop, idx) => {
        const item = document.createElement('div');
        item.className = 'hop-item';
        item.innerHTML = `
          <div class="hop-marker">${escapeHtml(hop.hop || idx + 1)}</div>
          <div class="hop-content">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <strong style="color:#38bdf8;font-family:var(--font-mono);font-size:0.9rem;">IP: ${escapeHtml(hop.ip)}</strong>
              <span style="font-size:0.75rem;color:var(--text-muted);">${escapeHtml(hop.timestamp)}</span>
            </div>
            <div style="font-size:0.8rem;color:var(--text-secondary);margin-top:4px;">
              From: <code style="color:#cbd5e1;">${escapeHtml(hop.fromHost)}</code> &bull; By: <code style="color:#cbd5e1;">${escapeHtml(hop.byHost)}</code>
            </div>
          </div>
        `;
        hopsContainer.appendChild(item);
      });
    }
  }

  function renderUrlsTab(res) {
    const tbody = document.getElementById('urls-tbody');
    tbody.innerHTML = '';

    if (!res.urlFindings || res.urlFindings.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--text-muted);">No hyperlinks detected in email body.</td></tr>';
      return;
    }

    res.urlFindings.forEach(uf => {
      const tr = document.createElement('tr');
      let badgeBg = '#10b98122';
      let badgeCol = '#34d399';
      if (uf.severity === 'MALICIOUS') {
        badgeBg = '#ef444422';
        badgeCol = '#f87171';
      } else if (uf.severity === 'SUSPICIOUS') {
        badgeBg = '#f59e0b22';
        badgeCol = '#fbbf24';
      }

      const flagsHtml = uf.flags.map(f => `<div style="font-size:0.8rem;color:#f87171;margin-top:3px;">&bull; ${escapeHtml(f)}</div>`).join('');

      tr.innerHTML = `
        <td><span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:0.75rem;font-weight:700;background:${badgeBg};color:${badgeCol};">${escapeHtml(uf.severity)}</span></td>
        <td><strong style="color:var(--text-primary);font-family:var(--font-mono);">${escapeHtml(uf.domain)}</strong></td>
        <td><div style="word-break:break-all;font-family:var(--font-mono);font-size:0.8rem;color:#38bdf8;">${escapeHtml(uf.url)}</div>${flagsHtml}</td>
        <td style="font-size:0.85rem;color:var(--text-secondary);">${escapeHtml(uf.anchorText || '(Direct / Plain)')}</td>
        <td style="font-family:var(--font-mono);font-weight:bold;color:${badgeCol};">${uf.riskScore}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  function renderContentTab(res) {
    const tbody = document.getElementById('content-tbody');
    tbody.innerHTML = '';

    if (!res.contentFindings || res.contentFindings.length === 0) {
      tbody.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--text-muted);">No suspicious keywords or social engineering triggers identified.</td></tr>';
      return;
    }

    res.contentFindings.forEach(cf => {
      const tr = document.createElement('tr');
      tr.innerHTML = `
        <td><span style="font-family:var(--font-mono);font-size:0.8rem;color:#c084fc;">${escapeHtml(cf.category)}</span></td>
        <td><code style="background:rgba(239,68,68,0.15);color:#f87171;padding:2px 6px;border-radius:4px;">"${escapeHtml(cf.matchedText)}"</code></td>
        <td style="color:#ef4444;font-family:var(--font-mono);">+${cf.scoreImpact}</td>
        <td style="font-size:0.85rem;color:var(--text-secondary);">${escapeHtml(cf.explanation)}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  function renderAttachmentsTab(res) {
    const tbody = document.getElementById('attachments-tbody');
    tbody.innerHTML = '';

    if (!res.attachmentFindings || res.attachmentFindings.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--text-muted);">No file attachments found in this email.</td></tr>';
      return;
    }

    res.attachmentFindings.forEach(af => {
      const tr = document.createElement('tr');
      let col = '#10b981';
      if (af.severity === 'DANGEROUS') col = '#ef4444';
      else if (af.severity === 'SUSPICIOUS') col = '#f59e0b';

      const flagsHtml = af.flags.map(f => `<div style="font-size:0.8rem;color:#f87171;">&bull; ${escapeHtml(f)}</div>`).join('');

      tr.innerHTML = `
        <td><strong style="color:var(--text-primary);">${escapeHtml(af.filename)}</strong>${flagsHtml}</td>
        <td><span style="font-family:var(--font-mono);">${escapeHtml(af.extension || 'N/A')}</span></td>
        <td style="font-size:0.8rem;color:var(--text-muted);">${escapeHtml(af.declaredMimeType)}</td>
        <td style="font-family:var(--font-mono);font-size:0.75rem;color:#38bdf8;">${escapeHtml(/^[a-f0-9]{64}$/.test(af.sha256) ? af.sha256 : 'SHA-256 unavailable' + (af.hashError ? ' - ' + af.hashError : ''))}</td>
        <td><span style="font-weight:bold;color:${col};">${af.severity} (${af.riskScore})</span></td>
      `;
      tbody.appendChild(tr);
    });
  }

  function renderMitreTab(res) {
    const tagCloud = document.getElementById('mitre-tags');
    tagCloud.innerHTML = '';

    if (!res.mitreTechniques || res.mitreTechniques.length === 0) {
      tagCloud.innerHTML = '<span style="color:var(--text-muted);font-size:0.9rem;">No MITRE techniques matched.</span>';
    } else {
      res.mitreTechniques.forEach(t => {
        const span = document.createElement('span');
        span.className = 'mitre-tag';
        span.innerHTML = `🛡️ ${escapeHtml(t)}`;
        tagCloud.appendChild(span);
      });
    }

    const playbookList = document.getElementById('playbook-list');
    playbookList.innerHTML = '';

    res.recommendedActions.forEach((act, idx) => {
      const li = document.createElement('li');
      li.className = 'playbook-step';
      li.innerHTML = `
        <div class="step-num">${idx + 1}</div>
        <div style="font-size:0.9rem;color:var(--text-primary);">${escapeHtml(act)}</div>
      `;
      playbookList.appendChild(li);
    });
  }

  function renderExportTab(res) {
    const iocBox = document.getElementById('ioc-code-block');
    if (iocBox) {
      iocBox.textContent = res.extractedIocs.length > 0
        ? res.extractedIocs.join('\n')
        : '# No actionable IOCs extracted from this email.';
    }
  }

  function clearAll() {
    invalidateResults();
    rawEmailInput.value = '';
    sampleSelect.value = '';
    showToast('Cleared input & investigation session.', 'info');
  }

  function showToast(message, type = 'info') {
    const container = document.getElementById('toast-container');
    if (!container) return;

    const toast = document.createElement('div');
    toast.className = 'toast';
    let icon = 'ℹ️';
    if (type === 'success') icon = '✅';
    else if (type === 'danger') icon = '🚨';
    else if (type === 'warning') icon = '⚠️';

    toast.innerHTML = `<span>${icon}</span> <span>${escapeHtml(message)}</span>`;
    container.appendChild(toast);

    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transform = 'translateY(10px)';
      toast.style.transition = 'all 0.3s ease';
      setTimeout(() => toast.remove(), 300);
    }, 3500);
  }

  function escapeHtml(str) {
    if (!str) return '';
    return String(str).replace(/[&<>"']/g, m => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#039;'
    })[m]);
  }
});
