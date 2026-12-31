(() => {
  let currentReport = null;
  let currentFilter = 'ALL';
  let presetsCache = [];
  let activePresetId = null;

  const els = {
    dropZone: document.getElementById('drop-zone'),
    fileInput: document.getElementById('file-input'),
    uploadStatus: document.getElementById('upload-status'),
    metaEntry: document.getElementById('meta-entry'),
    mitigationGrid: document.getElementById('mitigation-grid'),
    presetList: document.getElementById('preset-list'),
    btnExportMd: document.getElementById('btn-export-md'),
    btnExportJson: document.getElementById('btn-export-json'),
    btnCopyScript: document.getElementById('btn-copy-script'),
    btnDownloadScript: document.getElementById('btn-download-script'),
    kpiScore: document.getElementById('kpi-score'),
    kpiVerdict: document.getElementById('kpi-verdict'),
    kpiFilename: document.getElementById('kpi-filename'),
    kpiArch: document.getElementById('kpi-arch'),
    kpiTypeFoot: document.getElementById('kpi-type-foot'),
    kpiLibs: document.getElementById('kpi-libs'),
    kpiInterpFoot: document.getElementById('kpi-interp-foot'),
    kpiBloat: document.getElementById('kpi-bloat'),
    kpiSizeFoot: document.getElementById('kpi-size-foot'),
    svgMeta: document.getElementById('svg-meta'),
    svgContainer: document.getElementById('svg-container'),
    findingsList: document.getElementById('findings-list'),
    sectionsTbody: document.getElementById('sections-tbody'),
    linkerMeta: document.getElementById('linker-meta'),
    segmentsTbody: document.getElementById('segments-tbody'),
    hardeningCode: document.getElementById('hardening-code'),
    tabCountFindings: document.getElementById('tab-count-findings'),
    tabCountSections: document.getElementById('tab-count-sections'),
    tabCountSegments: document.getElementById('tab-count-segments'),
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

  function fmtHex(n) {
    return '0x' + Number(n || 0).toString(16);
  }

  function setStatus(msg) {
    els.uploadStatus.textContent = msg;
  }

  function downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function uploadBinary(file) {
    if (!file) return;
    activePresetId = null;
    updatePresetHighlight();

    const fd = new FormData();
    fd.append('file', file, file.name);
    setStatus(`Inspecting ${file.name} (${fmtBytes(file.size)})...`);
    try {
      const resp = await fetch('/api/inspect', {
        method: 'POST',
        body: fd,
      });
      if (!resp.ok) {
        const err = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
        setStatus(`Inspection failed: ${err.error || resp.status}`);
        return;
      }
      const report = await resp.json();
      renderReport(report);
      setStatus(`Parsed ELF64 ${report.filename} (${fmtBytes(report.fileSize)}, ${report.findings.length} finding(s)).`);
    } catch (err) {
      setStatus(`Upload error: ${err.message}`);
    }
  }

  function mitStatus(label, val) {
    const v = String(val || '');
    if (v.includes('Enabled') || v.includes('Full') || v.includes('Found') || v === 'Stripped') return 'ok';
    if (v.includes('Partial') || v.includes('Unstripped') || v.includes('Implicit') || v.includes('Not Detected')) return 'warn';
    return 'bad';
  }

  function renderReport(report) {
    currentReport = report;

    els.kpiScore.textContent = `${report.score}/100`;
    els.kpiVerdict.textContent = report.verdict.replace(/_/g, ' ');
    els.kpiVerdict.className = 'verdict-pill ' + (
      report.verdict === 'HARDENED_PASS' ? 'pass' :
      report.verdict === 'NEEDS_HARDENING' ? 'warn' : 'crit'
    );
    els.kpiFilename.textContent = `${report.filename} (${fmtBytes(report.fileSize)})`;

    els.kpiArch.textContent = report.machine;
    els.kpiTypeFoot.textContent = `${report.elfType} | ${report.endianness}`;

    els.kpiLibs.textContent = `${report.neededLibs.length} libs`;
    els.kpiInterpFoot.textContent = report.interpreter;

    els.kpiBloat.textContent = fmtBytes(report.reclaimableBytes);
    const bloatPct = report.fileSize > 0 ? ((report.reclaimableBytes / report.fileSize) * 100).toFixed(1) : '0.0';
    els.kpiSizeFoot.textContent = `${bloatPct}% of binary in .debug_* / .symtab`;

    els.metaEntry.textContent = `entry ${report.entryPoint}`;
    const h = report.hardening || {};
    const mitItems = [
      ['PIE / ASLR', h.pie],
      ['NX Stack', h.nx],
      ['RELRO', h.relro],
      ['Canary', h.canary],
      ['Fortify', h.fortify],
      ['Symbols', h.stripped],
    ];
    els.mitigationGrid.innerHTML = mitItems.map(([k, v]) => `
      <div class="mit-cell ${mitStatus(k, v)}">
        <div class="mit-name">${esc(k)}</div>
        <div class="mit-val">${esc(v)}</div>
      </div>
    `).join('');

    els.svgMeta.textContent = `${report.sections.length} sections | ${report.segments.length} segments`;
    els.svgContainer.innerHTML = report.layoutSvg || '';

    els.tabCountFindings.textContent = String(report.findings.length);
    els.tabCountSections.textContent = String(report.sections.length);
    els.tabCountSegments.textContent = String(report.segments.length);

    renderFindings();
    renderSections(report.sections);
    renderLinker(report);
    els.hardeningCode.textContent = report.hardeningScript || '';
  }

  function renderFindings() {
    if (!currentReport) return;
    const list = currentFilter === 'ALL'
      ? currentReport.findings
      : currentReport.findings.filter((f) => String(f.severity || '').toUpperCase() === currentFilter);

    if (!list.length) {
      els.findingsList.innerHTML = `<div class="empty-state">No hardening or bloat issues match filter (${esc(currentFilter)}).</div>`;
      return;
    }

    els.findingsList.innerHTML = list.map((f) => {
      const sev = String(f.severity || 'LOW').toUpperCase();
      return `
        <article class="finding-card sev-${esc(sev)}">
          <div class="finding-head">
            <span class="sev-badge ${esc(sev)}">${esc(sev)}</span>
            <span class="rule-id">${esc(f.ruleId)}</span>
            <span class="finding-title">${esc(f.title)}</span>
            <span class="finding-meta">${esc(f.category)}</span>
          </div>
          <p class="finding-detail">${esc(f.detail)}</p>
          <div class="finding-fix"><strong>Remediation:</strong> ${esc(f.remediation)}</div>
        </article>
      `;
    }).join('');
  }

  function renderSections(sections) {
    if (!sections || !sections.length) {
      els.sectionsTbody.innerHTML = '<tr><td colspan="6" style="text-align:center;color:var(--ink-muted)">No section headers found (fully stripped SHT).</td></tr>';
      return;
    }
    els.sectionsTbody.innerHTML = sections.slice(0, 40).map((s) => `
      <tr>
        <td class="mono"><strong>${esc(s.name)}</strong></td>
        <td class="mono">${esc(s.type)}</td>
        <td>${esc(s.category)}</td>
        <td class="mono">${esc(fmtHex(s.offset))}</td>
        <td class="mono">${esc(fmtBytes(s.size))}</td>
        <td class="mono">${Number(s.pct).toFixed(1)}%</td>
      </tr>
    `).join('');
  }

  function renderLinker(report) {
    const libs = report.neededLibs && report.neededLibs.length ? report.neededLibs.join(', ') : 'None (statically linked)';
    const unsafe = report.unsafeSymbols && report.unsafeSymbols.length ? report.unsafeSymbols.join(', ') : 'None detected';
    const rpathText = report.rpath ? `RPATH: ${report.rpath}` : (report.runpath ? `RUNPATH: ${report.runpath}` : 'None');
    els.linkerMeta.innerHTML = `
      <div class="meta-box">
        <div class="meta-box-label">Interpreter (PT_INTERP)</div>
        <div class="meta-box-val">${esc(report.interpreter)}</div>
      </div>
      <div class="meta-box">
        <div class="meta-box-label">DT_NEEDED Shared Libraries</div>
        <div class="meta-box-val">${esc(libs)}</div>
      </div>
      <div class="meta-box">
        <div class="meta-box-label">Search Path (RPATH / RUNPATH)</div>
        <div class="meta-box-val">${esc(rpathText)}</div>
      </div>
      <div class="meta-box">
        <div class="meta-box-label">Flagged Unsafe C Symbols</div>
        <div class="meta-box-val">${esc(unsafe)}</div>
      </div>
    `;

    els.segmentsTbody.innerHTML = (report.segments || []).map((s) => {
      const isRwe = s.flags.includes('W') && s.flags.includes('X');
      const badge = isRwe ? 'CRITICAL' : (s.type === 'PT_GNU_RELRO' ? 'PASS' : 'LOW');
      return `
        <tr>
          <td class="mono"><strong>${esc(s.type)}</strong></td>
          <td><span class="sev-badge ${badge}">${esc(s.flags)}</span></td>
          <td class="mono">${esc(fmtHex(s.offset))}</td>
          <td class="mono">${esc(fmtHex(s.vaddr))}</td>
          <td class="mono">${esc(fmtBytes(s.filesz))}</td>
          <td class="mono">${esc(fmtBytes(s.memsz))}</td>
        </tr>
      `;
    }).join('');
  }

  function updatePresetHighlight() {
    document.querySelectorAll('.preset-card').forEach((card) => {
      card.classList.toggle('active', card.dataset.presetId === activePresetId);
    });
  }

  async function selectPreset(preset) {
    activePresetId = preset.id;
    updatePresetHighlight();
    setStatus(`Inspecting preset ${preset.filename}...`);
    try {
      const resp = await fetch(`/api/preset/${encodeURIComponent(preset.id)}`);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const report = await resp.json();
      renderReport(report);
      setStatus(`Loaded ${preset.filename} (${fmtBytes(report.fileSize)}, ${report.findings.length} finding(s)).`);
    } catch (err) {
      setStatus(`Preset error: ${err.message}`);
    }
  }

  async function initPresets() {
    try {
      const resp = await fetch('/api/presets');
      const data = await resp.json();
      presetsCache = data.presets || [];
      els.presetList.innerHTML = presetsCache.map((p) => `
        <button class="preset-card" data-preset-id="${esc(p.id)}" type="button">
          <div class="preset-top">
            <span class="preset-name">${esc(p.name)}</span>
            <span class="preset-tag">${esc(p.tag)}</span>
          </div>
          <div class="preset-desc">${esc(p.description)}</div>
        </button>
      `).join('');

      els.presetList.querySelectorAll('.preset-card').forEach((btn) => {
        btn.addEventListener('click', () => {
          const found = presetsCache.find((p) => p.id === btn.dataset.presetId);
          if (found) selectPreset(found);
        });
      });

      if (presetsCache.length > 0) {
        selectPreset(presetsCache[0]);
      }
    } catch (err) {
      setStatus(`Failed to load presets: ${err.message}`);
    }
  }

  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach((b) => {
        b.classList.remove('active');
        b.setAttribute('aria-selected', 'false');
      });
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      btn.setAttribute('aria-selected', 'true');
      const target = document.getElementById(`tab-${btn.dataset.tab}`);
      if (target) target.classList.add('active');
    });
  });

  document.querySelectorAll('.filter-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.filter-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      currentFilter = btn.dataset.sev;
      renderFindings();
    });
  });

  els.fileInput.addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (file) uploadBinary(file);
  });

  ['dragenter', 'dragover'].forEach((ev) => {
    els.dropZone.addEventListener(ev, (e) => {
      e.preventDefault();
      e.stopPropagation();
      els.dropZone.classList.add('dragover');
    });
  });

  ['dragleave', 'drop'].forEach((ev) => {
    els.dropZone.addEventListener(ev, (e) => {
      e.preventDefault();
      e.stopPropagation();
      els.dropZone.classList.remove('dragover');
    });
  });

  els.dropZone.addEventListener('drop', (e) => {
    const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
    if (file) uploadBinary(file);
  });

  els.btnExportMd.addEventListener('click', () => {
    if (!currentReport) return;
    downloadFile(`${currentReport.filename}-elf-audit.md`, currentReport.markdownReport, 'text/markdown; charset=utf-8');
  });

  els.btnExportJson.addEventListener('click', () => {
    if (!currentReport) return;
    downloadFile(`${currentReport.filename}-elf-audit.json`, JSON.stringify(currentReport, null, 2), 'application/json; charset=utf-8');
  });

  els.btnCopyScript.addEventListener('click', async () => {
    if (!currentReport) return;
    try {
      await navigator.clipboard.writeText(currentReport.hardeningScript);
      const orig = els.btnCopyScript.textContent;
      els.btnCopyScript.textContent = 'Copied';
      setTimeout(() => { els.btnCopyScript.textContent = orig; }, 1400);
    } catch {
      setStatus('Clipboard copy blocked; use Download .sh instead.');
    }
  });

  els.btnDownloadScript.addEventListener('click', () => {
    if (!currentReport) return;
    downloadFile(`harden-${currentReport.filename}.sh`, currentReport.hardeningScript, 'text/x-shellscript; charset=utf-8');
  });

  initPresets();
})();
