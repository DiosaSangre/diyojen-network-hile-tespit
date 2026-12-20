const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.remove('hidden');
  setTimeout(() => t.classList.add('hidden'), 3200);
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;').replace(/</g, '&lt;')
    .replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// Main Tabs
document.querySelectorAll('.tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    $('tab-' + btn.dataset.tab).classList.add('active');
    if (btn.dataset.tab === 'extractor') loadRules();
    if (btn.dataset.tab === 'policy') loadPolicy();
  });
});

// Subtabs inside Results
document.querySelectorAll('.subtab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.subtab').forEach(b => b.classList.remove('active'));
    document.querySelectorAll('.sub-panel').forEach(p => p.classList.remove('active'));
    btn.classList.add('active');
    $('sub-' + btn.dataset.sub).classList.add('active');
  });
});

async function loadStatus() {
  try {
    const res = await fetch('/api/status');
    const st = await res.json();
    $('appVersion').textContent = 'v' + st.version;
    $('ruleCounter').textContent = `${st.builtin_rules} yerleşik + ${st.custom_rules} özel hile kuralı aktif`;
    applyPolicyToForm(st.policy);
  } catch (e) {
    $('ruleCounter').textContent = 'Durum alınamadı';
  }
}

// One-Click SSE Scan
$('btnStartScan').addEventListener('click', () => {
  const btn = $('btnStartScan');
  btn.disabled = true;
  $('progressBox').classList.remove('hidden');
  $('resultsArea').classList.add('hidden');
  $('progFill').style.width = '3%';
  $('progPct').textContent = '3%';
  $('progStep').textContent = 'Tarama başlatılıyor...';

  const params = new URLSearchParams({
    phase2: $('optPhase2').checked ? 'true' : 'false',
    phase3: $('optPhase3').checked ? 'true' : 'false',
    browser: $('optBrowser').checked ? 'true' : 'false',
    full_disk: $('optFullDisk').checked ? 'true' : 'false',
    extra_dir: $('extraDir').value.trim()
  });

  const es = new EventSource('/api/scan/stream?' + params.toString());

  es.addEventListener('progress', (ev) => {
    const d = JSON.parse(ev.data);
    $('progPhase').textContent = 'FAZ ' + d.phase;
    $('progStep').textContent = d.step;
    $('progPct').textContent = d.percent + '%';
    $('progFill').style.width = d.percent + '%';
  });

  es.addEventListener('complete', (ev) => {
    es.close();
    btn.disabled = false;
    const rep = JSON.parse(ev.data);
    renderReport(rep);
    showToast(`Tarama ${rep.duration_ms} ms içinde tamamlandı!`);
  });

  es.addEventListener('error', () => {
    es.close();
    btn.disabled = false;
    showToast('Tarama bağlantısı kesildi veya hata oluştu.');
  });
});

let lastScannedJars = [];

function renderFilteredAllJars() {
  const q = ($('jarSearchInput')?.value || '').trim().toLowerCase();
  const vf = $('jarVerdictFilter')?.value || 'all';
  const filtered = lastScannedJars.filter(j => {
    if (vf === 'clean' && j.verdict !== 'clean' && j.verdict !== 'verified_clean') return false;
    if (vf !== 'all' && vf !== 'clean' && j.verdict !== vf) return false;
    if (!q) return true;
    const hay = [j.file_name, j.path, j.loader, j.sha256, ...(j.mod_ids || []), ...(j.matched_rules || [])].join(' ').toLowerCase();
    return hay.includes(q);
  });
  $('allJarsContainer').innerHTML = filtered.length ? filtered.map(renderJarCard).join('') :
    `<div class="empty-box">Filtreye uyan JAR dosyası bulunamadı.</div>`;
}

$('jarSearchInput')?.addEventListener('input', renderFilteredAllJars);
$('jarVerdictFilter')?.addEventListener('change', renderFilteredAllJars);

function renderReport(rep) {
  $('resultsArea').classList.remove('hidden');

  const banner = $('verdictBanner');
  banner.className = 'verdict-banner';
  let title = 'TEMİZ — HİLE TESPİT EDİLMEDİ';
  if (rep.overall_verdict === 'CHEAT_DETECTED') {
    banner.classList.add('cheat');
    title = '🚨 HİLE TESPİT EDİLDİ!';
  } else if (rep.overall_verdict === 'SUSPICIOUS') {
    banner.classList.add('suspicious');
    title = '⚠️ ŞÜPHELİ BULGULAR MEVCUT';
  } else if (rep.overall_verdict === 'POLICY_WARNING') {
    banner.classList.add('policy');
    title = '⚡ SUNUCU POLİTİKASI UYARISI';
  } else {
    banner.classList.add('clean');
  }

  $('verdictTitle').textContent = title;
  $('verdictScore').textContent = rep.overall_score;
  $('verdictMeta').textContent = `Rapor: ${rep.scan_id} | Süre: ${rep.duration_ms} ms | Sistem: ${rep.host_os} | Yönetici: ${rep.is_admin ? 'Evet' : 'Hayır'} | Bulunan Launcher: ${(rep.phase1.launchers || []).length}`;

  $('stCheats').textContent = rep.summary.cheats_found;
  $('stSuspicious').textContent = rep.summary.suspicious_found;
  $('stArtifacts').textContent = rep.summary.process_alerts + rep.summary.artifact_alerts + rep.summary.browser_alerts;
  $('stTotal').textContent = rep.summary.total_jars_scanned;

  // Subtab 1: Flagged JARs + XRay + Config + Timestamp + USN
  const flaggedHTML = [];
  const jars = rep.phase1.jars || [];
  jars.filter(j => j.verdict !== 'clean' && j.verdict !== 'verified_clean').forEach(j => {
    flaggedHTML.push(renderJarCard(j));
  });
  (rep.phase1.resource_packs || []).forEach(rp => {
    flaggedHTML.push(`<div class="finding-card sev-${esc(rp.severity)}">
      <div class="finding-top"><div class="finding-name"><span class="badge ${esc(rp.severity)}">XRAY PACK</span> ${esc(rp.name)}</div><strong>${rp.score}/100</strong></div>
      <div class="finding-path">${esc(rp.path)}</div>
      <div class="ev-list"><div class="ev-item">${esc(rp.reason)}</div></div>
    </div>`);
  });
  (rep.phase1.config_traces || []).forEach(ct => {
    flaggedHTML.push(`<div class="finding-card sev-high">
      <div class="finding-top"><div class="finding-name"><span class="badge high">HİLE CONFIG KLASÖRÜ</span> ${esc(ct.folder)}</div></div>
      <div class="finding-path">${esc(ct.path)}</div>
      <div class="ev-list"><div class="ev-item">${esc(ct.reason)}</div></div>
    </div>`);
  });
  (rep.phase1.timestamp_anomalies || []).filter(ta => ta.severity !== 'info').forEach(ta => {
    flaggedHTML.push(`<div class="finding-card sev-${esc(ta.severity)}">
      <div class="finding-top"><div class="finding-name"><span class="badge ${esc(ta.severity)}">ZAMAN ANOMALİSİ</span> mods Klasörü Değişimi</div></div>
      <div class="finding-path">${esc(ta.path)}</div>
      <div class="ev-list"><div class="ev-item">${esc(ta.reason)}</div></div>
    </div>`);
  });
  (rep.phase1.usn_events || []).forEach(u => {
    flaggedHTML.push(`<div class="finding-card sev-${esc(u.severity)}">
      <div class="finding-top"><div class="finding-name"><span class="badge ${esc(u.severity)}">NTFS USN: ${esc(u.action)}</span> ${esc(u.file_name)}</div><span class="muted">${new Date(u.timestamp).toLocaleString('tr-TR')}</span></div>
      <div class="ev-list"><div class="ev-item">${esc(u.reason)}</div></div>
    </div>`);
  });

  $('sub-flagged').innerHTML = flaggedHTML.length ? flaggedHTML.join('') :
    `<div class="empty-box">✅ Faz 1'de şüpheli JAR, XRay paketi veya hile klasörü bulunmadı.<br><small>${esc(rep.phase1.usn_journal_status)}</small></div>`;

  // Subtab 2: All scanned JARs (searchable & filterable)
  lastScannedJars = jars;
  renderFilteredAllJars();

  // Subtab 3: Phase 2 (JVM + DLL + latest.log)
  const p2 = [];
  p2.push(`<div class="card"><div class="muted">${esc(rep.phase2.status)}</div></div>`);
  (rep.phase2.processes || []).forEach(p => {
    const flags = (p.suspicious_flags || []).map(f => `<div class="ev-item"><span class="badge ${esc(f.severity)}">${esc(f.severity)}</span> <strong>${esc(f.reason)}</strong><br><code>${esc(f.flag)}</code></div>`).join('');
    const mods = (p.suspicious_modules || []).map(m => `<div class="ev-item"><span class="badge ${esc(m.severity)}">DLL/MODÜL</span> <strong>${esc(m.reason)}</strong><br><code>${esc(m.path)}</code></div>`).join('');
    const sev = (p.suspicious_flags?.length || p.suspicious_modules?.length) ? 'high' : 'clean';
    p2.push(`<div class="finding-card sev-${sev}">
      <div class="finding-top"><div class="finding-name"><span class="badge ${sev}">PID ${p.pid}</span> ${esc(p.name)} ${p.is_minecraft ? '(Minecraft JVM)' : ''}</div><span class="muted">${p.loaded_module_count} yüklü modül</span></div>
      ${p.game_dir ? `<div class="finding-path">--gameDir: ${esc(p.game_dir)}</div>` : ''}
      <div class="ev-list">${flags || mods ? flags + mods : '<div class="ev-item">✅ Şüpheli JVM argümanı veya enjekte DLL tespit edilmedi.</div>'}</div>
    </div>`);
  });
  (rep.phase2.log_findings || []).forEach(lf => {
    p2.push(`<div class="finding-card sev-critical">
      <div class="finding-top"><div class="finding-name"><span class="badge critical">latest.log</span> Satır ${lf.line_num}</div></div>
      <div class="finding-path">${esc(lf.log_path)}</div>
      <div class="ev-list"><div class="ev-item"><strong>${esc(lf.reason)}</strong><br><code>${esc(lf.line_text)}</code></div></div>
    </div>`);
  });
  $('sub-phase2').innerHTML = p2.join('');

  // Subtab 4: Phase 3 (Prefetch, BAM, Recycle Bin, Recent, Browser)
  const p3 = [];
  p3.push(`<div class="card"><div class="muted">
    <strong>Prefetch:</strong> ${esc(rep.phase3.prefetch_status)} &nbsp;|&nbsp;
    <strong>BAM:</strong> ${esc(rep.phase3.bam_status)} &nbsp;|&nbsp;
    <strong>Çöp Kutusu:</strong> ${esc(rep.phase3.recycle_status)} &nbsp;|&nbsp;
    <strong>Tarayıcı:</strong> ${esc(rep.phase3.browser_status)}
  </div></div>`);
  (rep.phase3.artifacts || []).forEach(a => {
    p3.push(`<div class="finding-card sev-${esc(a.severity)}">
      <div class="finding-top"><div class="finding-name"><span class="badge ${esc(a.severity)}">${esc(a.source)}</span> ${esc(a.name)}</div><span class="muted">${a.timestamp ? new Date(a.timestamp).toLocaleString('tr-TR') : ''}</span></div>
      ${a.path ? `<div class="finding-path">${esc(a.path)}</div>` : ''}
      <div class="ev-list"><div class="ev-item">${esc(a.reason)}</div></div>
    </div>`);
  });
  (rep.phase3.browser_hits || []).forEach(b => {
    p3.push(`<div class="finding-card sev-${esc(b.severity)}">
      <div class="finding-top"><div class="finding-name"><span class="badge ${esc(b.severity)}">${esc(b.browser)}</span> ${esc(b.kind)}</div></div>
      <div class="finding-path">${esc(b.match)}</div>
      <div class="ev-list"><div class="ev-item">${esc(b.reason)}</div></div>
    </div>`);
  });
  if ((rep.phase3.artifacts || []).length === 0 && (rep.phase3.browser_hits || []).length === 0) {
    p3.push(`<div class="empty-box">✅ Faz 3 sistem izlerinde ve tarayıcı indirme geçmişinde hile kaydı bulunmadı.</div>`);
  }
  $('sub-phase3').innerHTML = p3.join('');
}

function renderJarCard(j) {
  const verdictTR = {
    cheat: 'KESİN HİLE', suspicious: 'ŞÜPHELİ', policy: 'POLİTİKA UYARISI',
    verified_clean: 'DOĞRULANMIŞ TEMİZ', clean: 'TEMİZ'
  }[j.verdict] || j.verdict;

  const evs = (j.evidence || []).map(e =>
    `<div class="ev-item"><span class="badge ${esc(e.severity)}">${esc(e.layer)}</span> <strong>${esc(e.title)}</strong>: ${esc(e.detail)}</div>`
  ).join('');

  const chips = [
    `<span class="chip">Loader: ${esc(j.loader)}</span>`,
    j.mod_ids?.length ? `<span class="chip">Mod ID: ${esc(j.mod_ids.join(', '))}</span>` : '',
    `<span class="chip">Sınıf: ${j.class_count} (Mixin: ${j.mixin_class_count})</span>`,
    j.obfuscated_ratio > 0.1 ? `<span class="chip">Obfuscation: %${Math.round(j.obfuscated_ratio * 100)}</span>` : '',
    j.modrinth?.verified ? `<span class="chip" style="color:#86efac;border-color:#22c55e">✓ Modrinth Doğrulandı</span>` : '',
    `<span class="chip">SHA256: ${esc((j.sha256 || '').slice(0, 14))}…</span>`
  ].filter(Boolean).join('');

  return `<div class="finding-card sev-${esc(j.verdict)}">
    <div class="finding-top">
      <div class="finding-name"><span class="badge ${esc(j.verdict)}">${verdictTR}</span> ${esc(j.file_name)}</div>
      <strong>Risk: ${j.risk_score}/100</strong>
    </div>
    <div class="finding-path">${esc(j.path)}</div>
    <div class="meta-chips">${chips}</div>
    ${evs ? `<div class="ev-list">${evs}</div>` : ''}
  </div>`;
}

// Drag & Drop Rule Extractor
const dz = $('dropZone');
const fileInput = $('jarFileInput');
dz.addEventListener('click', () => fileInput.click());
dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
dz.addEventListener('drop', (e) => {
  e.preventDefault();
  dz.classList.remove('dragover');
  if (e.dataTransfer.files.length) extractJarFile(e.dataTransfer.files[0]);
});
fileInput.addEventListener('change', () => {
  if (fileInput.files.length) extractJarFile(fileInput.files[0]);
});

async function extractJarFile(file) {
  const fd = new FormData();
  fd.append('jar', file);
  try {
    const res = await fetch('/api/rules/extract', { method: 'POST', body: fd });
    if (!res.ok) throw new Error(await res.text());
    const data = await res.json();
    const r = data.suggested_rule;

    $('extractResult').classList.remove('hidden');
    $('exID').value = r.id || '';
    $('exName').value = r.name || '';
    $('exLoader').value = `${data.loader} (${data.class_count} sınıf, ${data.mixin_count} Mixin)`;
    $('exScore').value = r.score || 100;
    $('exDesc').value = r.description || '';
    $('exSHA').value = data.sha256 || '';
    $('exModIDs').value = (r.mod_ids || []).join(', ');
    $('exPkgs').value = (r.packages || []).join(', ');
    $('exMixins').value = (r.mixin_files || []).join(', ');
    $('exStrings').value = (r.strings || []).join(', ');
    $('extractWarnings').innerHTML = (data.warnings || []).map(w => `<div class="warn-box">⚠️ ${esc(w)}</div>`).join('');
    showToast('JAR statik olarak analiz edildi — inceleyip kaydedebilirsiniz.');
  } catch (err) {
    showToast('Hata: ' + err.message);
  }
}

$('btnSaveRule').addEventListener('click', async () => {
  const splitCSV = (v) => v.split(',').map(s => s.trim()).filter(Boolean);
  const rule = {
    id: $('exID').value.trim(),
    name: $('exName').value.trim(),
    category: 'cheat',
    severity: 'critical',
    score: parseInt($('exScore').value, 10) || 100,
    description: $('exDesc').value.trim(),
    mod_ids: splitCSV($('exModIDs').value),
    packages: splitCSV($('exPkgs').value),
    mixin_files: splitCSV($('exMixins').value),
    strings: splitCSV($('exStrings').value),
    sha256: splitCSV($('exSHA').value)
  };
  const res = await fetch('/api/rules/custom', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(rule)
  });
  if (res.ok) {
    showToast('✅ Hile kuralı veritabanına kaydedildi!');
    $('extractResult').classList.add('hidden');
    loadRules();
    loadStatus();
  } else {
    showToast('Kaydetme hatası: ' + await res.text());
  }
});

async function loadRules() {
  const res = await fetch('/api/rules');
  const data = await res.json();
  const list = data.cheats || [];
  $('rulesList').innerHTML = list.map(r => `
    <div class="finding-card sev-${r.category === 'policy' ? 'policy' : 'cheat'}">
      <div class="finding-top">
        <div class="finding-name">
          <span class="badge ${r.custom ? 'high' : (r.category === 'policy' ? 'policy' : 'cheat')}">${r.custom ? 'ÖZEL KURAL' : (r.category === 'policy' ? 'POLİTİKA' : 'YERLEŞİK')}</span>
          ${esc(r.name)}
        </div>
        <div>
          <span class="muted">Skor: ${r.score}</span>
          ${r.custom ? `<button class="btn-danger" style="margin-left:8px" onclick="deleteRule('${esc(r.id)}')">Sil</button>` : ''}
        </div>
      </div>
      <div class="muted" style="margin-top:4px">${esc(r.description)}</div>
      <div class="meta-chips">
        ${r.mod_ids?.length ? `<span class="chip">Mod ID: ${esc(r.mod_ids.join(', '))}</span>` : ''}
        ${r.packages?.length ? `<span class="chip">Paket: ${esc(r.packages.join(', '))}</span>` : ''}
        ${r.sha256?.length ? `<span class="chip">SHA256: ${r.sha256.length} kayıt</span>` : ''}
      </div>
    </div>
  `).join('');
}

window.deleteRule = async (id) => {
  await fetch('/api/rules/custom?id=' + encodeURIComponent(id), { method: 'DELETE' });
  showToast('Özel kural silindi.');
  loadRules();
  loadStatus();
};

// Server Policy
async function loadPolicy() {
  const res = await fetch('/api/policy');
  applyPolicyToForm(await res.json());
}

function applyPolicyToForm(p) {
  if (!p) return;
  ['freecam', 'crystal_optimizer', 'seedcracker', 'litematica_printer', 'health_indicator', 'minimap'].forEach(k => {
    const el = $('pol-' + k);
    if (el && p[k]) el.value = p[k];
  });
  if ($('pol-online_modrinth')) $('pol-online_modrinth').checked = !!p.online_modrinth;
}

$('btnSavePolicy').addEventListener('click', async () => {
  const policy = {
    freecam: $('pol-freecam').value,
    crystal_optimizer: $('pol-crystal_optimizer').value,
    seedcracker: $('pol-seedcracker').value,
    litematica_printer: $('pol-litematica_printer').value,
    health_indicator: $('pol-health_indicator').value,
    minimap: $('pol-minimap').value,
    online_modrinth: $('pol-online_modrinth').checked
  };
  const res = await fetch('/api/policy', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(policy)
  });
  if (res.ok) showToast('✅ Sunucu politikası kaydedildi!');
});

// Discord Webhook Modal
$('btnDiscordModal').addEventListener('click', () => $('discordModal').classList.remove('hidden'));
$('btnCloseDiscord').addEventListener('click', () => $('discordModal').classList.add('hidden'));
$('btnSendDiscord').addEventListener('click', async () => {
  const res = await fetch('/api/report/discord', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      webhook_url: $('dcWebhook').value.trim(),
      player_name: $('dcPlayer').value.trim()
    })
  });
  if (res.ok) {
    $('discordModal').classList.add('hidden');
    showToast('✅ Rapor Discord kanalına gönderildi!');
  } else {
    showToast('Discord hatası: ' + await res.text());
  }
});

loadStatus();
