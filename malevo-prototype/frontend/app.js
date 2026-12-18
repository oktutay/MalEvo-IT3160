// ---- Engine status card in the sidebar (polls /api/health) ----
// Nhịp poll: 4s khi model còn nạp (cần biết lúc nào sẵn sàng), giãn ra 20s khi đã ổn định —
// nhờ vậy "Last updated" ở header mới có ý nghĩa thay vì luôn là "just now".
let llmAvailable = false;
let attackAvailable = false;
let lastHealthAt = null;
let healthTimer = null;
async function pollHealth() {
  clearTimeout(healthTimer);
  const chip = document.getElementById('engineStatus');
  let h = null;
  try {
    h = await (await fetch('/api/health')).json();
    const ready = h.gnn_ready;
    if (chip) {
      chip.className = 'sys-card ' + (ready ? 'ok' : 'warn');
      chip.querySelector('.txt').textContent =
        ready ? 'All systems operational'
              : (h.engine === 'gnn' ? 'Model loading…' : 'Heuristic engine (no model)');
      const bits = [h.engine === 'gnn' ? 'GNN model' : 'heuristic rules'];
      if (h.llm) bits.push('LLM');
      if (h.attack) bits.push('capa');
      chip.querySelector('.sys-detail').textContent = bits.join(' · ');
    }
    llmAvailable = !!h.llm;
    attackAvailable = !!h.attack;
    lastHealthAt = Date.now();
    healthTimer = setTimeout(pollHealth, ready ? 20000 : 4000);
  } catch (e) {
    if (chip) {
      chip.className = 'sys-card err';
      chip.querySelector('.txt').textContent = 'Backend offline';
      chip.querySelector('.sys-detail').textContent = '';
    }
    healthTimer = setTimeout(pollHealth, 5000);
  }
  renderEngineInfo(h);
  tickUpdated();
}

// Bảng "Engine" trong tab Settings — chỉ đọc, lấy thẳng từ /api/health
function renderEngineInfo(h) {
  const box = document.getElementById('engineInfo');
  if (!box) return;
  if (!h) { box.innerHTML = '<li><span>Backend</span><b>offline</b></li>'; return; }
  const yn = v => (v ? 'available' : 'not configured');
  box.innerHTML = `
    <li><span>Detection engine</span><b>${h.engine === 'gnn' ? 'LLMal GNN' : 'heuristic rules'}</b></li>
    <li><span>Model loaded</span><b>${h.engine !== 'gnn' ? 'n/a — heuristic mode'
      : (h.gnn_ready ? 'yes' : 'loading…')}</b></li>
    <li><span>PE parser (LIEF)</span><b>${yn(h.lief)}</b></li>
    <li><span>AI analyst report (LLM)</span><b>${yn(h.llm)}</b></li>
    <li><span>MITRE ATT&CK (capa)</span><b>${yn(h.attack)}</b></li>`;
}

function tickUpdated() {
  const el = document.getElementById('lastUpdated');
  if (!el) return;
  if (!lastHealthAt) { el.textContent = 'Connecting…'; return; }
  const s = Math.round((Date.now() - lastHealthAt) / 1000);
  el.textContent = 'Last updated: ' + (s < 10 ? 'just now'
    : s < 60 ? s + 's ago'
    : Math.round(s / 60) + ' min ago');
}
setInterval(tickUpdated, 5000);
(function () {
  const btn = document.getElementById('refreshBtn');
  if (!btn) return;
  btn.addEventListener('click', () => {
    btn.classList.remove('spin'); void btn.offsetWidth; btn.classList.add('spin');
    pollHealth();
  });
})();
pollHealth();

// ---- AI analyst report (on-demand, chỉ diễn đạt lại evidence) ----
let currentResult = null;
let currentFile = null;   // File đang hiển thị (để nút ATT&CK gửi lại capa)
let currentAttack = null; // kết quả ATT&CK đã chạy (feed vào AI report cho giàu thông tin)
(function () {
  const btn = document.getElementById('aiReportBtn');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    const d = currentResult;
    if (!d) return;
    const box = document.getElementById('aiReport');
    btn.disabled = true; btn.querySelector('.btn-label').textContent = 'Generating…';
    box.className = 'ai-report'; box.textContent = 'Contacting the model…';
    try {
      const res = await fetch('/api/llm-report', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          verdict: d.verdict, family: d.family, confidence: d.confidence,
          novelty: d.novelty_score, packed: d.packed,
          evidence_nodes: d.evidence_nodes || [],
          imported_apis: (d.features && d.features.imported_apis) || [],
          // Nếu đã chạy ATT&CK → đưa vào để LLM có thêm dữ liệu (giàu thông tin hơn)
          attack: currentAttack
            ? { tactics: currentAttack.tactics, n_techniques: currentAttack.n_techniques }
            : null,
        }),
      });
      const out = await res.json();
      if (out.error) {
        box.className = 'ai-report err'; box.textContent = '⚠ ' + out.error;
      } else {
        const tok = out.usage ? ` · ${out.usage.total} tokens${out.cached ? ' · cached' : ''}` : '';
        box.className = 'ai-report';
        box.innerHTML = `<span class="ai-tag"><b>AI-generated</b> · grounded on the evidence above · ${esc(out.model || '')}${tok}</span>`;
        box.appendChild(document.createTextNode(out.report || ''));
      }
    } catch (e) {
      box.className = 'ai-report err'; box.textContent = '⚠ Request failed: ' + e;
    } finally {
      btn.disabled = false; btn.querySelector('.btn-label').textContent = 'Generate AI analyst report';
    }
  });
})();

// ---- MITRE ATT&CK via capa (on-demand, re-upload the file) ----
(function () {
  const btn = document.getElementById('attackBtn');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    if (!currentFile) return;
    const box = document.getElementById('attackResult');
    btn.disabled = true; btn.querySelector('.btn-label').textContent = 'Running capa…';
    box.className = 'attack-result'; box.textContent = 'Disassembling & matching capabilities (capa)…';
    try {
      const fd = new FormData(); fd.append('file', currentFile);
      const out = await (await fetch('/api/analyze-attack', { method: 'POST', body: fd })).json();
      renderAttack(out);
    } catch (e) {
      box.className = 'attack-result err'; box.textContent = '⚠ Request failed: ' + e;
    } finally {
      btn.disabled = false; btn.querySelector('.btn-label').textContent = 'Map MITRE ATT&CK';
    }
  });
})();

function renderAttack(out) {
  const box = document.getElementById('attackResult');
  if (out.error) { box.className = 'attack-result err'; box.textContent = '⚠ ' + out.error; return; }
  box.className = 'attack-result';
  currentAttack = out;   // lưu để feed vào AI report
  const hint = document.getElementById('aiAttackHint');
  if (hint) hint.textContent = ', MITRE ATT&CK';
  const tactics = out.tactics || [];
  let html = `<div class="att-summary">capa matched <b>${out.n_rules}</b> capability rules · `
    + `<b>${out.n_techniques}</b> ATT&CK techniques · ${(out.mbc || []).length} MBC behaviors `
    + `<span class="muted">(static analysis, never executed)</span></div>`;
  if (!tactics.length) {
    html += `<div class="att-empty">No ATT&CK technique matched — the file exposes few capabilities `
      + `to static analysis (common for packed or very small samples).</div>`;
  } else {
    for (const t of tactics) {
      html += `<div class="att-tactic"><div class="tac">${esc(t.tactic)}</div>`;
      for (const x of t.techniques) {
        const sub = x.subtechnique ? ` · ${esc(x.subtechnique)}` : '';
        const rules = (x.rules || []).slice(0, 4).map(r => `<code>${esc(r)}</code>`).join(', ');
        html += `<div class="att-tech">
          <div class="th"><span class="tid">${esc(x.id || '—')}</span>
            <span class="tname">${esc(x.technique)}${sub}</span></div>
          ${rules ? `<div class="trules">Evidence rules: ${rules}</div>` : ''}
        </div>`;
      }
      html += `</div>`;
    }
  }
  if ((out.mbc || []).length) {
    const mbc = out.mbc.slice(0, 8).map(m => `${esc(m.behavior || m.objective)}`).join(' · ');
    html += `<div class="att-mbc"><b>MBC:</b> ${mbc}</div>`;
  }
  box.innerHTML = html;
}

// ---- Show/hide details (evidence APIs + IG blocks + technical details) ----
function setDetailsOpen(open) {
  const panel = document.getElementById('detailsPanel');
  const btn = document.getElementById('detailsToggle');
  if (!panel || !btn) return;
  panel.classList.toggle('hidden', !open);
  btn.querySelector('.dt-text').textContent = open ? 'Hide details' : 'Show details';
  btn.classList.toggle('open', open);   // caret ›  →  quay 90° bằng CSS
  btn.setAttribute('aria-expanded', String(open));
}
(function () {
  const btn = document.getElementById('detailsToggle');
  if (btn) btn.addEventListener('click', () =>
    setDetailsOpen(document.getElementById('detailsPanel').classList.contains('hidden')));
})();

// ---- Sidebar navigation ----
// Hai loại mục: data-tab = đổi hẳn panel; data-goto = ở lại tab scan và cuộn tới 1 khối.
// Tiêu đề trang (h1 + phụ đề) lấy từ data-title/data-sub của chính mục được bấm.
function showPanel(name) {
  document.querySelectorAll('.panel').forEach(p => p.classList.toggle('active', p.id === name));
  if (name === 'drift') loadDrift();
  if (name === 'evo') loadEvolution();
  if (name === 'history') renderHistory();
}
function setPageHead(item) {
  document.querySelectorAll('.nav-item').forEach(x => x.classList.remove('active'));
  item.classList.add('active');
  const t = document.getElementById('pageTitle'), s = document.getElementById('pageSub');
  if (t && item.dataset.title) t.textContent = item.dataset.title;
  if (s && item.dataset.sub) s.textContent = item.dataset.sub;
}
document.querySelectorAll('.nav-item').forEach(item => {
  item.addEventListener('click', () => {
    setPageHead(item);
    if (item.dataset.tab) {
      showPanel(item.dataset.tab);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } else if (item.dataset.goto) {
      showPanel('scan');
      const el = document.getElementById(item.dataset.goto);
      // khối chưa có (chưa phân tích file nào) → đưa về ô upload thay vì không làm gì
      const target = (el && el.offsetParent !== null) ? el : document.getElementById('uploadCard');
      if (target) target.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }
  });
});
function openTab(name) {
  const t = document.querySelector(`.nav-item[data-tab="${name}"]`);
  if (t) t.click();
}
document.querySelectorAll('.link-btn[data-tab]').forEach(b =>
  b.addEventListener('click', () => openTab(b.dataset.tab)));

// ---- Upload & analyze (multi-file queue, processed one by one) ----
const drop = document.getElementById('drop');
const fileInput = document.getElementById('fileInput');
const queueEl = document.getElementById('queue');
drop.addEventListener('click', () => fileInput.click());
fileInput.addEventListener('change', () => { enqueue(fileInput.files); fileInput.value = ''; });
['dragover','dragenter'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.add('drag'); }));
['dragleave','drop'].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.remove('drag'); }));
drop.addEventListener('drop', ev => enqueue(ev.dataTransfer.files));

const MAX_BATCH = 5;      // giới hạn số file nhận mỗi lần thả
let queue = [];
let processing = false;
let seq = 0;
let shownItemId = null;   // item đang hiển thị kết quả (để ẩn nếu bị xoá)

// Backend xử lý TUẦN TỰ (1 file/lượt: Ghidra + GPU). Nhưng để có CẢM GIÁC ĐA LUỒNG, mọi
// thanh tiến độ chạy NGAY từ lúc thả file — mỗi thanh một tốc độ / điểm "chờ" khác nhau (bò
// tiệm cận rồi giữ ở ~84-94% cho tới khi file đó THỰC SỰ phân tích xong → nhảy 100%). Bỏ
// đồng hồ; giữ dòng mô tả pha. Đây là hiệu ứng thị giác, không phải song song thật.

function enqueue(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  if (files.length > MAX_BATCH) alert(`Taking the first ${MAX_BATCH} files (queue limit).`);
  for (const file of files.slice(0, MAX_BATCH)) {
    const item = {
      id: ++seq, file, status: 'active', result: null, done: false,
      t0: performance.now(),
      speed: 0.6 + Math.random() * 0.95,   // nhanh/chậm khác nhau giữa các file
      cap: 0.84 + Math.random() * 0.10,    // điểm "chờ" khác nhau (84-94%)
      pct: 0,
    };
    queue.push(item);
    const div = document.createElement('div');
    div.id = 'q-' + item.id; queueEl.appendChild(div); item.el = div;
    renderActive(item);        // khung bar + stage
    startFakeAnim(item);       // chạy NGAY (không đợi tới lượt)
  }
  syncQueueHead();
  processQueue();              // xử lý THẬT, tuần tự
}

// Xử lý THẬT tuần tự — fake anim của mọi item vẫn chạy độc lập
async function processQueue() {
  if (processing) return;
  const item = queue.find(q => !q.started && !q.done && q.status === 'active');
  if (!item) return;
  processing = true;
  item.started = true;
  await analyzeReal(item);
  processing = false;
  processQueue();
}

async function analyzeReal(item) {
  const fd = new FormData(); fd.append('file', item.file);
  try {
    const res = await fetch('/api/analyze', { method: 'POST', body: fd });
    if (res.status === 413) {
      const e = await res.json(); item.status = 'error'; item.error = e.error || 'File too large';
    } else {
      item.result = await res.json(); item.status = 'done';
    }
  } catch (e) {
    item.status = 'error'; item.error = String(e);
  }
  item.done = true;   // fake anim sẽ đẩy nốt lên 100% rồi chốt badge
}

// pha suy ra từ % — mỗi item ở pha khác nhau (do tốc độ khác nhau) → trông như song song
function stageForPct(p) {
  if (p < 42) return 'Disassembling (Ghidra)…';
  if (p < 64) return 'Encoding graph (PalmTree + AED)…';
  if (p < 76) return 'Classifying (GNN model)…';
  return 'Explaining (Integrated Gradients)…';
}

function startFakeAnim(item) {
  const k = 0.14;   // độ dốc bò tiệm cận
  const tick = () => {
    if (item.removed) return;
    if (item.done) {
      item.pct = Math.min(100, item.pct + 7);   // xong thật → đẩy nhanh lên 100%
      setBar(item, item.pct);
      if (item.pct >= 100) { finalizeItem(item); return; }
    } else {
      const el = (performance.now() - item.t0) / 1000;
      const frac = 1 - Math.exp(-k * el * item.speed);   // tiệm cận 1, giảm dần
      item.pct = frac * item.cap * 100;                  // giữ dưới cap cho tới khi xong
      setBar(item, item.pct, stageForPct(item.pct));
    }
    item._raf = requestAnimationFrame(tick);
  };
  item._raf = requestAnimationFrame(tick);
}

const X_BTN = '<button class="q-x" type="button" title="Remove from queue">×</button>';

function renderActive(item) {
  const el = item.el; if (!el) return;
  el.className = 'q-item active';
  el.innerHTML = `<div class="q-head"><span class="q-name">${esc(item.file.name)}</span>
      <span class="q-status"><span class="q-spin"></span></span>${X_BTN}</div>
    <div class="q-bar"><div class="q-fill"></div></div><div class="q-stage">Starting…</div>`;
  bindX(item);
}

function setBar(item, pct, stage) {
  const el = item.el; if (!el) return;
  const fill = el.querySelector('.q-fill'); if (fill) fill.style.width = pct + '%';
  if (stage != null) { const st = el.querySelector('.q-stage'); if (st) st.textContent = stage; }
}

function finalizeItem(item) {
  const el = item.el; if (!el || item.removed) return;
  const name = esc(item.file.name);
  if (item.status === 'error') {
    el.className = 'q-item error';
    el.innerHTML = `<div class="q-head"><span class="q-name">${name}</span>
      <span class="q-status">Error: ${esc(item.error || '')}</span>${X_BTN}</div>`;
    bindX(item);
    return;
  }
  const d = item.result, v = d.verdict;
  const fam = d.family ? ' · ' + d.family : '';
  const badge = v === 'benign' ? 'BENIGN'
    : v === 'zero_day' ? 'ZERO-DAY' + fam
    : v === 'malware' ? 'MALWARE' + fam : 'UNKNOWN';
  el.className = 'q-item done v-' + v;
  el.innerHTML = `<div class="q-head"><span class="q-name">${name}</span>
    <span class="q-badge v-${v}">${esc(badge)}</span>${X_BTN}</div>`;
  el.onclick = () => showResult(item);
  bindX(item);
  pushHistory(item);  // ghi vào File History (localStorage) trước khi hiện báo cáo
  showResult(item);   // hiện báo cáo file này ngay khi nó chốt
}

function bindX(item) {
  const x = item.el && item.el.querySelector('.q-x');
  if (x) x.addEventListener('click', ev => { ev.stopPropagation(); removeItem(item.id); });
}

// ---- Xoá khỏi hàng đợi ----
function removeItem(id) {
  const i = queue.findIndex(q => q.id === id);
  if (i < 0) return;
  const item = queue[i];
  item.removed = true;                       // file đang chạy: bỏ kết quả khi nó xong
  if (item._raf) cancelAnimationFrame(item._raf);
  if (item.el && item.el.parentNode) item.el.parentNode.removeChild(item.el);
  queue.splice(i, 1);
  if (shownItemId === item.id) {             // đang hiện kết quả của nó → ẩn báo cáo
    document.getElementById('result').classList.add('hidden');
    shownItemId = null;
  }
  syncQueueHead();
}

function syncQueueHead() {
  const head = document.getElementById('queueHead');
  if (head) head.classList.toggle('hidden', queue.length === 0);
}

(function () {
  const btn = document.getElementById('queueClear');
  if (btn) btn.addEventListener('click', () => {
    queue.slice().forEach(q => removeItem(q.id));
  });
})();
function showResult(item) {
  queue.forEach(q => q.el && q.el.classList.remove('sel'));
  if (item.el) item.el.classList.add('sel');
  shownItemId = item.id;
  currentFile = item.file;   // để nút ATT&CK gửi lại đúng file này
  renderResult(item.result);
  document.getElementById('verdictCard').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}
function esc(s) {
  return String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
}

const RECO = {
  benign:   'No dangerous behavior detected. Still scan further if the source is untrusted.',
  malware:  'Isolate the file now — do not open or run it. Notify your security team.',
  zero_day: '⚠ Suspected NEW variant — isolate and submit the sample for deep analysis.',
  unknown:  'Not a valid PE file / could not be analyzed.',
};
// Hero verdict = icon + tiêu đề lớn + 1 dòng phụ. Backend trả label dạng
// "MALWARE — Lumma family" → tách ở dấu — để lấy đúng chữ của backend làm dòng phụ
// (đúng theo họ/ngữ cảnh), chỉ khi thiếu mới dùng câu dự phòng bên dưới.
const V_ICON = { benign: '#i-shield-ok', malware: '#i-shield-bad', zero_day: '#i-bolt', unknown: '#i-help' };
const V_SUB = {
  benign:   'Screened clean by the detection gate',
  malware:  'Flagged malicious by the detection gate',
  zero_day: 'Suspected new variant — no known family fits',
  unknown:  'Could not be analyzed as a PE file',
};
function splitLabel(d) {
  const parts = String(d.label || '').split('—');
  const title = (parts.shift() || '').trim() || String(d.verdict || 'unknown').toUpperCase();
  let sub = parts.join('—').trim() || V_SUB[d.verdict] || '';
  sub = sub.charAt(0).toUpperCase() + sub.slice(1);   // label backend viết thường sau dấu —
  return [title, sub];
}

function renderResult(d) {
  // Mỗi kết quả mới → thu gọn phần chi tiết (trừ khi người dùng bật mở sẵn trong Settings)
  setDetailsOpen(optAutoDetails());

  // Lưu kết quả hiện tại + reset khối AI; chỉ hiện khi có model chạy + LLM khả dụng
  currentResult = d;
  currentAttack = null;
  const aiBox = document.getElementById('aiReport');
  const aiBlock = document.getElementById('aiBlock');
  const aiHint = document.getElementById('aiAttackHint');
  if (aiBox) { aiBox.className = 'ai-report hidden'; aiBox.textContent = ''; }
  if (aiHint) aiHint.textContent = '';
  if (aiBlock) aiBlock.classList.toggle('hidden', !(llmAvailable && d.model_info));

  // Khối ATT&CK (đặt TRƯỚC AI report): chỉ hiện khi có capa + có file thật (không phải demo)
  const atkBlock = document.getElementById('attackBlock');
  const atkRes = document.getElementById('attackResult');
  if (atkRes) { atkRes.className = 'attack-result hidden'; atkRes.textContent = ''; }
  if (atkBlock) atkBlock.classList.toggle('hidden', !(attackAvailable && currentFile));

  // ---- Tier 1: verdict banner ----
  const vb = document.getElementById('verdictBox');
  vb.className = 'verdict v-' + d.verdict;
  // Zero-day: % là mức giống tương đối giữa các họ đã biết, KHÔNG phải độ tin cậy
  const conf = (d.confidence != null)
    ? `${d.verdict === 'zero_day' ? 'Closest match' : 'Confidence'}: ${Math.round(d.confidence * 100)}%`
    : '';
  const fam = d.family ? ` · Family: ${d.family}` : '';
  const engineLabel = (d.engine === 'gnn') ? 'GNN model'
    : (d.engine === 'heuristic_fallback') ? 'Heuristic (fallback)' : 'Heuristic';
  let timePill = '';
  if (d.model_info && d.model_info.timings_s) {
    const t = Object.values(d.model_info.timings_s).reduce((a, b) => a + b, 0);
    timePill = `<span class="pill">${t.toFixed(1)}s</span>`;
  }
  // Transparency: which layer decided benign/malicious — real model vs heuristic rules
  let basisPill = '';
  if (d.verdict_basis) {
    const isModel = d.verdict_basis === 'model';
    basisPill = `<span class="pill ${isModel ? 'basis-model' : 'basis-heuristic'}"
      title="Basis of the benign/malicious verdict">Verdict: ${isModel ? 'model' : 'rules'}</span>`;
  }
  const rec = RECO[d.verdict] || '';
  const ico = V_ICON[d.verdict] || V_ICON.unknown;
  const [vTitle, vSub] = splitLabel(d);
  vb.innerHTML = `
    <div class="v-hd">
      <span class="v-ico"><svg class="icon" viewBox="0 0 24 24"><use href="${ico}"/></svg></span>
      <div class="v-txt">
        <div class="title">${esc(vTitle)}</div>
        <div class="v-sub">${esc(vSub)}</div>
      </div>
    </div>
    <div class="meta"><span class="pill">${engineLabel}</span>${basisPill}${timePill}</div>
    ${conf ? `<div class="conf">${conf}${fam}</div>` : ''}
    ${rec ? `<div class="recommend">${rec}</div>` : ''}`;

  // ---- fallback notice ----
  const fn = document.getElementById('fallbackNotice');
  if (d.engine === 'heuristic_fallback') {
    fn.className = 'notice';
    fn.textContent = 'Model pipeline failed, fell back to heuristics: ' + (d.engine_error || '');
  } else { fn.className = 'hidden'; fn.textContent = ''; }

  renderGauge(d);

  // ---- explanation ----
  document.getElementById('explanation').textContent = d.explanation || '';

  // ---- evidence: suspicious APIs ----
  const ev = document.getElementById('evidence');
  ev.innerHTML = (d.evidence && d.evidence.length)
    ? d.evidence.map(e => `<li><code>${e.api}</code> — ${e.meaning}</li>`).join('')
    : '<li style="border-left-color:var(--st-good);background:var(--st-good-wash)">No suspicious APIs found.</li>';

  renderEvidenceNodes(d);

  renderMetrics(d);

  // ---- reliability warnings (small graph / packed) ----
  const wz = document.getElementById('warnings');
  wz.innerHTML = (d.warnings && d.warnings.length)
    ? d.warnings.map(w => `<div class="notice">⚠ ${w}</div>`).join('')
    : '';

  // ---- family ranking ----
  // Khi zero-day, % chỉ là mức giống TƯƠNG ĐỐI giữa 6 họ đã biết (softmax buộc chọn 1 họ,
  // và bão hoà trên mẫu ngoài phân phối) → đổi nhãn để không bị đọc nhầm là độ tin cậy.
  const fh = document.getElementById('familyHead');
  if (fh) fh.textContent = (d.verdict === 'zero_day')
    ? 'Closest known families (relative)' : 'Family match';
  const fr = document.getElementById('familyRanking');
  fr.innerHTML = (d.family_ranking && d.family_ranking.length)
    ? d.family_ranking.map(r => `
        <div class="fam-bar">
          <div class="lbl"><span>${r.family}</span><b>${Math.round(r.score * 100)}%</b></div>
          <div class="track"><div class="fill" style="width:${Math.round(r.score * 100)}%"></div></div>
        </div>`).join('')
    : '<p class="muted small">No known family matched.</p>';

  // ---- file info ----
  const f = d.features || {};
  document.getElementById('fileinfo').innerHTML = `
    <li><span>Name</span><b>${f.filename || '-'}</b></li>
    <li><span>Type</span><b>${f.is_dll ? 'DLL' : (f.is_pe ? 'EXE' : 'Not PE')}</b></li>
    <li><span>Sections</span><b>${f.n_sections ?? '-'}</b></li>
    <li><span>Imported APIs</span><b>${f.n_imports ?? '-'}</b></li>
    <li><span>Max entropy</span><b>${f.max_section_entropy ?? '-'}${f.has_high_entropy_section ? ' ⚠ packed' : ''}</b></li>
    <li><span>Size</span><b>${d.size_bytes ? (d.size_bytes / 1024).toFixed(1) + ' KB' : '-'}</b></li>`;

  renderTech(d);
  document.getElementById('result').classList.remove('hidden');
}

// ---- Key metrics: confidence · novelty · variant-of-family ----
// 3 số quan trọng nhất, đọc được từ xa khi demo. Nhãn nói rõ ý nghĩa để không đọc nhầm
// "% giống họ nào nhất" thành "chắc chắn là họ đó" (softmax bão hoà trên mẫu lạ).
function renderMetrics(d) {
  const box = document.getElementById('metrics');
  if (!box) return;
  const pct = v => Math.round(v * 100) + '%';
  const tiles = [];

  if (d.confidence != null) {
    const isZd = d.verdict === 'zero_day';
    tiles.push({
      val: pct(d.confidence),
      lbl: isZd ? 'Closest family match' : 'Family confidence',
      sub: d.family ? `${d.family}` : '—',
      cls: isZd ? 'warn' : (d.confidence >= 0.7 ? 'good' : 'warn'),
      ic: '#i-share',
    });
  }
  // Novelty KHÔNG còn là tile — đã hiển thị bằng radial gauge (renderGauge). Tránh trùng lặp.
  if (d.variant_score != null) {
    const v = d.variant_score;
    tiles.push({
      val: pct(v),
      lbl: `Variant of ${d.variant_of || 'family'}`,
      sub: v >= 0.5 ? 'Likely a NEW variant of it'
         : (v >= 0.2 ? 'Possibly a modified sample' : 'Looks like a plain sample'),
      cls: v >= 0.5 ? 'crit' : (v >= 0.2 ? 'warn' : 'good'),
      ic: '#i-dna',
    });
  }
  box.innerHTML = tiles.map(t => `
    <div class="metric ${t.cls}">
      <div class="val">${t.val}</div>
      <div class="lbl">${t.lbl}</div>
      <div class="sub">${t.sub}</div>
      <svg class="icon wm" viewBox="0 0 24 24"><use href="${t.ic}"/></svg>
    </div>`).join('');
}

// ---- Novelty radial gauge (SVG ring, guarded: GNN path only) ----
// Vòng tròn tiến độ 0→1 (bắt đầu 12h, thuận chiều), màu theo vùng, có mốc ngưỡng zero-day 0.6.
function renderGauge(d) {
  const g = document.getElementById('noveltyGauge');
  if (d.novelty_score == null) { g.className = 'hidden'; g.innerHTML = ''; return; }
  const n = Math.max(0, Math.min(1, d.novelty_score)), pct = Math.round(n * 100);
  const zoneText = n < 0.4 ? 'Matches a known family' : (n < 0.6 ? 'Somewhat novel' : 'Suspected new variant');
  const color = n < 0.4 ? 'var(--st-good)' : (n < 0.6 ? 'var(--st-warning)' : 'var(--st-critical)');
  const r = 54, C = 2 * Math.PI * r, val = n * C;
  const ta = (-90 + 0.6 * 360) * Math.PI / 180;          // mốc ngưỡng 0.6 (từ đỉnh, thuận chiều)
  const tx = 70 + r * Math.cos(ta), ty = 70 + r * Math.sin(ta);
  const ood = (d.model_info && d.model_info.ood) || {};
  const near = ood.nearest_family ? ` Nearest: <b>${esc(ood.nearest_family)}</b>` : '';
  const dist = (ood.distance != null) ? ` (dist ${ood.distance})` : '';
  g.className = 'signal-card';
  g.innerHTML = `
    <h3>Zero-day signal</h3>
    <svg class="radial" viewBox="0 0 140 140" role="img" aria-label="Novelty ${pct}%">
      <circle class="radial-track" cx="70" cy="70" r="${r}"/>
      <circle class="radial-val" cx="70" cy="70" r="${r}" stroke="${color}"
        stroke-dasharray="${val.toFixed(1)} ${C.toFixed(1)}" transform="rotate(-90 70 70)"/>
      <circle class="radial-thresh" cx="${tx.toFixed(1)}" cy="${ty.toFixed(1)}" r="3.2"/>
      <text class="radial-num" x="70" y="72" style="fill:${color}">${pct}%</text>
      <text class="radial-lbl" x="70" y="90">novelty</text>
    </svg>
    <div class="signal-cap">${zoneText}.${near}${dist}<br>
      <span class="muted">Zero-day threshold 60%</span></div>`;
}

// ---- IG evidence nodes (guarded) ----
function renderEvidenceNodes(d) {
  const wrap = document.getElementById('evidenceNodesWrap');
  const box = document.getElementById('evidenceNodes');
  if (!(d.evidence_nodes && d.evidence_nodes.length)) { wrap.className = 'hidden'; box.innerHTML = ''; return; }
  wrap.className = '';
  box.innerHTML = d.evidence_nodes.map(n => {
    const chips = (n.apis || []).map(a => `<span class="chip">${a}</span>`).join('');
    const mn = (n.mnemonics || []).join(' · ');
    return `<div class="ig-node">
      <div class="hd"><span class="cp">block ${n.cpid} @ ${n.addr}</span>
        <span class="sc">IG ${Number(n.ig_score).toFixed(3)}</span></div>
      ${mn ? `<div class="mn">${mn}</div>` : ''}${chips}</div>`;
  }).join('');
  const faith = d.model_info && d.model_info.ig && d.model_info.ig.faithfulness;
  if (faith) box.innerHTML += `<div class="ig-foot">${faith}</div>`;
}

// ---- Technical details (guarded, collapsed) ----
function renderTech(d) {
  const t = document.getElementById('techDetails');
  if (!d.model_info) { t.innerHTML = ''; return; }
  const m = d.model_info, ts = m.timings_s || {};
  const rows = [
    ['Model', m.model],
    ['Checkpoint', m.checkpoint],
    ['Device', m.device],
    ['Graph', m.graph ? `${m.graph.n_nodes} blocks · ${m.graph.n_edges} edges` : '-'],
    ['Timings (s)', Object.entries(ts).map(([k, v]) => `${k} ${v}`).join(' · ')],
    ['Novelty method', m.ood ? m.ood.method : '-'],
    ['IG steps', m.ig ? m.ig.steps : '-'],
  ];
  if (d.variant_score != null) {
    rows.push(['Variant score',
      `${d.variant_score} = family match ${d.confidence} × novelty ${d.novelty_score} ` +
      `(derived indicator, not a calibrated probability)`]);
  }
  t.innerHTML = `<details class="tech"><summary>Technical details</summary>
    <ul class="kv">${rows.map(([k, v]) => `<li><span>${k}</span><b>${v ?? '-'}</b></li>`).join('')}</ul>
  </details>`;
}

// ---- Deep-link: #drift, #evo, #history, #settings ----
window.addEventListener('load', () => {
  const h = location.hash.slice(1);
  if (['scan', 'drift', 'evo', 'history', 'settings'].includes(h)) openTab(h);
});

// ---- Drift chart ----
let driftChart = null;
async function loadDrift() {
  const d = await (await fetch('/api/timetravel')).json();
  document.getElementById('driftNote').textContent = d.note;
  const ctx = document.getElementById('driftChart');
  if (driftChart) driftChart.destroy();
  // Nền tối: chữ/lưới mặc định của Chart.js là màu đậm → phải đổi cho đọc được
  const css = getComputedStyle(document.documentElement);
  Chart.defaults.color = css.getPropertyValue('--ink-2').trim() || '#b9b7b1';
  Chart.defaults.borderColor = css.getPropertyValue('--grid').trim() || '#2e2e34';
  driftChart = new Chart(ctx, {
    type: 'bar',
    data: {
      labels: ['Old malware (known)', 'New malware (zero-day)'],
      datasets: d.models.map(m => ({
        label: m.name, backgroundColor: m.color,
        data: [m.pre_drift_f1, m.post_drift_f1]
      }))
    },
    options: {
      responsive: true,
      plugins: { title: { display: true, text: 'F1 accuracy (%) as malware evolves' },
                 legend: { position: 'bottom' } },
      scales: { y: { beginAtZero: true, max: 100, title: { display: true, text: 'F1 (%)' } } }
    }
  });
  const h = d.highlight;
  document.getElementById('driftStats').innerHTML = `
    <div class="stat"><div class="big">${h.malevo_drop}</div><div class="cap">pts — MalEvo drop</div></div>
    <div class="stat"><div class="big">${h.baseline_avg_drop}</div><div class="cap">pts — avg baseline drop</div></div>
    <div class="stat"><div class="big">+${h.lead_over_best_baseline}</div><div class="cap">pts — MalEvo lead on new malware</div></div>`;
}

// ---- Evolution ----
async function loadEvolution() {
  const d = await (await fetch('/api/evolution')).json();
  document.getElementById('alerts').innerHTML = d.alerts.map(a => `
    <div class="alert ${a.level}">
      <span class="dot"></span>
      <span class="fam">${a.family}</span>
      <span>${a.msg} <span class="lv">(Level: ${a.level === 'high' ? 'High' : 'Medium'})</span></span>
    </div>`).join('');

  document.getElementById('evolution').innerHTML = d.families.map(f => `
    <div class="evo-family">
      <h4>${f.family}</h4>
      <div class="timeline">
        ${f.variants.map((v, i) => `
          ${i > 0 ? '<span class="arrow">→</span>' : ''}
          <div class="node ${v.new ? 'new' : ''}">
            <span class="yr">${v.year}</span>${v.label}
            ${v.new ? '<span class="badge-new">NEW</span>' : ''}
          </div>`).join('')}
      </div>
    </div>`).join('');
}

// ==================== Preferences (localStorage, tab Settings) ====================
function pref(k, dflt) {
  try { const v = localStorage.getItem('malevo.' + k); return v === null ? dflt : v; }
  catch (e) { return dflt; }
}
function setPref(k, v) { try { localStorage.setItem('malevo.' + k, v); } catch (e) {} }
function optAutoDetails() { return pref('autoDetails', '0') === '1'; }
function optKeepHistory() { return pref('keepHistory', '1') === '1'; }

(function initSettings() {
  const ad = document.getElementById('optAutoDetails');
  const kh = document.getElementById('optKeepHistory');
  if (ad) {
    ad.checked = optAutoDetails();
    ad.addEventListener('change', () => setPref('autoDetails', ad.checked ? '1' : '0'));
  }
  if (kh) {
    kh.checked = optKeepHistory();
    kh.addEventListener('change', () => {
      setPref('keepHistory', kh.checked ? '1' : '0');
      if (kh.checked) saveHist();
      else { try { localStorage.removeItem(HKEY); } catch (e) {} }   // tắt = quên luôn bản đã lưu
    });
  }
})();

// ==================== File history (Recent analyses + tab History) ====================
// CHỈ lưu metadata + JSON kết quả trong localStorage của trình duyệt — KHÔNG lưu nội dung file
// (mẫu có thể là malware thật; xem quy tắc an toàn của dự án (chỉ phân tích tĩnh)). Mở lại 1 dòng = vẽ lại báo cáo đã
// có, không gửi lại file lên server.
const HKEY = 'malevo.history';
const HMAX = 30;
let hist = [];
function loadHist() {
  try { hist = JSON.parse(localStorage.getItem(HKEY)) || []; } catch (e) { hist = []; }
}
function saveHist() {
  if (!optKeepHistory()) return;
  try { localStorage.setItem(HKEY, JSON.stringify(hist)); }
  catch (e) {                       // hết quota → cắt bớt rồi thử lại đúng 1 lần
    hist = hist.slice(0, 8);
    try { localStorage.setItem(HKEY, JSON.stringify(hist)); } catch (e2) {}
  }
}
function pushHistory(item) {
  const d = item && item.result;
  if (!d) return;
  let secs = null;
  if (d.model_info && d.model_info.timings_s) {
    secs = Object.values(d.model_info.timings_s).reduce((a, b) => a + b, 0);
  } else if (item.t0) {
    secs = (performance.now() - item.t0) / 1000;
  }
  hist.unshift({
    id: 'h' + Date.now() + '-' + item.id,
    name: item.file.name, verdict: d.verdict, family: d.family || null,
    confidence: (d.confidence != null) ? d.confidence : null,
    secs, at: Date.now(), result: d,
  });
  hist = hist.slice(0, HMAX);
  saveHist();
  renderHistory();
}
function removeHistory(id) { hist = hist.filter(x => x.id !== id); saveHist(); renderHistory(); }

const V_BADGE = { benign: 'BENIGN', malware: 'MALWARE', zero_day: 'ZERO-DAY', unknown: 'UNKNOWN' };
function fmtWhen(ts) {
  const d = new Date(ts);
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
    + '  ' + d.toLocaleTimeString('en-GB', { hour12: false });
}
function histRow(h) {
  return `<tr data-hid="${h.id}">
    <td class="fname">${esc(h.name)}</td>
    <td><span class="badge v-${h.verdict}">${V_BADGE[h.verdict] || 'UNKNOWN'}</span></td>
    <td class="dim">${h.family ? esc(h.family) : '—'}</td>
    <td class="num">${h.confidence != null ? Math.round(h.confidence * 100) + '%' : '—'}</td>
    <td class="num dim">${h.secs != null ? h.secs.toFixed(1) + 's' : '—'}</td>
    <td class="dim">${fmtWhen(h.at)}</td>
    <td class="act"><button class="kebab" type="button" aria-label="Row actions">
      <svg class="icon" viewBox="0 0 24 24"><use href="#i-dots"/></svg></button></td>
  </tr>`;
}
function renderHistory() {
  const empty = `<tr class="empty"><td colspan="7">No file analyzed yet.</td></tr>`;
  const recent = document.getElementById('recentBody');
  const full = document.getElementById('historyBody');
  if (recent) recent.innerHTML = hist.length ? hist.slice(0, 5).map(histRow).join('') : empty;
  if (full) full.innerHTML = hist.length ? hist.map(histRow).join('') : empty;
}
function viewHistory(id) {
  const h = hist.find(x => x.id === id);
  if (!h) return;
  queue.forEach(q => q.el && q.el.classList.remove('sel'));
  shownItemId = null;
  currentFile = null;        // không còn file gốc → ẩn nút ATT&CK (capa cần chính file đó)
  renderResult(h.result);
  const nav = document.querySelector('.nav-item[data-tab="scan"]');
  if (nav) setPageHead(nav);
  showPanel('scan');
  requestAnimationFrame(() =>
    document.getElementById('verdictCard').scrollIntoView({ behavior: 'smooth', block: 'center' }));
}

document.querySelectorAll('#recentBody, #historyBody').forEach(tb => {
  tb.addEventListener('click', ev => {
    const tr = ev.target.closest('tr[data-hid]');
    if (!tr) return;
    const kb = ev.target.closest('.kebab');
    if (kb) { ev.stopPropagation(); openRowMenu(kb, tr.dataset.hid); return; }
    viewHistory(tr.dataset.hid);
  });
});
function openRowMenu(btn, id) {
  const m = document.getElementById('rowMenu');
  if (!m) return;
  m.innerHTML = `
    <button type="button" data-act="view"><svg class="icon" viewBox="0 0 24 24"><use href="#i-search"/></svg>View report</button>
    <button type="button" class="danger" data-act="del"><svg class="icon" viewBox="0 0 24 24"><use href="#i-trash"/></svg>Remove</button>`;
  m.classList.remove('hidden');
  const r = btn.getBoundingClientRect();
  m.style.top = (window.scrollY + r.bottom + 6) + 'px';
  m.style.left = Math.max(8, window.scrollX + r.right - m.offsetWidth) + 'px';
  m.querySelector('[data-act="view"]').onclick = () => { hideRowMenu(); viewHistory(id); };
  m.querySelector('[data-act="del"]').onclick = () => { hideRowMenu(); removeHistory(id); };
}
function hideRowMenu() { const m = document.getElementById('rowMenu'); if (m) m.classList.add('hidden'); }
document.addEventListener('click', ev => {
  if (!ev.target.closest('#rowMenu') && !ev.target.closest('.kebab')) hideRowMenu();
});
window.addEventListener('resize', hideRowMenu);
(function () {
  const b = document.getElementById('historyClear');
  if (b) b.addEventListener('click', () => {
    hist = [];
    try { localStorage.removeItem(HKEY); } catch (e) {}
    renderHistory();
  });
})();

// ==================== Theme: dark / light / system ====================
const THEMES = { light: ['#i-sun', 'Light'], dark: ['#i-moon', 'Dark'], auto: ['#i-monitor', 'System'] };
const THEME_ORDER = ['dark', 'light', 'auto'];
let themeMode = pref('theme', 'dark');
const mqLight = matchMedia('(prefers-color-scheme: light)');
function applyTheme() {
  const eff = themeMode === 'auto' ? (mqLight.matches ? 'light' : 'dark') : themeMode;
  document.documentElement.dataset.theme = eff;
  document.querySelectorAll('[data-theme-set]').forEach(b =>
    b.classList.toggle('on', b.dataset.themeSet === themeMode));
  const btn = document.getElementById('themeBtn');
  if (btn) {
    btn.querySelector('.t-ico use').setAttribute('href', THEMES[themeMode][0]);
    btn.querySelector('.t-lbl').textContent = THEMES[themeMode][1];
  }
  // Chart.js "nướng" màu chữ/lưới vào lúc vẽ → phải vẽ lại biểu đồ khi đổi theme
  if (driftChart) loadDrift();
}
function setTheme(m) { themeMode = m; setPref('theme', m); applyTheme(); }
document.querySelectorAll('[data-theme-set]').forEach(b =>
  b.addEventListener('click', () => setTheme(b.dataset.themeSet)));
(function () {
  const btn = document.getElementById('themeBtn');
  if (btn) btn.addEventListener('click', () =>
    setTheme(THEME_ORDER[(THEME_ORDER.indexOf(themeMode) + 1) % THEME_ORDER.length]));
})();
mqLight.addEventListener('change', () => { if (themeMode === 'auto') applyTheme(); });

// ==================== boot ====================
loadHist();
renderHistory();
applyTheme();
