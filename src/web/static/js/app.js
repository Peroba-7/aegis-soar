const $ = (s) => document.querySelector(s);
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const store = {
  get() { try { return localStorage.getItem("aegis_key") || ""; } catch { return ""; } },
  set(v) { try { localStorage.setItem("aegis_key", v); } catch {} },
  clear() { try { localStorage.removeItem("aegis_key"); } catch {} },
};
let apiKey = store.get();
let me = null;

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json" };
  if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
  const res = await fetch(path, { ...opts, headers });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401) { showLogin(); throw new Error("Não autenticado"); }
  if (!res.ok) {
    let msg = res.statusText;
    if (typeof data.detail === "string") msg = data.detail;
    else if (Array.isArray(data.detail) && data.detail[0]?.msg) msg = data.detail[0].msg.replace(/^Value error, /, "");
    throw new Error(msg);
  }
  return data;
}

function showLogin(msg = "") {
  me = null;
  $("#login").hidden = false;
  $("#login-msg").textContent = msg;
  $("#user").textContent = "";
  $("#logout").hidden = true;
}

async function loadMe() {
  me = await api("/api/me");
  $("#login").hidden = true;
  $("#user").textContent = me.auth ? `${me.name} (${me.role})` : "";
  $("#logout").hidden = !me.auth;
  $("#new-incident").hidden = !["analyst", "sensor"].includes(me.role);
}

const canAct = () => me && me.role === "analyst";

const ACTIONS = {
  AWAITING_APPROVAL: [["approve", "Aprovar", "ok"], ["reject", "Rejeitar", "bad"]],
  APPROVED: [["execute", "Executar", ""]],
  CONTAINED: [["rollback", "Rollback", "warn"]],
};

let aiEnabled = false;
fetch("/api/health").then((r) => r.json()).then((h) => { aiEnabled = !!h.ai; refresh(); }).catch(() => {});

function aiRow(i) {
  const s = i.ai_summary;
  if (!s || !s.text) return "";
  return `<tr class="ai-row"><td colspan="8"><span class="ai-tag" title="${esc(s.disclaimer || "")}">🤖 IA local · ${esc(s.model)}</span><div class="ai-text">${esc(s.text)}</div></td></tr>`;
}

async function act(id, action) {
  try {
    await api(`/api/incidents/${id}/${action}`, { method: "POST", body: JSON.stringify({ actor: "analista" }) });
  } catch (e) { alert(e.message); }
  refresh();
}

function bars(obj, palette) {
  const entries = Object.entries(obj || {});
  if (!entries.length) return '<span class="muted">—</span>';
  const max = Math.max(...entries.map(([, n]) => n));
  return entries.map(([k, n]) =>
    `<div class="bar-row"><span class="bar-label">${esc(k)}</span>` +
    `<span class="bar"><span class="bar-fill ${palette?.[k] || ''}" style="width:${Math.round((n / max) * 100)}%"></span></span>` +
    `<span class="bar-num">${n}</span></div>`).join("");
}

function fmtDuration(sec) {
  if (sec == null) return "—";
  if (sec < 90) return `${Math.round(sec)}s`;
  if (sec < 5400) return `${(sec / 60).toFixed(1)} min`;
  return `${(sec / 3600).toFixed(1)} h`;
}

function renderMetrics(m) {
  const sevPalette = { CRITICAL: "f-bad", HIGH: "f-warn", MEDIUM: "f-info", LOW: "f-ok" };
  $("#metrics").innerHTML = `
    <div class="metric-tiles">
      <div class="mt"><b>${fmtDuration(m.mttr_seconds)}</b><span>Tempo médio até conter (MTTR)</span></div>
      <div class="mt"><b>${Math.round((m.auto_approval_rate || 0) * 100)}%</b><span>Auto-aprovação</span></div>
      <div class="mt"><b>${m.kev_count || 0}</b><span>Com exploração ativa (KEV)</span></div>
      <div class="mt"><b>${m.campaigns || 0}</b><span>Campanhas correlacionadas</span></div>
    </div>
    <div class="metric-cols">
      <div><h3>Por severidade</h3>${bars(m.by_severity, sevPalette)}</div>
      <div><h3>Por sensor</h3>${bars(m.by_sensor)}</div>
      <div><h3>Por estado</h3>${bars(m.by_state)}</div>
    </div>`;
}

function renderStats(list) {
  const count = (st) => list.filter((i) => st.includes(i.state)).length;
  const items = [
    ["Total", list.length],
    ["Aguardando aprovação", count(["AWAITING_APPROVAL"])],
    ["Contidos", count(["CONTAINED"])],
    ["Bloqueados por política", count(["BLOCKED_BY_POLICY"])],
  ];
  $("#stats").innerHTML = items.map(([l, n]) => `<div class="stat"><b>${n}</b><span>${l}</span></div>`).join("");
}

const STATE_PT = {
  APPROVED: "Aprovado", REJECTED: "Rejeitado", EXECUTING: "Executando", CONTAINED: "Contido",
  ROLLED_BACK: "Revertido", FAILED: "Falhou", AWAITING_APPROVAL: "Aguardando aprovação",
};

// Motivo = o que aconteceu por último com o incidente.
function reason(i) {
  const last = (i.history || []).at(-1);
  if (!last) return i.guardrail_reason;
  if (last.note) return last.note;
  return `${STATE_PT[last.to_state] || last.to_state} por ${last.actor}`;
}

function threatBadges(i) {
  const e = i.enrichment;
  if (!e || !e.cve) return "";
  const out = [`<span class="cve" title="${esc(e.note || "")}">${esc(e.cve)}</span>`];
  if (e.known_exploited) out.push(`<span class="kev" title="Explorada ativamente (CISA KEV)">KEV</span>`);
  if (e.kev_ransomware) out.push(`<span class="kev ransom" title="Ligada a ransomware">RANSOM</span>`);
  if (e.epss_score != null) {
    const pct = Math.round(e.epss_score * 100);
    const cls = pct >= 50 ? "epss hi" : pct >= 10 ? "epss mid" : "epss";
    out.push(`<span class="${cls}" title="Probabilidade de exploração (FIRST EPSS)">EPSS ${pct}%</span>`);
  }
  return out.join(" ");
}

function reputationBadge(i) {
  const r = i.reputation;
  if (!r || !r.listed) return "";
  const tor = r.sources.length === 1 && r.sources[0] === "tor_exit";
  return ` <span class="${tor ? "rep tor" : "rep"}" title="${esc(r.note || "")}">${tor ? "TOR" : "REPUTAÇÃO"}</span>`;
}

function domainBadge(i) {
  const d = i.domain_reputation;
  if (!d || !d.listed) return "";
  return ` <span class="rep phish" title="${esc(d.domain)}: ${esc(d.note || "")}">PHISHING</span>`;
}

function campaignBadge(i) {
  const c = i.correlation;
  if (!c || (c.count || 0) < 2) return "";
  const ips = (c.related_ips || []).join(", ");
  return ` <span class="campaign" title="Campanha '${esc(c.key)}' — também em: ${esc(ips)}">CAMPANHA ×${c.count}</span>`;
}

function renderIncidents(list) {
  $("#incidents").innerHTML = list.length ? list.map((i) => `
    <tr>
      <td>${esc(i.incident_id)}</td>
      <td>${esc(i.source_sensor)}<br><small>${esc(i.event_type)}</small></td>
      <td>${esc(i.target_ip)}${i.occurrences > 1 ? ` <span class="count" title="Visto ${i.occurrences} vezes">×${i.occurrences}</span>` : ""}</td>
      <td class="sev-${esc(i.severity)}">${esc(i.severity)}</td>
      <td>${threatBadges(i)}${reputationBadge(i)}${domainBadge(i)}${campaignBadge(i)}</td>
      <td><span class="pill s-${esc(i.state)}">${esc(i.state)}</span></td>
      <td><small>${esc(reason(i))}</small></td>
      <td>${(canAct() ? ACTIONS[i.state] || [] : []).map(([a, l, c]) =>
        `<button class="small ${c}" data-id="${esc(i.incident_id)}" data-action="${a}">${l}</button>`).join("")}${
        canAct() && aiEnabled ? `<button class="small" data-id="${esc(i.incident_id)}" data-action="summary" title="Resumo e sugestão pela IA local (Ollama)">🤖 IA</button>` : ""}</td>
    </tr>${aiRow(i)}`).join("") : `<tr><td colspan="9" style="color:var(--muted)">Nenhum incidente ainda.</td></tr>`;
}

function renderAudit(a) {
  const pill = $("#audit-status");
  pill.textContent = a.intact ? "Auditoria íntegra ✓" : "Auditoria ADULTERADA ✗";
  pill.style.background = a.intact ? "var(--ok)" : "var(--bad)";
  pill.title = a.message;
  $("#audit").innerHTML = a.entries.slice().reverse().map((e) =>
    `<li value="${e.index}"><b>${esc(e.event)}</b> ${esc(e.payload.incident_id || "")} ${esc(e.payload.to || (e.payload.occurrences ? `×${e.payload.occurrences}` : ""))} — ${esc(e.hash.slice(0, 16))}…</li>`).join("");
}

async function refresh() {
  if (!me || me.role === "sensor") return;
  try {
    const [list, audit, m] = await Promise.all([api("/api/incidents"), api("/api/audit"), api("/api/metrics")]);
    renderStats(list); renderIncidents(list); renderAudit(audit); renderMetrics(m);
  } catch (e) { console.error(e); }
}

$("#incidents").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-action]");
  if (!b || b.disabled) return;
  // Rollback desfaz uma contenção ativa: pede confirmação para evitar clique acidental.
  if (b.dataset.action === "rollback" &&
      !confirm(`Desfazer a contenção de ${b.dataset.id}?\n\nO IP volta a ter acesso imediatamente.`)) return;
  // Trava o botão até a resposta, evitando duplo clique (o próximo botão nasce no mesmo lugar).
  b.disabled = true;
  if (b.dataset.action === "summary") b.textContent = "Pensando…";
  act(b.dataset.id, b.dataset.action);
});

$("#incident-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const body = Object.fromEntries(new FormData(e.target));
  for (const k of Object.keys(body)) if (body[k] === "") delete body[k];
  if (body.ttl_seconds) body.ttl_seconds = Number(body.ttl_seconds);
  const msg = $("#form-msg");
  try {
    const inc = await api("/api/incidents", { method: "POST", body: JSON.stringify(body) });
    msg.className = "msg";
    msg.textContent = inc.occurrences > 1
      ? `IP já tem incidente ativo: somado a ${inc.incident_id} (visto ${inc.occurrences} vezes)`
      : `${inc.incident_id} → ${inc.state}`;
  } catch (err) { msg.className = "msg err"; msg.textContent = err.message; }
  refresh();
});

$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  apiKey = new FormData(e.target).get("key").trim();
  try {
    await loadMe();
    store.set(apiKey);
    e.target.reset();
    refresh();
  } catch {
    apiKey = "";
    showLogin("Chave inválida ou revogada.");
  }
});

$("#logout").addEventListener("click", () => { apiKey = ""; store.clear(); showLogin(); });

loadMe().then(refresh).catch(() => {});
setInterval(refresh, 5000);
