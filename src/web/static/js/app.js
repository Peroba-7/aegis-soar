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
  if (!res.ok) throw new Error(typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail ?? res.statusText));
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

async function act(id, action) {
  try {
    await api(`/api/incidents/${id}/${action}`, { method: "POST", body: JSON.stringify({ actor: "analista" }) });
  } catch (e) { alert(e.message); }
  refresh();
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

function renderIncidents(list) {
  $("#incidents").innerHTML = list.length ? list.map((i) => `
    <tr>
      <td>${esc(i.incident_id)}</td>
      <td>${esc(i.source_sensor)}<br><small>${esc(i.event_type)}</small></td>
      <td>${esc(i.target_ip)}${i.occurrences > 1 ? ` <span class="count" title="Visto ${i.occurrences} vezes">×${i.occurrences}</span>` : ""}</td>
      <td class="sev-${esc(i.severity)}">${esc(i.severity)}</td>
      <td>${threatBadges(i)}</td>
      <td><span class="pill s-${esc(i.state)}">${esc(i.state)}</span></td>
      <td><small>${esc(reason(i))}</small></td>
      <td>${(canAct() ? ACTIONS[i.state] || [] : []).map(([a, l, c]) =>
        `<button class="small ${c}" data-id="${esc(i.incident_id)}" data-action="${a}">${l}</button>`).join("")}</td>
    </tr>`).join("") : `<tr><td colspan="8" style="color:var(--muted)">Nenhum incidente ainda.</td></tr>`;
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
    const [list, audit] = await Promise.all([api("/api/incidents"), api("/api/audit")]);
    renderStats(list); renderIncidents(list); renderAudit(audit);
  } catch (e) { console.error(e); }
}

$("#incidents").addEventListener("click", (e) => {
  const b = e.target.closest("button[data-action]");
  if (b) act(b.dataset.id, b.dataset.action);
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
