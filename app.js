"use strict";
/* App del movil: copia cifrada del panel, consulta sin conexion y tickets en cola.
   Los datos se guardan cifrados en el telefono (IndexedDB). Se descifran en memoria con tu contrasena. */

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const nf = (n, d = 2) => new Intl.NumberFormat("es-ES", {minimumFractionDigits: d, maximumFractionDigits: d, useGrouping: "always"}).format(n);
const money = (n, c = "EUR", d = 2) => n == null ? "—" : `${nf(n, d)} ${c === "EUR" ? "€" : c}`;
const signed = (n, c) => n == null ? `<span class="small">variable</span>` : `<span style="color:${n > 0 ? "var(--green)" : "var(--ink)"}">${n > 0 ? "+" : ""}${money(n, c)}</span>`;
const MES = ["ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic"];
const d8 = s => new Date(s.slice(0, 10) + "T00:00:00");
const fdate = s => s ? d8(s).toLocaleDateString("es-ES", {day: "2-digit", month: "2-digit", year: "numeric"}) : "Sin fecha";
const ymd = d => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
const NIVEL = {urgente: "URGENTE", revisar: "REVISAR", info: "INFO"};
const COL = {seguro: "var(--orange)", vivienda: "var(--accent)", ingreso: "var(--green)", aviso: "var(--red)", otro: "#8A919C"};
const TIPO = {seguro: "Seguro", hipoteca: "Préstamo", alquiler_arrendador: "Alquiler (arrendador)", alquiler_inquilino: "Alquiler", propiedad: "Propiedad", laboral: "Contrato laboral", candidatura: "Candidatura"};
const b64 = buf => { let s = ""; const a = new Uint8Array(buf); for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode(...a.subarray(i, i + 0x8000)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const AAD = new TextEncoder().encode("panel-movil");
const LOCK_AFTER_MS = 3 * 60 * 1000;

// ---------------- almacenamiento local (IndexedDB) ----------------
const idb = (() => {
  let dbp;
  const open = () => dbp ||= new Promise((res, rej) => {
    const r = indexedDB.open("panel-movil", 1);
    r.onupgradeneeded = () => { r.result.createObjectStore("kv"); r.result.createObjectStore("tickets", {keyPath: "id"}); };
    r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
  });
  const tx = async (store, mode, fn) => { const db = await open(); return new Promise((res, rej) => { const t = db.transaction(store, mode); const out = fn(t.objectStore(store)); t.oncomplete = () => res(out instanceof IDBRequest ? out.result : out); t.onerror = () => rej(t.error); }); };
  return {
    get: k => tx("kv", "readonly", s => s.get(k)),
    set: (k, v) => tx("kv", "readwrite", s => s.put(v, k)),
    tickets: () => tx("tickets", "readonly", s => s.getAll()),
    putTicket: t => tx("tickets", "readwrite", s => s.put(t)),
    delTicket: id => tx("tickets", "readwrite", s => s.delete(id)),
  };
})();

// ---------------- cifrado (mismo formato que el PC: PBKDF2-SHA256 + AES-256-GCM) ----------------
async function deriveKey(password, salt, iter) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({name: "PBKDF2", hash: "SHA-256", salt, iterations: iter}, base, {name: "AES-GCM", length: 256}, false, ["encrypt", "decrypt"]);
}
async function openBlob(blob, password) {
  const key = await deriveKey(password, unb64(blob.salt), blob.iter);
  const pt = await crypto.subtle.decrypt({name: "AES-GCM", iv: unb64(blob.nonce), additionalData: AAD}, key, unb64(blob.ct));
  return {key, data: JSON.parse(new TextDecoder().decode(pt))};
}
async function seal(obj, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), nonce = crypto.getRandomValues(new Uint8Array(12)), iter = 600000;
  const key = await deriveKey(password, salt, iter);
  const ct = await crypto.subtle.encrypt({name: "AES-GCM", iv: nonce, additionalData: AAD}, key, new TextEncoder().encode(JSON.stringify(obj)));
  return {formato: "panel-movil", v: 1, kdf: "pbkdf2-sha256", iter, salt: b64(salt), nonce: b64(nonce), ct: b64(ct)};
}
async function encBytes(key, bytes) { const iv = crypto.getRandomValues(new Uint8Array(12)); return {iv: b64(iv), ct: b64(await crypto.subtle.encrypt({name: "AES-GCM", iv}, key, bytes))}; }
async function decBytes(key, e) { return new Uint8Array(await crypto.subtle.decrypt({name: "AES-GCM", iv: unb64(e.iv)}, key, unb64(e.ct))); }

// ---------------- sesion ----------------
let S = null;          // {key, data, salt, password} solo en memoria mientras esta desbloqueado
let lastActive = Date.now(), hiddenAt = null;
["click", "touchstart", "keydown", "scroll"].forEach(e => addEventListener(e, () => lastActive = Date.now(), {passive: true}));
document.addEventListener("visibilitychange", () => { if (document.hidden) hiddenAt = Date.now(); else { if (hiddenAt && Date.now() - hiddenAt > LOCK_AFTER_MS) lock(); hiddenAt = null; } });
setInterval(() => { if (S && Date.now() - lastActive > LOCK_AFTER_MS * 2) lock(); }, 15000);
function lock() { S = null; showLock(); }

async function boot() {
  if ("serviceWorker" in navigator && location.protocol === "https:") navigator.serviceWorker.register("sw.js").catch(() => {});
  const copia = await idb.get("copia");
  if (!copia) return showWelcome();
  showLock();
}

function lockShell(inner) {
  $("#root").innerHTML = `<div class="lock"><form id="f"><svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#9DB5F2" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><rect x="4" y="10" width="16" height="11" rx="2"></rect><path d="M8 10V7a4 4 0 0 1 8 0v3"></path></svg>${inner}</form></div>`;
}

function showWelcome(msg = "") {
  lockShell(`<div><h1>Panel en el móvil</h1><p style="margin-top:6px">Importa la copia cifrada que preparas en el PC (Ajustes › App del móvil). Se guarda cifrada en este teléfono.</p></div>
    <label class="btn blue" style="cursor:pointer">Importar copia del PC<input type="file" id="file" accept=".panel,application/octet-stream,application/json" hidden></label>
    <div class="err" id="err">${esc(msg)}</div>
    <div class="note">Sin conexión con internet: la copia solo llega desde tu PC. Nadie puede abrirla sin tu contraseña.</div>`);
  $("#file").onchange = () => importCopy($("#file").files[0]);
}

async function importCopy(file) {
  if (!file) return;
  let blob;
  try { blob = JSON.parse(await file.text()); if (blob.formato !== "panel-movil") throw 0; }
  catch { return S ? toast("Ese archivo no es una copia del panel.") : showWelcome("Ese archivo no es una copia del panel."); }
  lockShell(`<div><h1>Confirma la contraseña</h1><p style="margin-top:6px">La de tu panel del PC.</p></div>
    <label class="f">Contraseña maestra<input type="password" id="p" autocomplete="current-password" required></label>
    <div class="err" id="err"></div><button class="btn blue" id="go">Guardar copia</button>`);
  $("#p").focus();
  $("#f").onsubmit = async e => {
    e.preventDefault(); $("#go").disabled = true; $("#go").textContent = "Descifrando…";
    try {
      const pw = $("#p").value; const {key, data} = await openBlob(blob, pw);
      await idb.set("copia", blob);
      S = {key, data, password: pw}; lastActive = Date.now(); go("inicio");
    } catch { $("#err").textContent = "Contraseña incorrecta o archivo dañado."; $("#go").disabled = false; $("#go").textContent = "Guardar copia"; }
  };
}

function showLock() {
  lockShell(`<div><h1>Panel bloqueado</h1><p style="margin-top:6px">Introduce tu contraseña maestra.</p></div>
    <label class="f">Contraseña maestra<input type="password" id="p" autocomplete="current-password" required></label>
    <div class="err" id="err"></div><button class="btn blue" id="go">Desbloquear</button>
    <div class="note">Se bloquea al salir de la app unos minutos. Los datos están cifrados en el teléfono.</div>`);
  $("#f").onsubmit = async e => {
    e.preventDefault(); $("#go").disabled = true; $("#go").textContent = "Descifrando…";
    try { const pw = $("#p").value; const {key, data} = await openBlob(await idb.get("copia"), pw); S = {key, data, password: pw}; lastActive = Date.now(); go(location.hash.slice(1) || "inicio"); }
    catch { $("#err").textContent = "Contraseña incorrecta."; $("#go").disabled = false; $("#go").textContent = "Desbloquear"; }
  };
}

function toast(msg) { const t = document.createElement("div"); t.textContent = msg; t.style.cssText = "position:fixed;left:16px;right:16px;bottom:90px;background:#15181D;color:#fff;padding:12px 14px;border-radius:10px;z-index:9;font-size:14px"; document.body.append(t); setTimeout(() => t.remove(), 3200); }

// ---------------- estructura ----------------
const ICON = {
  inicio: '<path d="M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/>',
  agenda: '<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/>',
  contratos: '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5M10 13h6M10 17h6"/>',
  inversiones: '<path d="M4 19V9M10 19V5M16 19v-7M22 19H2"/>',
  tickets: '<path d="M4 7h3l2-3h6l2 3h3v13H4z"/><circle cx="12" cy="13" r="4"/>',
};
async function shell(title, sub, body, tab) {
  const pend = (await idb.tickets()).filter(t => !t.enviado).length;
  $("#root").innerHTML = `<header class="top"><div><div class="t">${title}</div><div class="s">${sub || `Copia del ${fdate(S.data.generado)} ${esc(S.data.generado.slice(11, 16))}`}</div></div><button id="lk">Bloquear</button></header>
    <main>${body}</main>
    <nav class="tabs" aria-label="Secciones">${[["inicio", "Inicio"], ["agenda", "Agenda"], ["contratos", "Contratos"], ["inversiones", "Inversión"], ["tickets", "Tickets"]].map(([k, l]) =>
      `<button data-go="${k}" class="${tab === k ? "on" : ""}" aria-current="${tab === k ? "page" : "false"}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICON[k]}</svg><span>${l}${k === "tickets" && pend ? `<span class="badge">${pend}</span>` : ""}</span></button>`).join("")}</nav>`;
  $("#lk").onclick = lock;
  $$("[data-go]").forEach(b => b.onclick = () => go(b.dataset.go));
}
function go(view, ...args) {
  if (!S) return showLock();
  history.replaceState(null, "", "#" + [view, ...args].join("/"));
  (V[view] || V.inicio)(...args); scrollTo(0, 0);
}
const V = {};

// ---------------- vistas ----------------
const evRow = e => { const d = d8(e.fecha); return `<div class="row" ${e.contrato_id ? `data-c="${e.contrato_id}" style="cursor:pointer"` : ""}><div style="display:flex;gap:12px;align-items:center;min-width:0">
  <div class="date"><div>${String(d.getDate()).padStart(2, "0")}</div><div>${MES[d.getMonth()]}</div></div><i class="dot" style="background:${COL[e.tipo] || COL.otro}"></i>
  <div style="min-width:0"><div style="font-weight:500">${esc(e.titulo)}</div><div class="small" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(e.cuenta || e.nota || "")}</div></div></div>
  <div class="b" style="white-space:nowrap">${e.tipo === "aviso" ? `<span class="tag ${e.nivel}">${NIVEL[e.nivel]}</span>` : signed(e.importe, e.divisa)}</div></div>`; };
const bindRows = () => $$("[data-c]").forEach(r => r.onclick = () => go("contrato", r.dataset.c));

V.inicio = async () => {
  const D = S.data, today = ymd(new Date());
  const hip = D.contratos.find(c => c.tipo === "hipoteca"), alq = D.contratos.find(c => c.tipo === "alquiler_arrendador");
  const cuota = hip?.recurrentes[0]?.importe, renta = alq?.recurrentes[0]?.importe;
  const inv = D.inversiones[0];
  const prox = D.agenda.filter(e => e.fecha >= today).slice(0, 5);
  const old = Math.round((Date.now() - new Date(D.generado.replace(" ", "T"))) / 864e5);
  await shell("Resumen", null, `
    ${old >= 7 ? `<div class="card" style="background:#FDF1D6;border-color:#F1DFA8">La copia tiene ${old} días. Sincroniza con el PC para actualizarla.</div>` : ""}
    <div class="kpis">
      <div class="kpi"><div class="l">Neto del piso</div><div class="v" style="color:var(--green)">${renta && cuota ? money(renta + cuota, "EUR", 0) : "—"}</div><div class="d">al mes, antes de IBI</div></div>
      <div class="kpi"><div class="l">Cartera ${esc(inv?.simbolo || "")}</div><div class="v">${inv ? money(inv.valor, inv.divisa, 0) : "—"}</div><div class="d" style="color:${(inv?.resultado || 0) >= 0 ? "var(--green)" : "var(--red)"}">${inv ? `${inv.resultado >= 0 ? "+" : ""}${money(inv.resultado)}` : ""}</div></div></div>
    <section class="card"><div style="display:flex;justify-content:space-between;align-items:baseline"><h2>Próximos cobros</h2><button class="back" data-go2="agenda">Ver agenda</button></div>${prox.map(evRow).join("") || `<p class="small">Nada próximo.</p>`}</section>
    <section class="card"><h2>Avisos</h2>${D.avisos.slice(0, 6).map(a => `<div class="row" ${a.contrato_id ? `data-c="${a.contrato_id}"` : ""} style="align-items:flex-start;cursor:pointer"><div><div class="b">${esc(a.titulo)}</div><div class="small">${esc(a.detalle || "")}${a.fecha ? " · " + fdate(a.fecha) : ""}</div></div><span class="tag ${a.nivel}">${NIVEL[a.nivel]}</span></div>`).join("")}</section>`, "inicio");
  bindRows(); $$("[data-go2]").forEach(b => b.onclick = () => go(b.dataset.go2));
};

let RANGO = 30, FILTRO = "todo";
V.agenda = async () => {
  const today = new Date(new Date().toDateString()), end = ymd(new Date(today.getTime() + RANGO * 864e5));
  const ev = S.data.agenda.filter(e => e.fecha >= ymd(today) && e.fecha <= end && (FILTRO === "todo" || e.tipo === FILTRO));
  const cargos = ev.filter(e => e.importe < 0).reduce((a, e) => a - e.importe, 0), ingr = ev.filter(e => e.importe > 0 && e.divisa === "EUR").reduce((a, e) => a + e.importe, 0);
  await shell("Agenda", null, `
    <div class="seg" role="group" aria-label="Periodo">${[[7, "7 días"], [30, "30 días"], [90, "3 meses"]].map(([k, l]) => `<button data-r="${k}" class="${RANGO === k ? "on" : ""}">${l}</button>`).join("")}</div>
    <div style="display:flex;gap:6px;overflow-x:auto">${[["todo", "Todo"], ["seguro", "Seguros"], ["vivienda", "Vivienda"], ["ingreso", "Ingresos"], ["aviso", "Avisos"]].map(([k, l]) =>
      `<button data-fl="${k}" style="border:1px solid ${FILTRO === k ? "var(--ink)" : "#DCDFE4"};background:${FILTRO === k ? "var(--ink)" : "#fff"};color:${FILTRO === k ? "#fff" : "#3A4049"};border-radius:16px;padding:7px 12px;font-size:13px;white-space:nowrap">${l}</button>`).join("")}</div>
    <div class="card" style="display:flex;justify-content:space-between;gap:8px"><div><div class="small">Cargos</div><div class="b">${money(cargos)}</div></div><div><div class="small">Ingresos (€)</div><div class="b" style="color:var(--green)">${money(ingr)}</div></div><div><div class="small">Avisos</div><div class="b">${ev.filter(e => e.tipo === "aviso").length}</div></div></div>
    <section class="card">${ev.map(evRow).join("") || `<p class="small">Nada en este periodo.</p>`}</section>
    <p class="small">La copia incluye los próximos 4 meses.</p>`, "agenda");
  $$("[data-r]").forEach(b => b.onclick = () => { RANGO = +b.dataset.r; V.agenda(); });
  $$("[data-fl]").forEach(b => b.onclick = () => { FILTRO = b.dataset.fl; V.agenda(); });
  bindRows();
};

V.contratos = async () => {
  const D = S.data, groups = {};
  D.contratos.forEach(c => (groups[c.tipo === "seguro" ? "Seguros" : (c.activo || "Otros")] ||= []).push(c));
  await shell("Contratos y seguros", null, Object.entries(groups).map(([g, cs]) => `<section class="card"><h2>${esc(g)}</h2>${cs.map(c => `<div class="row" data-c="${c.id}" style="cursor:pointer">
    <div style="min-width:0"><div style="font-weight:500">${esc(c.titulo)}</div><div class="small">${esc(TIPO[c.tipo] || c.tipo)}${c.entidad ? " · " + esc(c.entidad) : ""}</div></div>
    <span class="tag ${c.estado === "vigente" ? "ok" : "revisar"}">${esc((c.estado || "").toUpperCase())}</span></div>`).join("")}</section>`).join(""), "contratos");
  bindRows();
};

V.contrato = async id => {
  const c = S.data.contratos.find(x => String(x.id) === String(id)); if (!c) return go("contratos");
  const av = S.data.avisos.filter(a => a.contrato_id === c.id);
  await shell(esc(c.titulo), esc([TIPO[c.tipo], c.activo].filter(Boolean).join(" · ")), `
    <button class="back" id="bk">← Contratos</button>
    ${c.resumen ? `<div class="card">${esc(c.resumen)}</div>` : ""}
    ${av.length ? `<section class="card"><h2>Avisos</h2>${av.map(a => `<div class="row" style="align-items:flex-start"><div><div class="b">${esc(a.titulo)}</div><div class="small">${esc(a.detalle || "")}${a.fecha ? " · " + fdate(a.fecha) : ""}</div></div><span class="tag ${a.nivel}">${NIVEL[a.nivel]}</span></div>`).join("")}</section>` : ""}
    <section class="card"><h2>Condiciones</h2>${c.condiciones.map(x => `<div class="fact"><div class="l">${esc(x.campo)}</div><div class="v">${x.valor ? esc(x.valor) : `<span class="pend">Pendiente</span>`}</div>${x.fuente ? `<div class="small">${esc(x.fuente)}</div>` : ""}</div>`).join("")}</section>
    ${c.recurrentes.length ? `<section class="card"><h2>Pagos</h2>${c.recurrentes.map(r => `<div class="row"><div><div style="font-weight:500">${esc(r.concepto)}</div><div class="small">${r.mes ? `Anual, ${r.dia}/${r.mes}` : `Día ${r.dia} de cada mes`}</div></div><div class="b">${signed(r.importe, r.divisa)}</div></div>`).join("")}</section>` : ""}
    <p class="small">Los documentos se quedan en el PC.</p>`, "contratos");
  $("#bk").onclick = () => go("contratos");
};

V.inversiones = async () => {
  await shell("Inversiones", null, S.data.inversiones.map(i => `
    <div class="kpis"><div class="kpi"><div class="l">${esc(i.nombre)}</div><div class="v">${new Intl.NumberFormat("es-ES", {maximumFractionDigits: 8}).format(i.cantidad)} ${esc(i.simbolo)}</div><div class="d">${esc(i.plataforma || "")}</div></div>
      <div class="kpi"><div class="l">Valor</div><div class="v">${money(i.valor, i.divisa)}</div><div class="d" style="color:${i.resultado >= 0 ? "var(--green)" : "var(--red)"}">${i.resultado >= 0 ? "+" : ""}${money(i.resultado)}</div></div>
      <div class="kpi"><div class="l">Invertido</div><div class="v">${money(i.invertido, i.divisa)}</div></div>
      <div class="kpi"><div class="l">Precio medio</div><div class="v">${money(i.precio_medio, i.divisa, 0)}</div></div></div>
    <p class="small" style="margin:0">Valor a ${money(i.precio, i.divisa, 0)} (${esc(i.precio_fuente || "")}, ${esc(i.precio_fecha || "")}).</p>
    <section class="card"><h2>Operaciones</h2>${i.operaciones.map(o => `<div class="row"><div><div style="font-weight:500">${o.tipo === "compra" ? "Compra" : "Venta"} · ${new Intl.NumberFormat("es-ES", {maximumFractionDigits: 8}).format(o.cantidad)} ${esc(i.simbolo)}</div><div class="small">${fdate(o.fecha)} ${o.fecha.slice(11, 16)} · a ${money(o.precio, i.divisa, 0)}</div></div><div class="b">${money(o.importe, i.divisa)}</div></div>`).join("")}</section>`).join("") || `<div class="card">Sin inversiones.</div>`, "inversiones");
};

// ---------------- tickets ----------------
async function shrink(file) {
  const img = await createImageBitmap(file);
  const k = Math.min(1, 1600 / Math.max(img.width, img.height));
  const c = document.createElement("canvas"); c.width = Math.round(img.width * k); c.height = Math.round(img.height * k);
  c.getContext("2d").drawImage(img, 0, 0, c.width, c.height);
  return new Promise(res => c.toBlob(b => res(b), "image/jpeg", 0.82));
}

V.tickets = async () => {
  const list = (await idb.tickets()).sort((a, b) => b.fecha.localeCompare(a.fecha));
  const pend = list.filter(t => !t.enviado), sent = list.filter(t => t.enviado);
  const thumbs = {};
  for (const t of list) { try { thumbs[t.id] = URL.createObjectURL(new Blob([await decBytes(S.key, t.img)], {type: "image/jpeg"})); } catch { thumbs[t.id] = ""; } }
  const row = t => `<div class="ticket"><img src="${thumbs[t.id]}" alt=""><div style="flex:1;min-width:0"><div style="font-weight:500">${esc(t.nota || "Ticket")}</div>
    <div class="small">${fdate(t.fecha)} ${t.fecha.slice(11, 16)}${t.importe ? " · " + money(+t.importe) : ""}${t.enviado ? " · enviado " + fdate(t.enviado) : ""}</div></div>
    <button class="back" data-del="${t.id}" style="color:var(--red)">Borrar</button></div>`;
  await shell("Tickets", `${pend.length} pendientes de enviar al PC`, `
    <section class="card"><h2>Nuevo ticket</h2>
      <label class="btn dark" style="cursor:pointer;margin-top:12px">Hacer foto<input type="file" id="cam" accept="image/*" capture="environment" hidden></label>
      <div id="nuevo" style="display:none;margin-top:12px;flex-direction:column;gap:10px">
        <img id="prev" alt="" style="width:100%;max-height:260px;object-fit:contain;background:var(--soft);border-radius:10px">
        <label class="f">Comercio o nota<input type="text" id="nota" placeholder="Supermercado, gasolina…"></label>
        <label class="f">Importe (opcional)<input type="number" id="imp" step="0.01" min="0" inputmode="decimal" placeholder="0,00"></label>
        <button class="btn blue" id="save">Guardar cifrado</button></div></section>
    <section class="card"><div style="display:flex;justify-content:space-between;align-items:baseline"><h2>Pendientes</h2><span class="small">${pend.length}</span></div>
      ${pend.map(row).join("") || `<p class="small">No hay tickets pendientes.</p>`}
      ${pend.length ? `<button class="btn blue" id="send" style="margin-top:12px">Enviar al PC</button><p class="small" style="margin:8px 0 0">Crea un archivo cifrado y lo comparte. Elige Quick Share y tu PC; en el panel, Ajustes › Importar tickets del móvil.</p>` : ""}</section>
    ${sent.length ? `<section class="card"><div style="display:flex;justify-content:space-between;align-items:baseline"><h2>Enviados</h2><button class="back" id="clean">Vaciar enviados</button></div>${sent.map(row).join("")}</section>` : ""}
    <section class="card"><h2>Actualizar copia</h2><p class="small" style="margin:6px 0 12px">Abre aquí la copia nueva que prepares en el PC.</p>
      <label class="btn" style="cursor:pointer">Importar copia nueva<input type="file" id="upd" accept=".panel,application/octet-stream,application/json" hidden></label></section>`, "tickets");
  let photo = null;
  $("#cam").onchange = async () => {
    const f = $("#cam").files[0]; if (!f) return;
    photo = await shrink(f); $("#prev").src = URL.createObjectURL(photo); $("#nuevo").style.display = "flex"; $("#nota").focus();
  };
  $("#save").onclick = async () => {
    if (!photo) return; $("#save").disabled = true;
    const now = new Date(); const fecha = `${ymd(now)} ${String(now.getHours()).padStart(2, "0")}:${String(now.getMinutes()).padStart(2, "0")}`;
    await idb.putTicket({id: crypto.randomUUID(), fecha, nota: $("#nota").value.trim(), importe: $("#imp").value.trim(), img: await encBytes(S.key, new Uint8Array(await photo.arrayBuffer())), enviado: null});
    toast("Ticket guardado cifrado"); V.tickets();
  };
  $$("[data-del]").forEach(b => b.onclick = async () => { if (confirm("¿Borrar este ticket del móvil?")) { await idb.delTicket(b.dataset.del); V.tickets(); } });
  $("#clean") && ($("#clean").onclick = async () => { for (const t of sent) await idb.delTicket(t.id); V.tickets(); });
  $("#upd").onchange = async () => {
    const f = $("#upd").files[0]; if (!f) return;
    try {
      const blob = JSON.parse(await f.text()); const {key, data} = await openBlob(blob, S.password);
      // los tickets pendientes se vuelven a cifrar con la clave nueva
      for (const t of await idb.tickets()) { const raw = await decBytes(S.key, t.img); t.img = await encBytes(key, raw); await idb.putTicket(t); }
      await idb.set("copia", blob); S.key = key; S.data = data; toast("Copia actualizada"); go("inicio");
    } catch { toast("No se pudo abrir: ¿es una copia de este panel con la misma contraseña?"); }
  };
  $("#send") && ($("#send").onclick = async () => {
    $("#send").disabled = true; $("#send").textContent = "Cifrando…";
    try {
      const out = [];
      for (const t of pend) out.push({nombre: `Ticket ${t.fecha.slice(8, 10)}/${t.fecha.slice(5, 7)} ${t.nota || ""}`.trim(), fecha: t.fecha, mime: "image/jpeg", nota: t.nota, importe: t.importe, data: b64(await decBytes(S.key, t.img))});
      const blob = await seal({tickets: out, desde: "movil", creado: new Date().toISOString()}, S.password);
      const name = `panel-tickets-${ymd(new Date())}.panel`;
      const file = new File([JSON.stringify(blob)], name, {type: "application/octet-stream"});
      if (navigator.canShare && navigator.canShare({files: [file]})) await navigator.share({files: [file], title: "Tickets para el panel"});
      else { const a = document.createElement("a"); a.href = URL.createObjectURL(file); a.download = name; a.click(); }
      const now = ymd(new Date()); for (const t of pend) { t.enviado = now; await idb.putTicket(t); }
      toast("Archivo de tickets listo"); V.tickets();
    } catch (e) { toast(e.name === "AbortError" ? "Envío cancelado" : "No se pudo crear el archivo"); $("#send").disabled = false; $("#send").textContent = "Enviar al PC"; }
  });
};

boot();
