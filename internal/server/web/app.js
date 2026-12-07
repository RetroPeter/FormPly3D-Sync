// FormPly3D Sync status page. It signs in like a device ("Browser (Statusseite)") and shows the
// account's numbers and devices. Admins also manage the accounts here. On the very first start
// it asks for the admin account. The sign-in lives only in this tab.
"use strict";

const $ = (id) => document.getElementById(id);
const KEY = "formply-sync-token";
const PAGE = "Browser (Statusseite)";
const MIN_PASSWORD = 10;

let me = null; // the signed-in account: { username, admin, ... }

function token() {
  try { return sessionStorage.getItem(KEY); } catch { return null; }
}
function setToken(t) {
  try { t ? sessionStorage.setItem(KEY, t) : sessionStorage.removeItem(KEY); } catch { /* private mode */ }
}

class ApiError extends Error {
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}

// What the server's refusals mean, in words.
const REASONS = {
  bad_name: "Der Name darf Buchstaben, Ziffern und . _ - enthalten (höchstens 64 Zeichen).",
  short_password: "Das Passwort braucht mindestens 10 Zeichen.",
  exists: "Ein Konto mit diesem Namen gibt es schon.",
  last_admin: "Das letzte Admin-Konto muss bleiben.",
  setup_done: "Es gibt schon ein Admin-Konto. Bitte melde dich an.",
  bad_password: "Das aktuelle Passwort stimmt nicht.",
  bad_login: "Benutzer oder Passwort stimmt nicht.",
  rate_limited: "Zu viele Fehlversuche. Bitte warte ein paar Minuten.",
  self: "Dein eigenes Konto änderst du unter „Mein Konto“.",
  forbidden: "Dieses Konto darf keine Konten verwalten.",
  not_found: "Das Konto gibt es nicht mehr.",
  no_device: "Das Gerät ist schon abgemeldet.",
};
const reason = (e) => REASONS[e.code] || "Das ging nicht: " + e.message;

async function api(method, path, body) {
  const headers = { "Accept": "application/json" };
  const t = token();
  if (t) headers["Authorization"] = "Bearer " + t;
  if (body) headers["Content-Type"] = "application/json";
  const r = await fetch("/api/v1/" + path, { method, headers, body: body ? JSON.stringify(body) : undefined, cache: "no-store" });
  let data = null;
  try { data = r.status === 204 ? null : await r.json(); } catch { /* no JSON */ }
  if (r.status === 401 && path !== "auth/login") {
    setToken(null);
    me = null;
    if ($("dlg").open) $("dlg").close();
    show("login");
  }
  if (!r.ok) throw new ApiError(r.status, data && data.error, (data && data.message) || String(r.status));
  return data;
}

// ---------- layout ----------

function show(which) {
  for (const id of ["setup", "login", "overview", "account", "accounts"]) $(id).hidden = id !== which;
  const inside = !["setup", "login"].includes(which);
  $("tabs").hidden = !inside;
  $("who").hidden = !inside;
  for (const b of document.querySelectorAll(".tab")) b.classList.toggle("on", b.dataset.tab === which);
}

function message(form, kind, text) {
  for (const p of form.querySelectorAll(".err, .ok")) p.hidden = true;
  if (!text) return;
  const p = form.querySelector("." + kind);
  p.textContent = text;
  p.hidden = false;
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function size(bytes) {
  const units = ["Byte", "KB", "MB", "GB", "TB"];
  let v = bytes, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v : v.toLocaleString("de-DE", { maximumFractionDigits: 1 })) + " " + units[i];
}

function when(iso) {
  const d = new Date(iso);
  if (isNaN(d) || d.getFullYear() < 2000) return "–";
  const mins = Math.round((Date.now() - d) / 60000);
  if (mins < 2) return "gerade eben";
  if (mins < 60) return "vor " + mins + " Minuten";
  if (mins < 48 * 60) return "vor " + Math.round(mins / 60) + " Stunden";
  return d.toLocaleDateString("de-DE", { day: "numeric", month: "long", year: "numeric" });
}

// a new password, typed twice; answers the problem in words, or "" when it is fine
function passwordProblem(a, b) {
  if (a.length < MIN_PASSWORD) return REASONS.short_password;
  if (a !== b) return "Die beiden Passwörter sind nicht gleich.";
  return "";
}

// ---------- dialog ----------

// ask opens the dialog with fields (each { id, label, type, value, hint }) and calls run with
// their values when confirmed. run may throw; the dialog then shows the reason and stays open.
function ask({ title, text, fields = [], ok, danger = false, run }) {
  const dlg = $("dlg");
  $("dlgtitle").textContent = title;
  const body = $("dlgbody");
  body.replaceChildren();
  if (text) body.append(el("p", "dim", text));
  const inputs = {};
  for (const f of fields) {
    if (f.type === "checkbox") {
      const lab = el("label", "check");
      const box = el("input");
      box.type = "checkbox";
      box.checked = !!f.value;
      lab.append(box, document.createTextNode(" " + f.label));
      body.append(lab);
      inputs[f.id] = box;
      continue;
    }
    const lab = el("label", "", f.label);
    const inp = el("input");
    inp.type = f.type || "text";
    inp.value = f.value || "";
    if (f.type === "password") inp.autocomplete = "new-password";
    if (!f.type) { inp.autocapitalize = "off"; inp.spellcheck = false; }
    lab.append(inp);
    body.append(lab);
    if (f.hint) body.append(el("p", "hint", f.hint));
    inputs[f.id] = inp;
  }
  $("dlgerr").hidden = true;
  const okb = $("dlgok");
  okb.textContent = ok;
  okb.className = danger ? "danger-fill" : "accent";
  $("dlgform").onsubmit = async (e) => {
    e.preventDefault();
    const values = {};
    for (const [k, inp] of Object.entries(inputs)) values[k] = inp.type === "checkbox" ? inp.checked : inp.value;
    okb.disabled = true;
    try {
      await run(values);
      dlg.close();
    } catch (err) {
      $("dlgerr").textContent = err instanceof ApiError ? reason(err) : err.message;
      $("dlgerr").hidden = false;
    } finally {
      okb.disabled = false;
    }
  };
  dlg.showModal();
  const first = body.querySelector("input:not([type=checkbox])");
  (first || okb).focus();
}

// ---------- overview ----------

const MODES = { https: "HTTPS im Container", lan: "nur Heimnetz", proxy: "hinter Reverse-Proxy" };

async function loadOverview() {
  const [info, acc, devs] = await Promise.all([api("GET", "info"), api("GET", "account"), api("GET", "devices")]);
  me = acc.account;
  $("whoname").textContent = me.username;
  $("tab-accounts").hidden = !me.admin;
  $("pw-user").value = me.username;
  $("kc").textContent = me.key_check ? "festgelegt" : "noch nicht festgelegt (passiert beim ersten Gerät)";
  $("version").textContent = "Version " + info.version;
  $("mode").textContent = MODES[info.mode] || info.mode || "";
  $("c-server").textContent = location.origin;
  $("c-pin").textContent = info.tls_fingerprint || "";
  $("c-pinrow").hidden = !info.tls_fingerprint;
  $("c-rotate").hidden = !(me.admin && info.tls_rotatable);
  const ch = acc.usage_by_channel || {};
  const design = ch.design || acc;
  $("items").textContent = design.items;
  $("bytes").textContent = size(design.bytes) + " (aktuelle Fassungen)";
  $("revs").textContent = design.revisions ?? acc.revisions;
  $("stored").textContent = size(design.stored_bytes ?? acc.stored_bytes) + " mit Verlauf";
  // the Vault row is always there; without a Vault device it shows zeros and a hint
  const vault = ch.vault || {};
  $("v-items").textContent = vault.items || 0;
  $("v-bytes").textContent = size(vault.bytes || 0) + " (aktuelle Fassungen)";
  $("v-revs").textContent = vault.revisions || 0;
  $("v-stored").textContent = size(vault.stored_bytes || 0) + " mit Verlauf";
  $("v-trash").textContent = vault.trash_items || 0;
  $("v-trashbytes").textContent = size(vault.trash_bytes || 0) + ", 60 Tage wiederherstellbar";
  $("v-hint").hidden = (devs.devices || []).some((d) => /vault/i.test(d.app || ""));
  vaultUse = vault;
  $("v-actions").hidden = !(vault.revisions || vault.trash_items);
  $("v-purge").hidden = !vault.trash_items;
  const body = $("devices");
  body.replaceChildren();
  const list = (devs.devices || []).slice().sort((a, b) => new Date(b.last_seen) - new Date(a.last_seen));
  for (const d of list) {
    const tr = el("tr");
    const name = el("td", "", d.name || "Gerät");
    if (d.app) name.append(" ", el("span", "dim", "· " + d.app));
    if (d.id === devs.current) name.append(el("span", "tag", "diese Seite"));
    const act = el("td");
    if (d.id !== devs.current) {
      const b = el("button", "danger", "Sperren");
      b.addEventListener("click", () => ask({
        title: "Gerät sperren",
        text: "„" + (d.name || "Gerät") + "“ wird abgemeldet und muss sich mit dem Passwort neu anmelden.",
        ok: "Sperren", danger: true,
        run: async () => { await api("DELETE", "devices/" + encodeURIComponent(d.id)); await loadOverview(); },
      }));
      act.append(b);
    }
    tr.append(name, el("td", "", when(d.last_seen)), el("td", "", when(d.created_at)), act);
    body.append(tr);
  }
}

// what the Vault takes on the server, for the two buttons below its row
let vaultUse = {};

function purgeVaultTrash() {
  ask({
    title: "Papierkorb leeren",
    text: vaultUse.trash_items + " gelöschte Vault-Dateien (" + size(vaultUse.trash_bytes || 0) + ") werden sofort endgültig entfernt, statt nach 60 Tagen. Sie lassen sich danach nicht mehr wiederherstellen.",
    ok: "Endgültig leeren", danger: true,
    run: async () => { await api("DELETE", "trash?channel=vault"); await loadOverview(); },
  });
}

function emptyVault() {
  ask({
    title: "Vault-Daten leeren",
    text: "Alle Vault-Dateien deines Kontos werden vom Server entfernt: " + (vaultUse.items || 0) + " Dateien mit Verlauf und Papierkorb, zusammen " +
      size(vaultUse.stored_bytes || 0) + ". Die Dateien auf deinen Geräten und dem NAS bleiben unberührt, ebenso deine FormPly3D-Designs. " +
      "Gleicht ein Gerät die Bibliothek noch über den Server ab, lädt es danach nur geänderte Dateien wieder hoch. Das lässt sich nicht rückgängig machen.",
    fields: [{ id: "sure", type: "checkbox", label: "Ja, alle Vault-Daten auf dem Server endgültig löschen" }],
    ok: "Vault-Daten löschen", danger: true,
    run: async (v) => {
      if (!v.sure) throw new Error("Bitte zuerst den Haken setzen.");
      await api("DELETE", "items?channel=vault");
      await loadOverview();
    },
  });
}

// copy puts the text of the field next to the button on the clipboard; where the browser
// does not allow that (plain http), it selects the text for Strg+C.
async function copy(button) {
  const text = $(button.dataset.copy).textContent;
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = "Kopiert";
    setTimeout(() => { button.textContent = "Kopieren"; }, 1500);
  } catch {
    const range = document.createRange();
    range.selectNodeContents($(button.dataset.copy));
    const sel = getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }
}

// ---------- own account ----------

async function changePassword(e) {
  e.preventDefault();
  const form = $("pwform");
  const problem = passwordProblem($("pw-new").value, $("pw-new2").value);
  if (problem) return message(form, "err", problem);
  try {
    await api("PUT", "account/password", { current_password: $("pw-old").value, new_password: $("pw-new").value });
    for (const id of ["pw-old", "pw-new", "pw-new2"]) $(id).value = "";
    message(form, "ok", "Passwort geändert. Die anderen Geräte sind abgemeldet.");
  } catch (err) {
    message(form, "err", reason(err));
  }
}

// ---------- accounts (admins) ----------

// accounts whose devices are unfolded in the list (kept while the list reloads)
const unfolded = new Set();

async function loadAccounts() {
  const r = await api("GET", "admin/users");
  const body = $("users");
  body.replaceChildren();
  for (const u of r.users) {
    const self = u.name === r.self;
    const tr = el("tr");
    const name = el("td", "", u.name);
    if (u.admin) name.append(el("span", "tag", "Admin"));
    if (self) name.append(el("span", "tag quiet", "du"));
    const pass = el("td", "", u.passphrase_set ? "festgelegt" : "–");
    if (u.passphrase_set) {
      const reset = el("button", "link", "zurücksetzen");
      reset.addEventListener("click", () => ask({
        title: "Sync-Passphrase zurücksetzen",
        text: "Danach kann „" + u.name + "“ in der App eine neue Passphrase festlegen. Alle bisher hochgeladenen Designs " +
          "bleiben ohne die alte Passphrase unlesbar. Das nur tun, wenn sie verloren ist.",
        ok: "Zurücksetzen", danger: true,
        run: async () => { await api("POST", "admin/users/" + encodeURIComponent(u.name) + "/reset-passphrase"); await loadAccounts(); },
      }));
      pass.append(reset);
    }
    const act = el("td", "actions-cell");
    if (!self) {
      const pw = el("button", "", "Passwort");
      pw.addEventListener("click", () => setPassword(u));
      // the role as two choices side by side: the current one is red, the other switches to it
      const role = el("span", "seg");
      for (const [label, admin, tip] of [["Benutzer", false, "Admin-Rechte entziehen"], ["Admin", true, "Admin-Rechte geben"]]) {
        const b = el("button", u.admin === admin ? "on" : "", label);
        if (u.admin !== admin) {
          b.title = tip;
          b.addEventListener("click", () => setAdmin(u));
        }
        role.append(b);
      }
      const del = el("button", "danger", "Löschen");
      del.addEventListener("click", () => deleteUser(u));
      act.append(pw, role, del);
    }
    const devs = el("td");
    if (u.devices > 0) {
      const open = unfolded.has(u.name);
      const fold = el("button", "link fold", u.devices + (u.devices === 1 ? " Gerät " : " Geräte ") + (open ? "▴" : "▾"));
      fold.addEventListener("click", () => {
        open ? unfolded.delete(u.name) : unfolded.add(u.name);
        loadAccounts();
      });
      devs.append(fold);
    } else {
      devs.textContent = "–";
    }
    const chs = u.channels || {};
    const used = (c) => size((c && c.stored_bytes) || 0);
    tr.append(name, devs, el("td", "", when(u.last_seen)), el("td", "", used(chs.design || u)), el("td", "", used(chs.vault)), pass, act);
    body.append(tr);
    if (unfolded.has(u.name)) body.append(deviceRows(u, r.current));
  }
}

// deviceRows lists an account's devices under its row, each with "Sperren".
function deviceRows(u, current) {
  const tr = el("tr", "sub");
  const td = el("td");
  td.colSpan = 6;
  const list = el("div", "devlist");
  const devices = (u.device_list || []).slice().sort((a, b) => new Date(b.last_seen) - new Date(a.last_seen));
  for (const d of devices) {
    const row = el("div", "devrow");
    const name = el("span", "devname", (d.name || "Gerät") + (d.app ? " · " + d.app : ""));
    if (d.id === current) name.append(el("span", "tag", "diese Seite"));
    row.append(name, el("span", "dim", "zuletzt " + when(d.last_seen)), el("span", "dim", "seit " + when(d.created_at)));
    if (d.id !== current) {
      const b = el("button", "danger", "Sperren");
      b.addEventListener("click", () => ask({
        title: "Gerät sperren",
        text: "„" + (d.name || "Gerät") + "“ von „" + u.name + "“ wird abgemeldet und muss sich mit dem Passwort neu anmelden.",
        ok: "Sperren", danger: true,
        run: async () => {
          await api("DELETE", "admin/users/" + encodeURIComponent(u.name) + "/devices/" + encodeURIComponent(d.id));
          await loadAccounts();
        },
      }));
      row.append(b);
    } else {
      row.append(el("span"));
    }
    list.append(row);
  }
  td.append(list);
  tr.append(td);
  return tr;
}

function newUser() {
  ask({
    title: "Neues Konto",
    text: "Das Konto bekommt einen eigenen, verschlüsselten Bereich. Teile Name und Passwort der Person mit, die es nutzt.",
    fields: [
      { id: "name", label: "Benutzername" },
      { id: "pass", label: "Passwort", type: "password", hint: "Mindestens 10 Zeichen." },
      { id: "pass2", label: "Passwort wiederholen", type: "password" },
      { id: "admin", label: "Darf Konten verwalten (Admin)", type: "checkbox" },
    ],
    ok: "Anlegen",
    run: async (v) => {
      const problem = passwordProblem(v.pass, v.pass2);
      if (problem) throw new Error(problem);
      await api("POST", "admin/users", { username: v.name.trim(), password: v.pass, admin: v.admin });
      await loadAccounts();
    },
  });
}

function setPassword(u) {
  ask({
    title: "Neues Passwort für „" + u.name + "“",
    text: "Alle Geräte dieses Kontos werden abgemeldet und brauchen das neue Passwort. Die Designs bleiben erhalten.",
    fields: [
      { id: "pass", label: "Neues Passwort", type: "password", hint: "Mindestens 10 Zeichen." },
      { id: "pass2", label: "Neues Passwort wiederholen", type: "password" },
    ],
    ok: "Passwort setzen",
    run: async (v) => {
      const problem = passwordProblem(v.pass, v.pass2);
      if (problem) throw new Error(problem);
      await api("PUT", "admin/users/" + encodeURIComponent(u.name) + "/password", { password: v.pass });
      await loadAccounts();
    },
  });
}

function setAdmin(u) {
  ask({
    title: u.admin ? "Admin-Rechte entziehen" : "Admin-Rechte geben",
    text: u.admin
      ? "„" + u.name + "“ kann danach keine Konten mehr verwalten."
      : "„" + u.name + "“ kann danach hier alle Konten anlegen, ändern und löschen. Die Designs anderer Konten kann auch ein Admin nicht lesen.",
    ok: u.admin ? "Rechte entziehen" : "Rechte geben",
    run: async () => { await api("PUT", "admin/users/" + encodeURIComponent(u.name) + "/admin", { admin: !u.admin }); await loadAccounts(); },
  });
}

function deleteUser(u) {
  ask({
    title: "Konto „" + u.name + "“ löschen",
    text: "Das Konto, seine Geräte und alle seine Designs auf dem Server werden endgültig gelöscht. " +
      "Kopien auf den Geräten bleiben erhalten. Zum Bestätigen den Namen eintippen.",
    fields: [{ id: "confirm", label: "Name des Kontos" }],
    ok: "Endgültig löschen", danger: true,
    run: async (v) => {
      if (v.confirm.trim() !== u.name) throw new Error("Der Name stimmt nicht. Nichts wurde gelöscht.");
      await api("DELETE", "admin/users/" + encodeURIComponent(u.name));
      await loadAccounts();
    },
  });
}

// ---------- signing in ----------

async function open(which) {
  try {
    if (which === "accounts") await loadAccounts();
    else await loadOverview();
    show(which);
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 401)) alert(reason(e));
  }
}

// signedIn keeps one status page signed in: an earlier visit that was closed without signing
// out is signed out now.
async function signedIn(token) {
  setToken(token);
  const devs = await api("GET", "devices");
  for (const d of devs.devices || []) {
    if (d.name === PAGE && d.id !== devs.current) await api("DELETE", "devices/" + encodeURIComponent(d.id)).catch(() => {});
  }
  await open("overview");
}

async function signIn(e) {
  e.preventDefault();
  const form = $("loginform");
  message(form);
  $("signin").disabled = true;
  try {
    const r = await api("POST", "auth/login", { username: $("user").value.trim(), password: $("pass").value, device_name: PAGE });
    $("pass").value = "";
    await signedIn(r.token);
  } catch (err) {
    message(form, "err", reason(err));
  } finally {
    $("signin").disabled = false;
  }
}

async function setup(e) {
  e.preventDefault();
  const form = $("setupform");
  const problem = passwordProblem($("s-pass").value, $("s-pass2").value);
  if (problem) return message(form, "err", problem);
  const button = form.querySelector("button");
  button.disabled = true;
  try {
    const r = await api("POST", "setup", { username: $("s-user").value.trim(), password: $("s-pass").value, device_name: PAGE });
    $("s-pass").value = $("s-pass2").value = "";
    await signedIn(r.token);
  } catch (err) {
    if (err.code === "setup_done") show("login");
    message(err.code === "setup_done" ? $("loginform") : form, "err", reason(err));
  } finally {
    button.disabled = false;
  }
}

async function signOut() {
  try { await api("POST", "auth/logout"); } catch { /* already gone */ }
  setToken(null);
  me = null;
  show("login");
}

async function start() {
  // first start: the server has no admin yet (only asked from the home network)
  const state = await api("GET", "setup").catch(() => null);
  if (state && state.needed) {
    $("s-user").value = state.suggested_name || "Admin";
    show("setup");
    $("s-pass").focus();
    return;
  }
  if (token()) {
    await open("overview");
    if (me) return;
  }
  show("login");
  $("user").focus();
}

document.addEventListener("DOMContentLoaded", () => {
  $("loginform").addEventListener("submit", signIn);
  $("setupform").addEventListener("submit", setup);
  $("pwform").addEventListener("submit", changePassword);
  $("logout").addEventListener("click", signOut);
  $("newuser").addEventListener("click", newUser);
  $("v-purge").addEventListener("click", purgeVaultTrash);
  $("v-empty").addEventListener("click", emptyVault);
  $("dlgcancel").addEventListener("click", () => $("dlg").close());
  for (const b of document.querySelectorAll(".copy")) b.addEventListener("click", () => copy(b));
  for (const b of document.querySelectorAll(".tab")) b.addEventListener("click", () => open(b.dataset.tab));
  start();
});

// A new certificate on a new key: for a suspected leak of the server's key. Every app has to
// confirm the new fingerprint, and the browser shows its certificate warning again.
$("c-rotate").addEventListener("click", () => ask({
  title: "Fingerabdruck zurücksetzen",
  text: "Der Server bekommt ein neues Zertifikat mit neuem Schlüssel und damit einen neuen Fingerabdruck. " +
    "Alle Geräte (FormPly3D und FormPly3D Vault) verbinden sich erst wieder, wenn du dort den neuen Fingerabdruck " +
    "mit dieser Seite vergleichst und bestätigst. Auch der Browser warnt beim nächsten Laden erneut. " +
    "Nur nötig, wenn der Schlüssel des Servers in falsche Hände geraten sein könnte.",
  ok: "Zurücksetzen", danger: true,
  run: async () => {
    const r = await api("POST", "admin/tls/rotate");
    $("c-pin").textContent = r.tls_fingerprint;
  },
}));


// ---- "Über FormPly3D Sync": German or English, by the browser's language ----
const ABOUT = {
  de: {
    title: "Über FormPly3D Sync",
    suite: "FormPly3D, FormPly3D Sync und FormPly3D Vault",
    coffee: "Wenn du das Projekt unterstützen willst, freue ich mich über einen Kaffee. FormPly3D Sync bleibt kostenlos und frei.",
    licence: "Freie Software unter der GNU Affero General Public License, Version 3 oder später.",
    links: ["Quellcode", "Fehler melden", "Lizenzen"],
    head: "Zweckbestimmung und Nutzungshinweise",
    issues: "GitHub Issues",
    notes: [
      ["1. Wofür FormPly3D Sync gedacht ist.", "Abgleich von Designs aus FormPly3D und Dateien aus FormPly3D Vault zwischen deinen eigenen Geräten über deinen eigenen Server – Ende-zu-Ende-verschlüsselt."],
      ["2. Was FormPly3D Sync nicht macht.", "Es öffnet und verändert keine Inhalte. Der Server sieht nur verschlüsselte Daten und kann sie nicht lesen."],
      ["3. Kein Ersatz für eine Datensicherung.", "Ein Abgleich überträgt auch Löschungen und Fehler auf alle Geräte. Gelöschtes bleibt 60 Tage im Papierkorb, ältere Fassungen begrenzt."],
      ["4. Betrieb.", "Gedacht für das Heimnetz oder den Zugriff per VPN. Wer den Server direkt aus dem Internet erreichbar macht, ist selbst für Absicherung und Updates verantwortlich."],
      ["5. Daten sichern.", "Das Datenverzeichnis des Servers und deine Bibliotheken regelmäßig zusätzlich auf einem anderen Datenträger sichern. Ohne deine Sync-Passphrase kann niemand verschlüsselte Daten wiederherstellen."],
      ["6. Open Source.", "Kostenlos und außerhalb einer Geschäftstätigkeit bereitgestellt; der Quellcode ist öffentlich."],
      ["7. Updates.", "Fehlerbehebungen und Sicherheits-Updates nach Möglichkeit. Bitte immer die aktuelle Version nutzen."],
      ["8. Kontakt.", "Fehler und Sicherheitslücken bitte über {issues} melden."],
    ],
  },
  en: {
    title: "About FormPly3D Sync",
    suite: "FormPly3D, FormPly3D Sync and FormPly3D Vault",
    coffee: "If you want to support the project, I'd be glad of a coffee. FormPly3D Sync stays free of charge and free software.",
    licence: "Free software under the GNU Affero General Public License, version 3 or later.",
    links: ["Source code", "Report a problem", "Licenses"],
    head: "Intended use and notes",
    issues: "GitHub Issues",
    notes: [
      ["1. What FormPly3D Sync is for.", "Syncing designs from FormPly3D and files from FormPly3D Vault between your own devices through your own server – end-to-end encrypted."],
      ["2. What FormPly3D Sync does not do.", "It does not open or change any content. The server only sees encrypted data and cannot read it."],
      ["3. Not a replacement for a backup.", "Syncing also carries deletions and mistakes to every device. Deleted items stay in the trash for 60 days, older versions are limited."],
      ["4. Operation.", "Meant for the home network or access via VPN. Whoever makes the server reachable directly from the internet is responsible for securing and updating it."],
      ["5. Back up your data.", "Back up the server's data folder and your libraries regularly on another drive as well. Without your sync passphrase nobody can restore encrypted data."],
      ["6. Open source.", "Provided free of charge and outside any business activity; the source code is public."],
      ["7. Updates.", "Bug fixes and security updates where possible. Please always use the latest version."],
      ["8. Contact.", "Please report bugs and security issues via {issues}."],
    ],
  },
};

function fillAbout() {
  const t = (navigator.language || "de").toLowerCase().startsWith("de") ? ABOUT.de : ABOUT.en;
  document.documentElement.dataset.aboutLang = t === ABOUT.de ? "de" : "en";
  $("ab-title").textContent = t.title;
  $("infobtn").title = t.title;
  $("infobtn").setAttribute("aria-label", t.title);
  $("ab-suite").textContent = t.suite;
  $("ab-coffee").textContent = t.coffee;
  $("ab-licence").textContent = t.licence;
  [$("ab-src").textContent, $("ab-bug").textContent, $("ab-lic").textContent] = t.links;
  $("ab-head").textContent = t.head;
  const notes = $("ab-notes");
  notes.replaceChildren();
  for (const [head, text] of t.notes) {
    const p = document.createElement("p");
    const b = document.createElement("b");
    b.textContent = head;
    p.append(b, " ");
    const [before, after] = text.split("{issues}");
    p.append(before);
    if (after !== undefined) {
      const a = document.createElement("a");
      a.href = "https://github.com/RetroPeter/FormPly3D-Sync/issues";
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = t.issues;
      p.append(a, after);
    }
    notes.append(p);
  }
}

async function openAbout() {
  fillAbout();
  try {
    const r = await fetch("/api/v1/info");
    $("ab-version").textContent = (await r.json()).version || "";
  } catch {
    $("ab-version").textContent = "";
  }
  $("about").showModal();
  $("infobtn").classList.add("on");
}

fillAbout();
$("infobtn").addEventListener("click", openAbout);
$("ab-close").addEventListener("click", () => $("about").close());
$("about").addEventListener("close", () => $("infobtn").classList.remove("on"));
// a click on the dark backdrop closes it too
$("about").addEventListener("click", (e) => {
  if (e.target === $("about")) $("about").close();
});
