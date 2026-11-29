// Coffre — interface. Aucun innerHTML : tout le texte passe par textContent (pas d'injection possible).
import * as C from './crypto.js';
import { Vault, FILE_FORMAT } from './vault.js';
import { generatePassword, entropyBits, totpCode, parseTotp, pwnedCount } from './tools.js';
import * as store from './store.js';

const app = document.getElementById('app');
let vault = null;
let settings = { autoLockMin: 5, clipboardSec: 20 };
let timers = [];
let idleTimer = null;
let hiddenAt = 0;

// ---------- DOM ----------
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else if (k === 'checked') el.checked = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function clearTimers() { timers.forEach(clearInterval); timers = []; }

function screen(...nodes) {
  clearTimers();
  app.replaceChildren(...nodes);
  const f = app.querySelector('[autofocus]');
  if (f) f.focus();
}

function toast(msg, kind = 'ok') {
  const t = h('div', { class: `toast ${kind}`, role: 'status' }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), 3500);
}

function busy(btn, label = 'Patientez…') {
  const old = btn.textContent;
  btn.disabled = true; btn.textContent = label;
  return () => { btn.disabled = false; btn.textContent = old; };
}

function header(title, left, right) {
  return h('header', { class: 'bar' }, left || h('span'), h('h1', {}, title), right || h('span'));
}

const iconBtn = (label, text, onclick, cls = '') => h('button', { class: `icon ${cls}`, 'aria-label': label, title: label, onclick }, text);

function field(label, input, extra) {
  return h('label', { class: 'field' }, h('span', {}, label), h('div', { class: 'row' }, input, extra));
}

function pwInput(attrs = {}) {
  const input = h('input', { type: 'password', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', ...attrs });
  const eye = iconBtn('Afficher / masquer', '👁', (e) => {
    e.preventDefault();
    input.type = input.type === 'password' ? 'text' : 'password';
  });
  return { input, eye };
}

// ---------- presse-papier ----------
async function copy(text, what = 'Copié') {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} — effacé dans ${settings.clipboardSec} s`);
    setTimeout(async () => {
      try {
        const cur = await navigator.clipboard.readText().catch(() => text);
        if (cur === text) await navigator.clipboard.writeText('');
      } catch { /* page sans focus : le système gère */ }
    }, settings.clipboardSec * 1000);
  } catch {
    toast('Copie refusée par le navigateur', 'err');
  }
}

// ---------- verrouillage ----------
function lockNow() {
  if (vault) vault.lock();
  vault = null;
  // Recharger la page libère tout le DOM et les objets JS contenant des secrets.
  location.reload();
}

function resetIdle() {
  if (!vault) return;
  clearTimeout(idleTimer);
  idleTimer = setTimeout(lockNow, settings.autoLockMin * 60_000);
}

['pointerdown', 'keydown', 'scroll', 'touchstart'].forEach((ev) => addEventListener(ev, resetIdle, { passive: true }));
document.addEventListener('visibilitychange', () => {
  if (!vault) return;
  if (document.hidden) hiddenAt = Date.now();
  else if (hiddenAt && Date.now() - hiddenAt > 60_000) lockNow();
});

// ---------- persistance ----------
async function persist() {
  const file = await vault.serialize();
  await store.set('vault', file);
  await store.set('dirty', true);
}

function exportName() {
  const d = new Date();
  const p = (n) => String(n).padStart(2, '0');
  return `coffre-${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}-${p(d.getHours())}${p(d.getMinutes())}.coffre`;
}

async function exportVault() {
  const file = await vault.serialize();
  await store.set('vault', file);
  const blob = new Blob([JSON.stringify(file)], { type: 'application/octet-stream' });
  const name = exportName();
  const f = new File([blob], name, { type: 'application/octet-stream' });
  if (navigator.canShare?.({ files: [f] })) {
    try { await navigator.share({ files: [f], title: 'Coffre chiffré' }); await store.set('dirty', false); return; }
    catch (e) { if (e.name === 'AbortError') return; }
  }
  const a = h('a', { href: URL.createObjectURL(blob), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
  await store.set('dirty', false);
  toast('Fichier chiffré exporté');
}

async function readFile(input) {
  const f = input.files?.[0];
  if (!f) throw new Error('Choisir un fichier .coffre');
  if (f.size > 50 * 1024 * 1024) throw new Error('Fichier trop volumineux');
  let data;
  try { data = JSON.parse(await f.text()); } catch { throw new Error('Fichier illisible'); }
  if (data?.format !== FILE_FORMAT) throw new Error('Ce n\'est pas un fichier Coffre');
  return data;
}

// ---------- évaluation du mot de passe maître ----------
function strength(pw) {
  if (!pw) return { bits: 0, label: '' };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  const uniq = new Set(pw).size;
  const bits = Math.round(Math.min(pw.length, uniq * 1.5) * Math.log2(pool || 1));
  const label = bits < 50 ? 'Faible' : bits < 70 ? 'Correct' : bits < 90 ? 'Fort' : 'Excellent';
  return { bits, label };
}

// ================= ÉCRANS =================

async function boot() {
  try {
    const s = await store.get('settings');
    if (s) settings = { ...settings, ...s };
  } catch { /* premier lancement */ }
  const file = await store.get('vault');
  if (file) unlockScreen(file);
  else welcomeScreen();
}

function welcomeScreen() {
  screen(
    header('Coffre'),
    h('main', { class: 'center' },
      h('div', { class: 'logo', 'aria-hidden': 'true' }, '🔐'),
      h('p', { class: 'lead' }, 'Gestionnaire de mots de passe personnel. Chiffré sur l\'appareil, aucun serveur.'),
      h('button', { class: 'primary', onclick: createScreen }, 'Créer un nouveau coffre'),
      h('button', { onclick: joinScreen }, 'Ajouter cet appareil à un coffre existant'),
    ),
  );
}

function createScreen() {
  const a = pwInput({ autofocus: true, placeholder: '12 caractères minimum' });
  const b = pwInput({ placeholder: 'Retaper' });
  const meter = h('div', { class: 'meter' });
  const err = h('p', { class: 'error', role: 'alert' });
  a.input.addEventListener('input', () => {
    const s = strength(a.input.value);
    meter.textContent = s.label ? `Robustesse estimée : ${s.label}` : '';
    meter.dataset.level = s.bits < 50 ? 'low' : s.bits < 70 ? 'mid' : 'high';
  });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Créer le coffre');
  const form = h('form', { onsubmit: async (e) => {
    e.preventDefault(); err.textContent = '';
    const pw = a.input.value;
    if (pw !== b.input.value) { err.textContent = 'Les mots de passe ne correspondent pas'; return; }
    if (strength(pw).bits < 50) { err.textContent = 'Mot de passe trop faible : utilisez une phrase de 4 à 6 mots ou plus'; return; }
    const done = busy(btn, 'Dérivation des clés…');
    try {
      const { vault: v, secretKey } = await Vault.create(pw);
      vault = v;
      await store.set('vault', await vault.serialize());
      await store.set('sk', secretKey);
      await store.requestPersistence();
      emergencyKitScreen(secretKey, true);
    } catch (ex) { err.textContent = ex.message; done(); }
  } },
    h('p', {}, 'Choisissez un mot de passe maître long et unique. Une phrase de plusieurs mots est idéale. ',
      h('strong', {}, 'Il ne peut pas être récupéré.')),
    field('Mot de passe maître', a.input, a.eye), meter,
    field('Confirmation', b.input, b.eye),
    err, btn,
  );
  screen(header('Nouveau coffre', iconBtn('Retour', '←', welcomeScreen)), h('main', {}, form));
}

function emergencyKitScreen(secretKey, first = false) {
  const ok = h('input', { type: 'checkbox', id: 'saved' });
  const next = h('button', { class: 'primary', disabled: first, onclick: () => listScreen() }, first ? 'Ouvrir mon coffre' : 'Fermer');
  ok.addEventListener('change', () => { next.disabled = !ok.checked; });
  screen(
    header('Kit d\'urgence', first ? null : iconBtn('Retour', '←', settingsScreen)),
    h('main', { class: 'kit' },
      h('p', {}, 'Votre ', h('strong', {}, 'Secret Key'), ' est le second facteur du coffre. Elle est nécessaire, avec le mot de passe maître, pour ajouter un appareil ou restaurer une sauvegarde.'),
      h('div', { class: 'sk', translate: 'no' }, secretKey),
      h('div', { class: 'row' },
        h('button', { onclick: () => copy(secretKey, 'Secret Key copiée') }, 'Copier'),
        h('button', { onclick: () => print() }, 'Imprimer')),
      h('ul', { class: 'help' },
        h('li', {}, 'Imprimez-la ou recopiez-la sur papier. Rangez-la dans un endroit sûr.'),
        h('li', {}, 'N\'écrivez jamais le mot de passe maître sur la même feuille.'),
        h('li', {}, 'Sans Secret Key ni mot de passe, personne (pas même vous) ne peut ouvrir le coffre.')),
      first ? h('label', { class: 'check' }, ok, ' J\'ai sauvegardé ma Secret Key hors de cet appareil') : null,
      next,
    ),
  );
}

function joinScreen() {
  const fileIn = h('input', { type: 'file', accept: '.coffre,application/octet-stream,application/json' });
  const sk = h('input', { type: 'text', placeholder: 'C1-XXXXX-XXXXX-…', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false' });
  const pw = pwInput();
  const err = h('p', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Déverrouiller et enregistrer');
  screen(
    header('Ajouter cet appareil', iconBtn('Retour', '←', welcomeScreen)),
    h('main', {}, h('form', { onsubmit: async (e) => {
      e.preventDefault(); err.textContent = '';
      const done = busy(btn, 'Vérification…');
      try {
        const file = await readFile(fileIn);
        const skBytes = C.parseSecretKey(sk.value);
        vault = await Vault.unlock(file, pw.input.value, skBytes);
        await store.set('vault', file);
        await store.set('sk', C.formatSecretKey(C.parseSecretKey(sk.value)));
        await store.requestPersistence();
        listScreen();
      } catch (ex) { err.textContent = ex.message; done(); }
    } },
      h('p', {}, 'Exportez le coffre depuis votre autre appareil (Réglages → Exporter), puis importez le fichier ici.'),
      field('Fichier .coffre', fileIn),
      field('Secret Key', sk),
      field('Mot de passe maître', pw.input, pw.eye),
      err, btn)),
  );
}

async function unlockScreen(file) {
  const storedSk = await store.get('sk');
  const pw = pwInput({ autofocus: true });
  const sk = storedSk ? null : h('input', { type: 'text', placeholder: 'C1-…', autocomplete: 'off', spellcheck: 'false' });
  const err = h('p', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Déverrouiller');
  let attempts = 0;
  screen(
    header('Coffre'),
    h('main', { class: 'center' },
      h('div', { class: 'logo', 'aria-hidden': 'true' }, '🔒'),
      h('form', { class: 'unlock', onsubmit: async (e) => {
        e.preventDefault(); err.textContent = '';
        const done = busy(btn, 'Déverrouillage…');
        try {
          vault = await Vault.unlock(file, pw.input.value, storedSk || sk.value);
          pw.input.value = '';
          listScreen();
        } catch (ex) {
          attempts++;
          // Délai croissant contre les essais répétés sur un appareil volé.
          await new Promise((r) => setTimeout(r, Math.min(30_000, 500 * 2 ** attempts)));
          err.textContent = ex.message; done(); pw.input.select();
        }
      } },
        field('Mot de passe maître', pw.input, pw.eye),
        sk ? field('Secret Key', sk) : null,
        err, btn),
    ),
  );
}

// ---------- liste ----------
async function listScreen(query = '') {
  resetIdle();
  const dirty = await store.get('dirty');
  const search = h('input', { type: 'search', placeholder: 'Rechercher…', value: query, autocomplete: 'off', 'aria-label': 'Rechercher' });
  const ul = h('ul', { class: 'list' });
  const draw = () => {
    const q = search.value.trim().toLowerCase();
    const items = vault.list().filter((e) => !q || [e.title, e.username, e.url].some((s) => s.toLowerCase().includes(q)));
    ul.replaceChildren(...items.map((e) => h('li', {},
      h('button', { class: 'item', onclick: () => viewScreen(e.id) },
        h('span', { class: 'avatar', 'aria-hidden': 'true' }, (e.title || '?').trim().charAt(0).toUpperCase() || '?'),
        h('span', { class: 'meta' }, h('strong', {}, e.title || '(sans titre)'), h('small', {}, e.username || hostOf(e.url) || '')),
        e.totp ? h('span', { class: 'badge' }, '2FA') : null),
    )));
    if (!items.length) ul.append(h('li', { class: 'empty' }, q ? 'Aucun résultat' : 'Coffre vide. Ajoutez votre premier identifiant avec +'));
  };
  search.addEventListener('input', draw);
  draw();
  screen(
    header('Coffre', iconBtn('Verrouiller', '🔒', lockNow), iconBtn('Réglages', '⚙', settingsScreen)),
    dirty ? h('button', { class: 'banner', onclick: settingsScreen }, 'Modifications non exportées : pensez à synchroniser vos autres appareils') : null,
    h('main', {}, search, ul),
    h('nav', { class: 'fabs' },
      iconBtn('Générateur', '🎲', () => generatorScreen()),
      iconBtn('Ajouter', '+', () => editScreen(null), 'fab')),
  );
  if (!matchMedia('(pointer: coarse)').matches) search.focus();
}

function hostOf(url) {
  try { return new URL(url).hostname; } catch { return ''; }
}

function safeUrl(url) {
  try {
    const u = new URL(url.includes('://') ? url : `https://${url}`);
    return ['https:', 'http:'].includes(u.protocol) ? u.href : null;
  } catch { return null; }
}

// ---------- détail ----------
function viewScreen(id) {
  resetIdle();
  const e = vault.get(id);
  if (!e) return listScreen();
  const rows = [];
  const line = (label, value, { secret = false, link = false } = {}) => {
    if (!value) return;
    const val = h('span', { class: secret ? 'val secret' : 'val', translate: 'no' }, secret ? '••••••••••••' : value);
    let shown = false;
    const actions = [];
    if (secret) actions.push(iconBtn('Afficher', '👁', () => { shown = !shown; val.textContent = shown ? value : '••••••••••••'; }));
    if (link && safeUrl(value)) actions.push(h('a', { class: 'icon', href: safeUrl(value), target: '_blank', rel: 'noopener noreferrer', 'aria-label': 'Ouvrir' }, '↗'));
    actions.push(iconBtn('Copier', '⧉', () => copy(value, `${label} copié`)));
    rows.push(h('div', { class: 'line' }, h('small', {}, label), h('div', { class: 'row' }, val, ...actions)));
  };
  line('Identifiant', e.username);
  line('Mot de passe', e.password, { secret: true });
  line('Site', e.url, { link: true });

  let totpBox = null;
  if (e.totp) {
    const code = h('span', { class: 'val totp', translate: 'no' }, '------');
    const ring = h('small', {}, '');
    let current = '';
    const tick = async () => {
      try {
        const r = await totpCode(e.totp);
        current = r.code;
        code.textContent = r.code.replace(/(\d{3})(?=\d)/g, '$1 ');
        ring.textContent = `Code 2FA, expire dans ${r.remaining} s`;
      } catch (ex) { ring.textContent = `2FA : ${ex.message}`; }
    };
    tick();
    timers.push(setInterval(tick, 1000));
    totpBox = h('div', { class: 'line' }, ring, h('div', { class: 'row' }, code, iconBtn('Copier', '⧉', () => copy(current, 'Code 2FA copié'))));
  }

  const hibp = h('p', { class: 'muted' });
  const checkBtn = e.password ? h('button', { onclick: async (ev) => {
    const done = busy(ev.target, 'Vérification…');
    try {
      const n = await pwnedCount(e.password);
      hibp.textContent = n ? `⚠ Ce mot de passe apparaît dans ${n.toLocaleString('fr-FR')} fuites : changez-le.` : '✓ Absent des fuites connues (Have I Been Pwned).';
      hibp.className = n ? 'error' : 'okmsg';
    } catch (ex) { hibp.textContent = ex.message; }
    done();
  } }, 'Vérifier les fuites') : null;

  const reused = e.password && vault.list().filter((o) => o.id !== e.id && o.password === e.password);

  screen(
    header(e.title || '(sans titre)', iconBtn('Retour', '←', () => listScreen()), iconBtn('Modifier', '✎', () => editScreen(id))),
    h('main', {},
      ...rows, totpBox,
      e.notes ? h('div', { class: 'line' }, h('small', {}, 'Notes'), h('pre', { class: 'notes' }, e.notes)) : null,
      reused?.length ? h('p', { class: 'error' }, `⚠ Mot de passe réutilisé sur : ${reused.map((o) => o.title).join(', ')}`) : null,
      checkBtn, hibp,
      e.history?.length ? h('details', {}, h('summary', {}, `Historique (${e.history.length})`),
        h('ul', { class: 'history' }, ...e.history.map((x) => h('li', {},
          h('small', {}, new Date(x.changedAt).toLocaleString('fr-FR')), ' ',
          iconBtn('Copier l\'ancien mot de passe', '⧉', () => copy(x.password, 'Ancien mot de passe copié')))))) : null,
      h('p', { class: 'muted' }, `Modifié le ${new Date(e.updatedAt).toLocaleString('fr-FR')}`),
    ),
  );
}

// ---------- édition ----------
function editScreen(id) {
  resetIdle();
  const e = id ? vault.get(id) : { title: '', username: '', password: '', url: '', notes: '', totp: '' };
  const title = h('input', { value: e.title, autofocus: !id, autocomplete: 'off', required: true });
  const user = h('input', { value: e.username, autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' });
  const pw = pwInput({ value: e.password });
  const gen = iconBtn('Générer', '🎲', (ev) => { ev.preventDefault(); pw.input.value = generatePassword({ length: 24 }); pw.input.type = 'text'; });
  const url = h('input', { value: e.url, type: 'text', inputmode: 'url', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' });
  const totp = h('input', { value: e.totp, autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', placeholder: 'Clé secrète ou otpauth://…' });
  const notes = h('textarea', { rows: 4, spellcheck: 'false' }); notes.value = e.notes;
  const err = h('p', { class: 'error', role: 'alert' });
  const save = h('button', { class: 'primary', type: 'submit' }, 'Enregistrer');

  screen(
    header(id ? 'Modifier' : 'Nouvel identifiant', iconBtn('Annuler', '✕', () => (id ? viewScreen(id) : listScreen()))),
    h('main', {}, h('form', { onsubmit: async (ev) => {
      ev.preventDefault(); err.textContent = '';
      try {
        if (totp.value.trim()) parseTotp(totp.value.trim());
        const saved = vault.upsert({ id: id || undefined, title: title.value.trim(), username: user.value.trim(), password: pw.input.value,
          url: url.value.trim(), totp: totp.value.trim(), notes: notes.value });
        const done = busy(save, 'Chiffrement…');
        await persist();
        done();
        viewScreen(saved.id);
      } catch (ex) { err.textContent = ex.message; }
    } },
      field('Titre', title),
      field('Identifiant', user),
      field('Mot de passe', pw.input, [pw.eye, gen]),
      field('Site web', url),
      field('2FA (TOTP)', totp),
      field('Notes', notes),
      err, save,
      id ? h('button', { type: 'button', class: 'danger', onclick: async () => {
        if (!confirm(`Supprimer « ${e.title} » ?`)) return;
        vault.remove(id);
        await persist();
        listScreen();
      } }, 'Supprimer') : null)),
  );
}

// ---------- générateur ----------
function generatorScreen() {
  resetIdle();
  const opts = { length: 24, lower: true, upper: true, digits: true, symbols: true, avoidAmbiguous: false };
  const out = h('div', { class: 'sk gen', translate: 'no' });
  const info = h('small', { class: 'muted' });
  const len = h('input', { type: 'range', min: 8, max: 64, value: opts.length, 'aria-label': 'Longueur' });
  const lenLabel = h('strong', {}, String(opts.length));
  const err = h('p', { class: 'error' });
  const regen = () => {
    err.textContent = '';
    try {
      out.textContent = generatePassword(opts);
      info.textContent = `Entropie ≈ ${entropyBits(opts)} bits`;
    } catch (ex) { err.textContent = ex.message; }
  };
  len.addEventListener('input', () => { opts.length = Number(len.value); lenLabel.textContent = len.value; regen(); });
  const toggle = (key, label) => {
    const cb = h('input', { type: 'checkbox', checked: opts[key] });
    cb.addEventListener('change', () => { opts[key] = cb.checked; regen(); });
    return h('label', { class: 'check' }, cb, ' ', label);
  };
  regen();
  screen(
    header('Générateur', iconBtn('Retour', '←', () => listScreen())),
    h('main', {},
      out, info,
      h('div', { class: 'row' }, h('button', { onclick: regen }, 'Régénérer'), h('button', { class: 'primary', onclick: () => copy(out.textContent, 'Mot de passe copié') }, 'Copier')),
      h('label', { class: 'field' }, h('span', {}, 'Longueur : ', lenLabel), len),
      toggle('lower', 'Minuscules a–z'), toggle('upper', 'Majuscules A–Z'), toggle('digits', 'Chiffres 0–9'),
      toggle('symbols', 'Symboles !#$…'), toggle('avoidAmbiguous', 'Éviter les caractères ambigus (l, 1, O, 0)'),
      err),
  );
}

// ---------- réglages ----------
function askPassword(title) {
  return new Promise((resolve) => {
    const pw = pwInput({ autofocus: true });
    const dlg = h('dialog', { class: 'dlg' }, h('form', { method: 'dialog', onsubmit: (e) => { e.preventDefault(); dlg.close(); resolve(pw.input.value); dlg.remove(); } },
      h('h2', {}, title), field('Mot de passe maître', pw.input, pw.eye),
      h('div', { class: 'row' },
        h('button', { type: 'button', onclick: () => { dlg.close(); resolve(null); dlg.remove(); } }, 'Annuler'),
        h('button', { class: 'primary', type: 'submit' }, 'Valider'))));
    document.body.append(dlg);
    dlg.showModal();
    pw.input.focus();
  });
}

async function settingsScreen() {
  resetIdle();
  const fileIn = h('input', { type: 'file', accept: '.coffre,application/octet-stream,application/json' });
  const syncMsg = h('p', { role: 'status' });
  const total = vault.list().length;
  const weak = vault.list().filter((e) => e.password && e.password.length < 12).length;
  const pwCount = new Map();
  vault.list().forEach((e) => e.password && pwCount.set(e.password, (pwCount.get(e.password) || 0) + 1));
  const reused = [...pwCount.values()].filter((n) => n > 1).reduce((a, n) => a + n, 0);
  const lockSel = h('select', { 'aria-label': 'Verrouillage automatique' },
    ...[1, 2, 5, 10, 15].map((m) => h('option', { value: m, selected: settings.autoLockMin === m }, `${m} min`)));
  lockSel.addEventListener('change', async () => { settings.autoLockMin = Number(lockSel.value); await store.set('settings', settings); resetIdle(); toast('Enregistré'); });

  screen(
    header('Réglages', iconBtn('Retour', '←', () => listScreen())),
    h('main', {},
      h('section', {}, h('h2', {}, 'Santé du coffre'),
        h('p', {}, `${total} identifiant(s) · ${weak} mot(s) de passe court(s) · ${reused} réutilisé(s)`)),
      h('section', {}, h('h2', {}, 'Synchronisation entre appareils'),
        h('ol', { class: 'help' },
          h('li', {}, 'Sur l\'appareil modifié : Exporter. Envoyez le fichier par le moyen de votre choix (Drive, Syncthing, câble, mail à vous-même). Il est chiffré.'),
          h('li', {}, 'Sur l\'autre appareil : Importer et fusionner. Pour chaque entrée, la modification la plus récente gagne.')),
        h('button', { class: 'primary', onclick: exportVault }, 'Exporter le coffre chiffré'),
        field('Fichier à fusionner', fileIn),
        h('button', { onclick: async (ev) => {
          syncMsg.textContent = '';
          let file;
          try { file = await readFile(fileIn); } catch (ex) { syncMsg.textContent = ex.message; return; }
          const pw = await askPassword('Mot de passe du fichier importé');
          if (pw == null) return;
          const done = busy(ev.target, 'Fusion…');
          try {
            const r = await vault.merge(file, pw);
            await persist();
            syncMsg.textContent = `✓ ${r.added} ajouté(s), ${r.updated} mis à jour, ${r.deleted} supprimé(s)` + (r.headerAdopted ? ' · nouveau mot de passe maître adopté' : '');
          } catch (ex) { syncMsg.textContent = ex.message; }
          done();
        } }, 'Importer et fusionner'),
        syncMsg),
      h('section', {}, h('h2', {}, 'Sécurité'),
        field('Verrouillage automatique', lockSel),
        h('button', { onclick: async () => {
          const pw = await askPassword('Confirmer pour afficher la Secret Key');
          if (pw == null) return;
          if (!(await vault.verifyPassword(pw))) { toast('Mot de passe incorrect', 'err'); return; }
          emergencyKitScreen(await store.get('sk'));
        } }, 'Afficher le kit d\'urgence (Secret Key)'),
        h('button', { onclick: changePasswordScreen }, 'Changer le mot de passe maître'),
        h('button', { class: 'danger', onclick: async () => {
          if (!confirm('Retirer le coffre de CET appareil ? Assurez-vous d\'avoir un export et votre Secret Key.')) return;
          await store.del('vault'); await store.del('sk'); await store.del('dirty');
          lockNow();
        } }, 'Retirer le coffre de cet appareil')),
      h('section', {}, h('h2', {}, 'Cryptographie'),
        h('p', { class: 'muted' }, `Format v${vault.header.v} · ${vault.header.kdf.name} ${vault.header.kdf.iterations.toLocaleString('fr-FR')} itérations + Secret Key 256 bits (2SKD) · AES-256-GCM par entrée · manifeste d'intégrité chiffré`)),
    ),
  );
}

function changePasswordScreen() {
  const cur = pwInput({ autofocus: true });
  const a = pwInput();
  const b = pwInput();
  const err = h('p', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Changer');
  screen(
    header('Mot de passe maître', iconBtn('Retour', '←', settingsScreen)),
    h('main', {}, h('form', { onsubmit: async (e) => {
      e.preventDefault(); err.textContent = '';
      if (a.input.value !== b.input.value) { err.textContent = 'Les mots de passe ne correspondent pas'; return; }
      if (strength(a.input.value).bits < 50) { err.textContent = 'Nouveau mot de passe trop faible'; return; }
      const done = busy(btn, 'Re-chiffrement…');
      try {
        await vault.changePassword(cur.input.value, a.input.value);
        await persist();
        toast('Mot de passe changé. Exportez pour mettre à jour vos autres appareils.');
        settingsScreen();
      } catch (ex) { err.textContent = ex.message; done(); }
    } },
      field('Mot de passe actuel', cur.input, cur.eye),
      field('Nouveau mot de passe', a.input, a.eye),
      field('Confirmation', b.input, b.eye),
      err, btn)),
  );
}

// ---------- démarrage ----------
if (!globalThis.crypto?.subtle) {
  app.replaceChildren(h('main', { class: 'center' }, h('p', { class: 'error' }, 'Contexte non sécurisé : ouvrez Coffre en HTTPS (ou localhost).')));
} else {
  boot().catch((e) => app.replaceChildren(h('p', { class: 'error' }, e.message)));
}

if ('serviceWorker' in navigator && location.protocol !== 'file:') {
  navigator.serviceWorker.register('./sw.js').catch(() => {});
}
