// Coffre — interface. Aucun innerHTML : tout le texte passe par textContent (pas d'injection possible).
import * as C from './crypto.js';
import { Vault, FILE_FORMAT } from './vault.js';
import { generatePassword, entropyBits, totpCode, parseTotp, pwnedCount } from './tools.js';
import * as store from './store.js';
import { audit } from './assistant.js';
import { GitHubStore, Syncer, validateConfig } from './sync.js';

const app = document.getElementById('app');
let vault = null;
let settings = { autoLockMin: 5, clipboardSec: 20 };
let timers = [];
let idleTimer = null;
let hiddenAt = 0;
const pwnedResults = new Map(); // résultats HIBP de la session uniquement (effacés au verrouillage)
let currentScreen = '';
// Synchro automatique
let syncer = null, syncTimer = null, syncDebounce = null;
let syncState = { status: 'off', at: 0, msg: '' };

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
  currentScreen = '';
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

// Argon2id occupe le processeur ~1 s : on laisse d'abord le navigateur afficher « Patientez… ».
const nextPaint = () => new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));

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
  if (syncer) scheduleSync();
  else await store.set('dirty', true);
}

// ---------- synchro automatique (GitHub privé) ----------
function startSync() {
  stopSync();
  const cfg = vault?.getMeta('sync');
  if (!cfg) { setSyncState('off'); return; }
  try {
    syncer = new Syncer(vault, new GitHubStore(cfg), {
      save: async (file) => store.set('vault', file || await vault.serialize()),
      onRemoteChange: remoteChanged,
    });
  } catch (e) { setSyncState('error', e.message); return; }
  syncNow();
  syncTimer = setInterval(() => { if (!document.hidden) syncNow(); }, 30_000);
}

function stopSync() {
  clearInterval(syncTimer); clearTimeout(syncDebounce);
  syncer = null;
}

async function syncNow() {
  if (!syncer || !vault) return;
  setSyncState('syncing');
  try {
    await syncer.sync();
    await store.set('dirty', false);
    setSyncState('ok');
  } catch (e) {
    setSyncState(e.kind === 'offline' ? 'offline' : 'error', e.message);
  }
}

function scheduleSync() {
  clearTimeout(syncDebounce);
  syncDebounce = setTimeout(syncNow, 1500);
}

function remoteChanged(r) {
  if (r.metaAdopted) {
    const cfg = vault.getMeta('sync');
    // Synchro désactivée ou reconfigurée depuis un autre appareil.
    if (!cfg) { stopSync(); setSyncState('off'); toast('Synchro désactivée depuis un autre appareil'); }
    else if (syncer && JSON.stringify(cfg) !== JSON.stringify(syncer.store.cfg)) setTimeout(startSync, 0);
  }
  if (currentScreen === 'list') listScreen(document.querySelector('input[type=search]')?.value || '');
  else if (r.added + r.updated + r.deleted) toast('Coffre mis à jour depuis un autre appareil');
}

function syncLabel() {
  const t = syncState.at ? new Date(syncState.at).toLocaleTimeString('fr-FR', { hour: '2-digit', minute: '2-digit' }) : '';
  return { syncing: '⟳ Synchronisation…', ok: `✓ Synchronisé à ${t}`, offline: `○ ${syncState.msg}`, error: `⚠ Synchro : ${syncState.msg}` }[syncState.status] || '';
}

function setSyncState(status, msg = '') {
  syncState = { status, msg, at: status === 'ok' ? Date.now() : syncState.at };
  document.querySelectorAll('.syncstatus').forEach((el) => {
    el.textContent = syncLabel();
    el.dataset.state = status;
    el.hidden = status === 'off';
  });
}

const syncStatusEl = () => {
  const el = h('button', { class: 'syncstatus', 'data-state': syncState.status, hidden: syncState.status === 'off',
    onclick: () => (syncState.status === 'error' ? settingsScreen() : syncNow()) }, syncLabel());
  return el;
};

addEventListener('online', () => syncNow());
document.addEventListener('visibilitychange', () => { if (!document.hidden && syncer) syncNow(); });

function onUnlocked() {
  startSync();
  listScreen();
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
    await nextPaint();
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
  const next = h('button', { class: 'primary', disabled: first, onclick: () => (first ? onUnlocked() : settingsScreen()) }, first ? 'Ouvrir mon coffre' : 'Fermer');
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
  const mode = h('select', { 'aria-label': 'Source du coffre' },
    h('option', { value: 'github' }, 'Depuis GitHub (synchro automatique)'),
    h('option', { value: 'file' }, 'Depuis un fichier exporté'));
  const fileIn = h('input', { type: 'file', accept: '.coffre,application/octet-stream,application/json' });
  const repo = h('input', { type: 'text', placeholder: 'utilisateur/coffre-data', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' });
  const token = pwInput({ placeholder: 'github_pat_…' });
  const sk = h('input', { type: 'text', placeholder: 'C1-XXXXX-XXXXX-…', autocomplete: 'off', autocapitalize: 'characters', spellcheck: 'false' });
  const pw = pwInput();
  const err = h('p', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Déverrouiller et enregistrer');
  const ghFields = h('div', { class: 'stack' },
    h('p', { class: 'muted' }, 'Le dépôt et le jeton configurés sur votre autre appareil (Réglages → Synchronisation automatique).'),
    field('Dépôt GitHub privé', repo), field('Jeton GitHub', token.input, token.eye));
  const fileFields = h('div', { class: 'stack', hidden: true },
    h('p', { class: 'muted' }, 'Exportez le coffre depuis votre autre appareil (Réglages → Exporter), puis importez le fichier ici.'),
    field('Fichier .coffre', fileIn));
  mode.addEventListener('change', () => { ghFields.hidden = mode.value !== 'github'; fileFields.hidden = mode.value !== 'file'; });
  screen(
    header('Ajouter cet appareil', iconBtn('Retour', '←', welcomeScreen)),
    h('main', {}, h('form', { onsubmit: async (e) => {
      e.preventDefault(); err.textContent = '';
      const done = busy(btn, 'Vérification…');
      await nextPaint();
      try {
        let file, cfg = null;
        if (mode.value === 'github') {
          cfg = validateConfig({ repo: repo.value.trim(), token: token.input.value.trim() });
          const remote = await new GitHubStore(cfg).get();
          if (remote.missing) throw new Error('Aucun coffre dans ce dépôt : activez d\'abord la synchro sur l\'autre appareil');
          file = remote.file;
        } else {
          file = await readFile(fileIn);
        }
        const skBytes = C.parseSecretKey(sk.value);
        vault = await Vault.unlock(file, pw.input.value, skBytes);
        if (cfg && JSON.stringify(vault.getMeta('sync')) !== JSON.stringify(cfg)) vault.setMeta('sync', cfg);
        await store.set('vault', await vault.serialize());
        await store.set('sk', C.formatSecretKey(C.parseSecretKey(sk.value)));
        await store.requestPersistence();
        onUnlocked();
      } catch (ex) { err.textContent = ex.message; done(); }
    } },
      field('Source', mode), ghFields, fileFields,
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
        await nextPaint();
        try {
          vault = await Vault.unlock(file, pw.input.value, storedSk || sk.value);
          pw.input.value = '';
          onUnlocked();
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
  const report = audit([...vault.entries.values()], { pwned: pwnedResults });
  const urgent = report.counts.critical + report.counts.high;
  const health = report.total ? h('button', { class: `health ${scoreLevel(report.score)}`, onclick: assistantScreen },
    h('span', { class: 'score' }, String(report.score)),
    h('span', { class: 'meta' }, h('strong', {}, 'Assistant sécurité'),
      h('small', {}, urgent ? `${urgent} problème(s) à corriger en priorité` : report.issues.length ? `${report.issues.length} conseil(s)` : 'Aucun problème détecté')),
    h('span', { 'aria-hidden': 'true' }, '›')) : null;
  screen(
    header('Coffre', iconBtn('Verrouiller', '🔒', lockNow), iconBtn('Réglages', '⚙', settingsScreen)),
    syncStatusEl(),
    vault.needsKdfUpgrade ? h('button', { class: 'banner pending-kdf', onclick: upgradeKdfFlow }, 'Renforcez le chiffrement de votre coffre : passer à Argon2id') : null,
    dirty && !syncer ? h('button', { class: 'banner', onclick: settingsScreen }, 'Modifications non exportées : activez la synchro automatique ou exportez') : null,
    h('main', {}, health, search, ul),
    h('nav', { class: 'fabs' },
      iconBtn('Générateur', '🎲', () => generatorScreen()),
      iconBtn('Ajouter', '+', () => editScreen(null), 'fab')),
  );
  currentScreen = 'list';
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
      pwnedResults.set(e.id, n);
      hibp.textContent = n ? `⚠ Ce mot de passe apparaît dans ${n.toLocaleString('fr-FR')} fuites : changez-le.` : '✓ Absent des fuites connues (Have I Been Pwned).';
      hibp.className = n ? 'error' : 'okmsg';
    } catch (ex) { hibp.textContent = ex.message; }
    done();
  } }, 'Vérifier les fuites') : null;

  const reused = e.password && vault.list().filter((o) => o.id !== e.id && o.password === e.password);

  screen(
    header(e.title || '(sans titre)', iconBtn('Retour', '←', () => listScreen()), iconBtn('Modifier', '✎', () => editScreen(id))),
    h('main', {},
      e.pendingPassword ? h('button', { class: 'banner pending', onclick: () => rotateScreen(id) },
        'Changement de mot de passe en cours : touchez pour le terminer') : null,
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
  const lockSel = h('select', { 'aria-label': 'Verrouillage automatique' },
    ...[1, 2, 5, 10, 15].map((m) => h('option', { value: m, selected: settings.autoLockMin === m }, `${m} min`)));
  lockSel.addEventListener('change', async () => { settings.autoLockMin = Number(lockSel.value); await store.set('settings', settings); resetIdle(); toast('Enregistré'); });

  screen(
    header('Réglages', iconBtn('Retour', '←', () => listScreen())),
    h('main', {},
      h('section', {}, h('h2', {}, 'Santé du coffre'),
        h('button', { onclick: assistantScreen }, 'Ouvrir l\'assistant sécurité')),
      syncSection(),
      h('details', { class: 'section' }, h('summary', {}, 'Synchro manuelle par fichier (sauvegarde)'),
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
            syncMsg.textContent = `✓ ${r.added} ajouté(s), ${r.updated} mis à jour, ${r.deleted} supprimé(s)` + (r.headerAdopted ? ' · nouveau mot de passe maître / chiffrement adopté' : '')
              + (r.headerRejected ? ' · en-tête plus faible (ancien chiffrement) ignoré par sécurité' : '');
          } catch (ex) { syncMsg.textContent = ex.message; }
          done();
        } }, 'Importer et fusionner'),
        syncMsg),
      h('section', {}, h('h2', {}, 'Remplissage automatique (ordinateur)'),
        h('p', {}, 'L\'extension Coffre remplit vos identifiants dans Chrome, Chromium, Brave, Edge ou Firefox. Elle rejoint le coffre par la synchro GitHub.'),
        h('a', { class: 'icon wide', href: 'https://github.com/robkira01-max/coffre/releases/latest/download/coffre-firefox.xpi', rel: 'noopener' }, 'Firefox : extension signée (.xpi)'),
        h('a', { class: 'icon wide', href: './coffre-chrome.zip', download: 'coffre-chrome.zip' }, 'Chrome, Edge, Brave : extension (.zip)'),
        h('p', { class: 'muted' }, h('a', { href: './confidentialite.html' }, 'Politique de confidentialité')),
        h('p', { class: 'muted' }, 'Sur téléphone, iOS et Android réservent le remplissage aux applications installées depuis un store : utilisez les boutons copier.')),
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
        h('p', { class: 'muted' }, `Format v${vault.header.v} · ${C.describeKdf(vault.header.kdf)} + Secret Key 256 bits (2SKD) · AES-256-GCM par entrée · manifeste d'intégrité chiffré`),
        vault.needsKdfUpgrade ? h('button', { class: 'primary', onclick: upgradeKdfFlow }, 'Passer à Argon2id') : null),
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
      await nextPaint();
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

// ---------- réglages de synchro ----------
function syncSection() {
  const cfg = vault.getMeta('sync');
  if (cfg) {
    return h('section', {}, h('h2', {}, 'Synchronisation automatique'),
      h('p', {}, 'Dépôt privé ', h('strong', { translate: 'no' }, cfg.repo), '. Chaque modification est envoyée chiffrée, et les autres appareils la récupèrent dans les 30 s. L\'historique du dépôt garde chaque version.'),
      syncStatusEl(),
      h('button', { class: 'primary', onclick: () => syncNow() }, 'Synchroniser maintenant'),
      h('button', { class: 'danger', onclick: async () => {
        if (!confirm('Désactiver la synchro sur TOUS vos appareils ? Le jeton sera retiré du coffre. Pensez à révoquer le jeton sur GitHub.')) return;
        vault.setMeta('sync', null);
        const old = syncer; // dernier envoi : propage la désactivation aux autres appareils
        try { await old?.sync(); } catch { /* hors ligne : se propagera à la prochaine synchro manuelle */ }
        stopSync(); setSyncState('off');
        await persist();
        settingsScreen();
      } }, 'Désactiver la synchro'));
  }
  const repo = h('input', { type: 'text', placeholder: 'utilisateur/coffre-data', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false' });
  const token = pwInput({ placeholder: 'github_pat_…' });
  const err = h('p', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Vérifier et activer');
  return h('section', {}, h('h2', {}, 'Synchronisation automatique'),
    h('p', {}, 'Vos appareils se synchronisent tout seuls via un dépôt GitHub privé, qui ne reçoit que le fichier chiffré.'),
    h('ol', { class: 'help' },
      h('li', {}, 'Créez un dépôt ', h('strong', {}, 'privé'), ' vide (par ex. coffre-data).'),
      h('li', {}, 'Créez un jeton à granularité fine : ',
        h('a', { href: 'https://github.com/settings/personal-access-tokens/new', target: '_blank', rel: 'noopener noreferrer' }, 'github.com/settings/personal-access-tokens'),
        '. Repository access : Only select repositories → ce dépôt. Permissions : Contents → Read and write. Rien d\'autre.'),
      h('li', {}, 'Collez le dépôt et le jeton ci-dessous. Le jeton est stocké chiffré dans le coffre et rejoint vos autres appareils.')),
    h('form', { onsubmit: async (e) => {
      e.preventDefault(); err.textContent = '';
      const done = busy(btn, 'Vérification…');
      try {
        const cfg = validateConfig({ repo: repo.value.trim(), token: token.input.value.trim() });
        const gh = new GitHubStore(cfg);
        await gh.checkRepo();
        const remote = await gh.get();
        if (remote.file && remote.file.header?.vaultId !== vault.vaultId) throw new Error('Ce dépôt contient déjà un autre coffre');
        vault.setMeta('sync', cfg);
        await store.set('vault', await vault.serialize());
        startSync();
        toast('Synchro activée');
        settingsScreen();
      } catch (ex) { err.textContent = ex.message; done(); }
    } }, field('Dépôt GitHub privé', repo), field('Jeton GitHub', token.input, token.eye), err, btn));
}

// ---------- migration Argon2id ----------
async function upgradeKdfFlow() {
  const pw = await askPassword('Confirmer pour passer à Argon2id');
  if (pw == null) return;
  const wait = toastWait('Renforcement du chiffrement…');
  await nextPaint();
  try {
    await vault.upgradeKdf(pw);
    await persist();
    wait.remove();
    toast('Chiffrement renforcé (Argon2id). Exportez pour mettre à jour vos autres appareils.');
    settingsScreen();
  } catch (ex) {
    wait.remove();
    toast(ex.message, 'err');
  }
}

function toastWait(msg) {
  const t = h('div', { class: 'toast', role: 'status' }, msg);
  document.body.append(t);
  return t;
}

// ---------- assistant sécurité ----------
function scoreLevel(score) {
  return score >= 80 ? 'good' : score >= 50 ? 'mid' : 'bad';
}

const SEV_LABEL = { critical: 'Urgent', high: 'Important', medium: 'À prévoir', low: 'Conseil' };
const FIXABLE = new Set(['pwned', 'reused', 'weak', 'fair', 'old', 'pending']);

function assistantScreen() {
  resetIdle();
  const report = audit([...vault.entries.values()], { pwned: pwnedResults });
  const progress = h('p', { class: 'muted', role: 'status' });
  const checkAll = h('button', { onclick: async () => {
    const list = vault.list().filter((e) => e.password);
    const done = busy(checkAll, 'Vérification…');
    const cache = new Map();
    try {
      for (const [i, e] of list.entries()) {
        progress.textContent = `Vérification ${i + 1}/${list.length}…`;
        if (!cache.has(e.password)) cache.set(e.password, await pwnedCount(e.password));
        pwnedResults.set(e.id, cache.get(e.password));
      }
      assistantScreen();
    } catch (ex) { progress.textContent = ex.message; done(); }
  } }, pwnedResults.size ? 'Revérifier les fuites (Have I Been Pwned)' : 'Vérifier les fuites (Have I Been Pwned)');

  const groups = ['critical', 'high', 'medium', 'low'].map((sev) => {
    const items = report.issues.filter((i) => i.severity === sev);
    if (!items.length) return null;
    return h('section', {}, h('h2', {}, `${SEV_LABEL[sev]} (${items.length})`),
      ...items.map((i) => h('div', { class: `issue ${sev}` },
        h('strong', {}, i.title), h('p', {}, i.message), h('small', { class: 'muted' }, i.advice),
        h('div', { class: 'row' },
          FIXABLE.has(i.type) ? h('button', { class: 'primary', onclick: () => rotateScreen(i.id) }, i.type === 'pending' ? 'Terminer' : 'Changer le mot de passe') : null,
          i.type === 'no2fa' ? h('button', { onclick: () => editScreen(i.id) }, 'Ajouter la clé 2FA') : null,
          h('button', { onclick: () => viewScreen(i.id) }, 'Voir')))));
  });

  screen(
    header('Assistant sécurité', iconBtn('Retour', '←', () => listScreen())),
    h('main', {},
      h('div', { class: `bigscore ${scoreLevel(report.score)}` }, h('span', {}, String(report.score)), h('small', {}, '/ 100')),
      h('p', { class: 'center-text' }, report.issues.length
        ? `${report.counts.critical} urgent · ${report.counts.high} important · ${report.counts.medium} à prévoir · ${report.counts.low} conseil`
        : 'Aucun problème détecté. Bravo.'),
      h('p', { class: 'muted' }, 'Analyse faite sur cet appareil, rien n\'est envoyé. Seule la vérification des fuites contacte Have I Been Pwned, avec les 5 premiers caractères d\'une empreinte : jamais le mot de passe.',
        pwnedResults.size ? ` Fuites vérifiées pour ${pwnedResults.size} entrée(s) pendant cette session.` : ''),
      checkAll, progress,
      ...groups),
  );
}

function rotateScreen(id) {
  resetIdle();
  const e = vault.get(id);
  if (!e) return assistantScreen();
  const url = safeUrl(e.url || '');
  const opts = { length: 24, lower: true, upper: true, digits: true, symbols: true };
  const err = h('p', { class: 'error', role: 'alert' });

  if (!e.pendingPassword) {
    // Étape 1 : générer puis enregistrer le nouveau mot de passe AVANT d'aller sur le site.
    const out = h('div', { class: 'sk gen', translate: 'no' }, generatePassword(opts));
    const noSym = h('input', { type: 'checkbox' });
    const regen = () => { opts.symbols = !noSym.checked; out.textContent = generatePassword(opts); };
    noSym.addEventListener('change', regen);
    const go = h('button', { class: 'primary', onclick: async () => {
      const done = busy(go, 'Enregistrement…');
      try {
        vault.startRotation(id, out.textContent);
        await persist();
        rotateScreen(id);
      } catch (ex) { err.textContent = ex.message; done(); }
    } }, 'Enregistrer et continuer');
    return screen(
      header(`Changer : ${e.title || '(sans titre)'}`, iconBtn('Retour', '←', assistantScreen)),
      h('main', {},
        h('p', {}, 'Étape 1 sur 2. Voici le nouveau mot de passe. Il sera enregistré dans le coffre comme « en attente » avant que vous alliez sur le site : rien ne peut être perdu.'),
        out,
        h('div', { class: 'row' }, h('button', { onclick: regen }, 'Régénérer')),
        h('label', { class: 'check' }, noSym, ' Le site refuse les symboles'),
        err, go),
    );
  }

  // Étape 2 : changer sur le site, puis confirmer.
  const pending = e.pendingPassword;
  const confirmBtn = h('button', { class: 'primary', onclick: async () => {
    const done = busy(confirmBtn, 'Enregistrement…');
    try {
      vault.confirmRotation(id);
      pwnedResults.delete(id);
      await persist();
      toast('Mot de passe mis à jour. L\'ancien reste dans l\'historique.');
      assistantScreen();
    } catch (ex) { err.textContent = ex.message; done(); }
  } }, 'C\'est fait : le site a accepté le nouveau');
  screen(
    header(`Changer : ${e.title || '(sans titre)'}`, iconBtn('Retour', '←', assistantScreen)),
    h('main', {},
      h('p', {}, 'Étape 2 sur 2. Sur le site : Paramètres → Sécurité → Changer le mot de passe.'),
      h('div', { class: 'line' }, h('small', {}, 'Ancien mot de passe'),
        h('div', { class: 'row' }, h('span', { class: 'val' }, '••••••••••••'), iconBtn('Copier', '⧉', () => copy(e.password, 'Ancien mot de passe copié')))),
      h('div', { class: 'line' }, h('small', {}, 'Nouveau mot de passe'),
        h('div', { class: 'row' }, h('span', { class: 'val' }, '••••••••••••'), iconBtn('Copier', '⧉', () => copy(pending, 'Nouveau mot de passe copié')))),
      url ? h('a', { class: 'icon wide', href: url, target: '_blank', rel: 'noopener noreferrer' }, `Ouvrir ${new URL(url).hostname} ↗`) : null,
      err, confirmBtn,
      h('button', { class: 'danger', onclick: async () => {
        if (!confirm('Annuler ce changement ? Ne le faites que si le site n\'a PAS accepté le nouveau mot de passe.')) return;
        vault.cancelRotation(id);
        await persist();
        assistantScreen();
      } }, 'Annuler : le site n\'a pas accepté')),
  );
}

// ---------- démarrage ----------
if (!globalThis.crypto?.subtle) {
  app.replaceChildren(h('main', { class: 'center' }, h('p', { class: 'error' }, 'Contexte non sécurisé : ouvrez Coffre en HTTPS (ou localhost).')));
} else {
  boot().catch((e) => app.replaceChildren(h('p', { class: 'error' }, e.message)));
}

if ('serviceWorker' in navigator && location.protocol !== 'file:') {
  const hadController = !!navigator.serviceWorker.controller;
  navigator.serviceWorker.register('./sw.js', { updateViaCache: 'none' }).catch(() => {});
  // Nouvelle version installée : on propose de recharger (ce qui verrouille le coffre) plutôt que de le faire de force.
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (!hadController || document.querySelector('.update')) return;
    document.body.append(h('button', { class: 'toast update', onclick: () => location.reload() },
      'Mise à jour de Coffre installée : touchez pour recharger'));
  });
}
