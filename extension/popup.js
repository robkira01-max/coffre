// Coffre (extension) — fenêtre de l'extension. Aucun innerHTML : tout le texte passe par textContent.
import * as C from './lib/crypto.js';
import { Vault } from './lib/vault.js';
import { GitHubStore, Syncer, validateConfig } from './lib/sync.js';
import { totpCode } from './lib/tools.js';
import { matchesFor, matchEntry, fillablePage, pageOrigin } from './match.js';
import { coffreFill } from './fill.js';

const api = globalThis.browser ?? globalThis.chrome;
const app = document.getElementById('app');
const LOCK = 'coffre-lock';
let vault = null;
let tab = null;
let settings = { lockMin: 15 };

// ---------- DOM ----------
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function render(...nodes) {
  app.replaceChildren(...nodes);
  app.querySelector('[autofocus]')?.focus();
}

function toast(msg) {
  document.querySelector('.toast')?.remove();
  const t = h('div', { class: 'toast', role: 'status' }, msg);
  document.body.append(t);
  setTimeout(() => t.remove(), 2500);
}

const field = (label, input) => h('label', { class: 'field' }, label, input);
const pwInput = (attrs = {}) => h('input', { type: 'password', autocomplete: 'off', spellcheck: 'false', ...attrs });

function busy(btn, label) {
  const old = btn.textContent;
  btn.disabled = true; btn.textContent = label;
  return () => { btn.disabled = false; btn.textContent = old; };
}
const nextPaint = () => new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));

// ---------- session ----------
async function touchSession() {
  await api.alarms.create(LOCK, { delayInMinutes: settings.lockMin });
}

async function saveSession() {
  await api.storage.session.set({ key: C.b64encode(vault.sessionKey()) });
  await touchSession();
}

async function lockNow() {
  vault?.lock();
  vault = null;
  await api.runtime.sendMessage({ type: 'lock' }).catch(() => api.storage.session.clear());
  unlockScreen();
}

async function saveLocal(file) {
  await api.storage.local.set({ file: file || await vault.serialize() });
}

// ---------- synchro (lecture des changements des autres appareils) ----------
let syncInfo = { state: '', msg: '' };
async function syncInBackground() {
  const cfg = vault?.getMeta('sync');
  if (!cfg) return;
  syncInfo = { state: 'busy', msg: 'Synchronisation…' };
  updateStatus();
  try {
    const syncer = new Syncer(vault, new GitHubStore(cfg), { save: saveLocal });
    const r = await syncer.sync();
    syncInfo = { state: 'ok', msg: 'À jour' };
    if (r.merged?.changed) mainScreen();
  } catch (e) {
    syncInfo = { state: e.kind === 'offline' ? 'offline' : 'error', msg: e.message };
  }
  updateStatus();
}

function updateStatus() {
  const el = document.querySelector('.status');
  if (el) { el.textContent = syncInfo.msg; el.dataset.state = syncInfo.state; }
}

// ---------- écrans ----------
async function init() {
  [tab] = await api.tabs.query({ active: true, currentWindow: true });
  const local = await api.storage.local.get(['file', 'sk', 'settings']);
  if (local.settings) settings = { ...settings, ...local.settings };
  if (!local.file || !local.sk) return setupScreen();
  const { key } = await api.storage.session.get('key');
  if (key) {
    try {
      vault = await Vault.resume(local.file, C.b64decode(key), local.sk);
      await touchSession();
      mainScreen();
      syncInBackground();
      return;
    } catch { await api.storage.session.clear(); }
  }
  unlockScreen();
}

function setupScreen() {
  const repo = h('input', { type: 'text', placeholder: 'utilisateur/coffre-data', autocomplete: 'off', spellcheck: 'false', autofocus: true });
  const token = pwInput({ placeholder: 'github_pat_…' });
  const sk = h('input', { type: 'text', placeholder: 'C1-XXXXX-…', autocomplete: 'off', spellcheck: 'false' });
  const pw = pwInput();
  const err = h('p', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Connecter');
  render(
    h('div', { class: 'top' }, h('h1', {}, '🔐 Connecter Coffre')),
    h('p', { class: 'muted' }, 'Cette extension rejoint votre coffre comme un appareil de plus, via la synchro GitHub. Utilisez les mêmes informations que sur votre téléphone (Réglages → Synchronisation automatique de l\'app Coffre).'),
    h('form', { class: 'stack', onsubmit: async (e) => {
      e.preventDefault(); err.textContent = '';
      const done = busy(btn, 'Vérification…');
      await nextPaint();
      try {
        const cfg = validateConfig({ repo: repo.value.trim(), token: token.value.trim() });
        const remote = await new GitHubStore(cfg).get();
        if (remote.missing) throw new Error('Aucun coffre dans ce dépôt : activez d\'abord la synchro dans l\'app');
        const skText = C.formatSecretKey(C.parseSecretKey(sk.value));
        vault = await Vault.unlock(remote.file, pw.value, skText);
        if (JSON.stringify(vault.getMeta('sync')) !== JSON.stringify(cfg)) vault.setMeta('sync', cfg);
        await api.storage.local.set({ file: await vault.serialize(), sk: skText });
        await saveSession();
        mainScreen();
      } catch (ex) { err.textContent = ex.message; done(); }
    } },
      field('Dépôt GitHub privé', repo), field('Jeton GitHub', token), field('Secret Key', sk), field('Mot de passe maître', pw), err, btn),
  );
}

function unlockScreen() {
  const pw = pwInput({ autofocus: true, placeholder: 'Mot de passe maître' });
  const err = h('p', { class: 'error', role: 'alert' });
  const btn = h('button', { class: 'primary', type: 'submit' }, 'Déverrouiller');
  let attempts = 0;
  render(
    h('div', { class: 'top' }, h('h1', {}, '🔒 Coffre')),
    tab?.url ? h('p', { class: 'site' }, new URL(tab.url).hostname) : null,
    h('form', { class: 'stack', onsubmit: async (e) => {
      e.preventDefault(); err.textContent = '';
      const done = busy(btn, 'Déverrouillage…');
      await nextPaint();
      try {
        const { file, sk } = await api.storage.local.get(['file', 'sk']);
        vault = await Vault.unlock(file, pw.value, sk);
        pw.value = '';
        await saveSession();
        mainScreen();
        syncInBackground();
      } catch (ex) {
        attempts++;
        await new Promise((r) => setTimeout(r, Math.min(30_000, 500 * 2 ** attempts)));
        err.textContent = ex.message; done(); pw.select();
      }
    } }, h('div', { class: 'row' }, pw), err, btn),
  );
}

async function copy(text, what) {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} copié`);
  } catch { toast('Copie refusée'); }
  touchSession();
}

async function fill(entry) {
  const origin = pageOrigin(tab?.url);
  // Double garde-fou : la correspondance est revérifiée ici ET l'origine dans la page.
  if (!origin || !matchEntry(entry.url, tab.url)) { toast('Cet identifiant n\'est pas enregistré pour ce site'); return; }
  try {
    const [res] = await api.scripting.executeScript({
      target: { tabId: tab.id }, // cadre principal uniquement : jamais dans une iframe
      func: coffreFill,
      args: [origin, entry.username, entry.password],
    });
    const r = res?.result;
    if (!r?.ok) { toast(r?.reason === 'origin' ? 'La page a changé : rouvrez Coffre' : 'Aucun champ de connexion trouvé'); return; }
    await touchSession();
    if (entry.totp) {
      // Comme les gestionnaires du marché : le code 2FA est prêt à coller à l'étape suivante.
      const t = await totpCode(entry.totp).catch(() => null);
      if (t) { await navigator.clipboard.writeText(t.code).catch(() => {}); toast('Rempli · code 2FA copié'); setTimeout(() => window.close(), 900); return; }
    }
    window.close();
  } catch (e) {
    toast('Remplissage impossible sur cette page');
  }
}

function itemView(e, canFill) {
  const totpEl = e.totp ? h('span', { class: 'totp' }, '') : null;
  if (totpEl) totpCode(e.totp).then((t) => { totpEl.textContent = t ? `2FA ${t.code}` : ''; }).catch(() => {});
  return h('li', { class: 'item' },
    h('div', { class: 'meta' }, h('strong', {}, e.title || '(sans titre)'), h('small', {}, e.username || ''), totpEl),
    canFill ? h('button', { class: 'primary', onclick: () => fill(e), title: 'Remplir cette page' }, 'Remplir') : null,
    e.username ? h('button', { class: 'icon', title: 'Copier l\'identifiant', 'aria-label': 'Copier l\'identifiant', onclick: () => copy(e.username, 'Identifiant') }, '👤') : null,
    e.password ? h('button', { class: 'icon', title: 'Copier le mot de passe', 'aria-label': 'Copier le mot de passe', onclick: () => copy(e.password, 'Mot de passe') }, '🔑') : null,
    e.totp ? h('button', { class: 'icon', title: 'Copier le code 2FA', 'aria-label': 'Copier le code 2FA', onclick: async () => {
      const t = await totpCode(e.totp).catch(() => null); if (t) copy(t.code, 'Code 2FA');
    } }, '⏱') : null);
}

function mainScreen() {
  const all = vault.list();
  const pageUrl = tab?.url || '';
  const onPage = fillablePage(pageUrl) ? matchesFor(all, pageUrl) : [];
  const host = (() => { try { return new URL(pageUrl).hostname; } catch { return ''; } })();
  const search = h('input', { type: 'search', placeholder: 'Rechercher dans le coffre…', 'aria-label': 'Rechercher' });
  const results = h('ul', { class: 'list' });
  const drawSearch = () => {
    const q = search.value.trim().toLowerCase();
    if (!q) { results.replaceChildren(); return; }
    const found = all.filter((e) => [e.title, e.username, e.url].some((s) => s.toLowerCase().includes(q))).slice(0, 30);
    results.replaceChildren(...found.map((e) => itemView(e, !!matchEntry(e.url, pageUrl))));
    if (!found.length) results.append(h('li', { class: 'empty' }, 'Aucun résultat'));
  };
  search.addEventListener('input', drawSearch);
  const matchList = h('ul', { class: 'list' }, ...onPage.map((e) => itemView(e, true)));
  if (!onPage.length) matchList.append(h('li', { class: 'empty' }, host ? 'Aucun identifiant pour ce site.' : 'Page non compatible.'));

  render(
    h('div', { class: 'top' },
      h('h1', {}, '🔐 Coffre'),
      h('button', { class: 'icon ghost', title: 'Réglages', 'aria-label': 'Réglages', onclick: settingsScreen }, '⚙'),
      h('button', { class: 'icon ghost', title: 'Verrouiller', 'aria-label': 'Verrouiller', onclick: lockNow }, '🔒')),
    host ? h('p', { class: 'site' }, host) : null,
    h('h2', {}, 'Pour ce site'), matchList,
    search, results,
    h('p', { class: 'status', 'data-state': syncInfo.state }, syncInfo.msg),
  );
  // Raccourci : une seule correspondance exacte -> Entrée remplit directement.
  const first = matchList.querySelector('button.primary');
  if (onPage.length === 1 && first) first.focus(); else search.focus();
}

function settingsScreen() {
  const sel = h('select', {}, ...[5, 15, 30, 60, 240].map((m) => {
    const o = h('option', { value: m }, m < 60 ? `${m} min` : `${m / 60} h`);
    if (settings.lockMin === m) o.selected = true;
    return o;
  }));
  sel.addEventListener('change', async () => {
    settings.lockMin = Number(sel.value);
    await api.storage.local.set({ settings });
    await touchSession();
    toast('Enregistré');
  });
  render(
    h('div', { class: 'top' }, h('button', { class: 'icon ghost', 'aria-label': 'Retour', onclick: mainScreen }, '←'), h('h1', {}, 'Réglages')),
    field('Verrouillage automatique (et à la mise en veille de l\'ordinateur)', sel),
    h('p', { class: 'muted' }, `${vault.list().length} identifiant(s) · ${C.describeKdf(vault.header.kdf)}`),
    h('p', { class: 'muted' }, 'Pour modifier ou ajouter des identifiants, utilisez l\'app Coffre : l\'extension reçoit les changements par la synchro.'),
    h('button', { class: 'danger', onclick: async () => {
      if (!document.querySelector('.confirm')) {
        app.append(h('p', { class: 'error confirm' }, 'Cliquez encore pour retirer le coffre de ce navigateur (l\'app et vos autres appareils ne sont pas touchés).'));
        return;
      }
      await api.storage.local.clear();
      await api.storage.session.clear();
      vault?.lock(); vault = null;
      setupScreen();
    } }, 'Déconnecter ce navigateur'),
  );
}

init().catch((e) => render(h('p', { class: 'error' }, e.message)));
