// Coffre — synchronisation automatique via un dépôt GitHub PRIVÉ (API « contents »).
// Le dépôt ne reçoit que le fichier chiffré. Chaque synchro = un commit : l'historique git sert de sauvegarde.
import * as C from './crypto.js';

const API = 'https://api.github.com';
export const DEFAULT_PATH = 'vault.coffre';
const REPO_RE = /^[A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}$/;
const TOKEN_RE = /^(github_pat_[A-Za-z0-9_]{20,255}|gh[pousr]_[A-Za-z0-9]{30,255})$/;

export class SyncError extends Error {
  constructor(message, kind = 'error') { super(message); this.kind = kind; }
}

export function validateConfig({ repo, token, path = DEFAULT_PATH }) {
  if (!REPO_RE.test(repo || '')) throw new SyncError('Dépôt invalide : format attendu utilisateur/depot');
  if (!TOKEN_RE.test(token || '')) throw new SyncError('Jeton GitHub invalide (il commence par github_pat_)');
  if (!/^[A-Za-z0-9._-]{1,100}$/.test(path)) throw new SyncError('Chemin de fichier invalide');
  return { repo, token, path };
}

const utf8ToB64 = (s) => C.b64encode(new TextEncoder().encode(s));
const b64ToUtf8 = (s) => new TextDecoder().decode(C.b64decode(s.replace(/\s/g, '')));

export class GitHubStore {
  constructor(config, fetchImpl = globalThis.fetch.bind(globalThis)) {
    this.cfg = validateConfig(config);
    this.fetch = fetchImpl;
  }

  async #req(method, url, body, extra = {}) {
    let res;
    try {
      res = await this.fetch(url, {
        method, cache: 'no-store', referrerPolicy: 'no-referrer',
        headers: { Accept: 'application/vnd.github+json', Authorization: `Bearer ${this.cfg.token}`,
          'X-GitHub-Api-Version': '2022-11-28', ...(body ? { 'Content-Type': 'application/json' } : {}), ...extra },
        body: body ? JSON.stringify(body) : undefined,
      });
    } catch {
      throw new SyncError('Hors ligne : synchro en attente', 'offline');
    }
    if (res.status === 401) throw new SyncError('Jeton GitHub refusé (invalide ou expiré)', 'auth');
    if (res.status === 403 || res.status === 429) {
      const msg = res.headers?.get?.('x-ratelimit-remaining') === '0' ? 'Limite d\'appels GitHub atteinte, nouvel essai plus tard' : 'Accès refusé : le jeton n\'a pas la permission Contents (lecture et écriture) sur ce dépôt';
      throw new SyncError(msg, res.status === 429 || msg.startsWith('Limite') ? 'offline' : 'auth');
    }
    return res;
  }

  // Vérification avant activation : le dépôt doit exister, être PRIVÉ, et le jeton doit pouvoir écrire.
  async checkRepo() {
    const res = await this.#req('GET', `${API}/repos/${this.cfg.repo}`);
    if (res.status === 404) throw new SyncError('Dépôt introuvable, ou le jeton n\'y a pas accès', 'auth');
    if (!res.ok) throw new SyncError(`GitHub a répondu ${res.status}`);
    const repo = await res.json();
    if (!repo.private) throw new SyncError('Refusé : le dépôt est PUBLIC. Utilisez un dépôt privé.', 'auth');
    if (repo.permissions && !repo.permissions.push) throw new SyncError('Le jeton ne peut pas écrire dans ce dépôt', 'auth');
    return true;
  }

  // Retourne { file, sha, etag } | { missing: true } | { notModified: true }
  async get(etag) {
    const url = `${API}/repos/${this.cfg.repo}/contents/${this.cfg.path}`;
    const res = await this.#req('GET', url, null, etag ? { 'If-None-Match': etag } : {});
    if (res.status === 304) return { notModified: true };
    if (res.status === 404) {
      // Fichier absent ou dépôt inaccessible : on distingue pour ne pas « créer » dans un dépôt fantôme.
      await this.checkRepo();
      return { missing: true };
    }
    if (!res.ok) throw new SyncError(`Lecture GitHub impossible (${res.status})`);
    const data = await res.json();
    let content = data.content;
    if (!content && data.size > 0) {
      // Fichiers > 1 Mo : l'API contents ne renvoie pas le contenu, on passe par le blob git.
      const blob = await this.#req('GET', `${API}/repos/${this.cfg.repo}/git/blobs/${data.sha}`);
      if (!blob.ok) throw new SyncError(`Lecture GitHub impossible (${blob.status})`);
      content = (await blob.json()).content;
    }
    let file;
    try { file = JSON.parse(b64ToUtf8(content || '')); } catch { throw new SyncError('Le fichier distant est illisible (corrompu ?)'); }
    return { file, sha: data.sha, etag: res.headers?.get?.('etag') || null };
  }

  // Écriture conditionnelle : échoue (conflict) si quelqu'un a écrit entre-temps.
  async put(file, sha) {
    const url = `${API}/repos/${this.cfg.repo}/contents/${this.cfg.path}`;
    const body = { message: `Coffre : synchro ${new Date().toISOString()}`, content: utf8ToB64(JSON.stringify(file)) };
    if (sha) body.sha = sha;
    const res = await this.#req('PUT', url, body);
    if (res.status === 409 || res.status === 422) throw new SyncError('Conflit : une autre synchro est passée', 'conflict');
    if (!res.ok) throw new SyncError(`Écriture GitHub impossible (${res.status})`);
    const data = await res.json();
    return data.content.sha;
  }
}

// Synchronisation : tirer -> fusionner -> pousser si nécessaire. Sans mot de passe (voir Vault.mergeTrusted).
export class Syncer {
  constructor(vault, store, { save = async () => {}, onRemoteChange = () => {} } = {}) {
    this.vault = vault;
    this.store = store;
    this.save = save;               // persistance locale après fusion
    this.onRemoteChange = onRemoteChange;
    this.sha = null;
    this.etag = null;
    this.lastSyncedHash = null;
    this.running = null;
  }

  // Une seule synchro à la fois ; les demandes pendant une synchro sont regroupées.
  sync() {
    if (this.running) { this.again = true; return this.running; }
    this.running = (async () => {
      try {
        let result;
        do { this.again = false; result = await this.#once(); } while (this.again);
        return result;
      } finally { this.running = null; }
    })();
    return this.running;
  }

  async #once() {
    for (let attempt = 0; attempt < 4; attempt++) {
      const remote = await this.store.get(attempt === 0 ? this.etag : null);
      let merged = null;
      let remoteHash = null;
      if (remote.notModified) {
        remoteHash = this.lastSyncedHash;
      } else if (remote.missing) {
        this.sha = null; this.etag = null;
      } else {
        merged = await this.vault.mergeTrusted(remote.file);
        remoteHash = merged.remoteHash;
        this.sha = remote.sha; this.etag = remote.etag;
        if (merged.changed) { await this.save(); this.onRemoteChange(merged); }
      }
      const localHash = await this.vault.stateHash();
      if (remoteHash && localHash === remoteHash) {
        this.lastSyncedHash = localHash;
        return { pushed: false, merged };
      }
      try {
        const file = await this.vault.serialize();
        this.sha = await this.store.put(file, this.sha);
        this.etag = null;
        this.lastSyncedHash = localHash;
        await this.save(file);
        return { pushed: true, merged };
      } catch (e) {
        if (e.kind !== 'conflict') throw e;
        this.etag = null; // quelqu'un a écrit entre-temps : on relit, refusionne et réessaie
      }
    }
    throw new SyncError('Conflits répétés, nouvel essai plus tard', 'offline');
  }
}
