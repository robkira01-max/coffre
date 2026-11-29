// Coffre — modèle du coffre : création, déverrouillage, entrées, sérialisation, fusion multi-appareils.
import * as C from './crypto.js';

export const FILE_FORMAT = 'coffre-vault';

const entryAad = (vaultId, id) => `coffre/entry/${vaultId}/${id}`;
const manifestAad = (vaultId) => `coffre/manifest/${vaultId}`;

function newId() {
  return C.b64encode(C.randomBytes(12)).replace(/\+/g, '-').replace(/\//g, '_');
}

const FIELDS = ['title', 'username', 'password', 'url', 'notes', 'totp', 'pendingPassword'];

export function blankEntry() {
  const now = Date.now();
  return { id: newId(), title: '', username: '', password: '', url: '', notes: '', totp: '', pendingPassword: '',
    history: [], createdAt: now, updatedAt: now, deleted: false };
}

function validateFile(file) {
  if (!file || file.format !== FILE_FORMAT || !file.header || !file.wrappedKey || !file.manifest || !Array.isArray(file.entries)) {
    throw new Error('Fichier de coffre invalide');
  }
}

async function digest(e) {
  return C.sha256b64(`${e.id}|${e.iv}|${e.ct}`);
}

export class Vault {
  #key; #keyRaw; #sk;
  constructor({ header, wrappedKey, key, keyRaw, sk, entries, seq }) {
    this.header = header;
    this.wrappedKey = wrappedKey;
    this.#key = key;
    this.#keyRaw = keyRaw;
    this.#sk = sk;
    this.entries = entries; // Map id -> entrée déchiffrée (tombstones incluses)
    this.seq = seq;
  }

  get vaultId() { return this.header.vaultId; }

  static async create(password, kdf = C.DEFAULT_KDF) {
    if (typeof password !== 'string' || password.length < 12) throw new Error('Mot de passe maître trop court (12 caractères minimum)');
    const secretKey = C.generateSecretKey();
    const sk = C.parseSecretKey(secretKey);
    const header = await C.newHeader(kdf);
    const kek = await C.deriveKek(password, sk, header);
    const keyRaw = C.randomBytes(32);
    const wrappedKey = await C.wrapVaultKey(kek, keyRaw, header);
    const key = await C.importVaultKey(keyRaw);
    const vault = new Vault({ header, wrappedKey, key, keyRaw, sk, entries: new Map(), seq: 0 });
    return { vault, secretKey };
  }

  static async #openFile(file, password, sk) {
    validateFile(file);
    const kek = await C.deriveKek(password, sk, file.header);
    const { key, raw } = await C.unwrapVaultKey(kek, file.wrappedKey, file.header);
    const vaultId = file.header.vaultId;
    let manifest;
    try {
      manifest = await C.openJson(key, file.manifest, manifestAad(vaultId));
    } catch {
      throw new Error('Manifeste altéré : fichier corrompu ou modifié');
    }
    // Intégrité globale : chaque entrée attendue est présente, aucune n'est ajoutée ni remplacée.
    const ids = new Set(file.entries.map((e) => e.id));
    if (ids.size !== file.entries.length || ids.size !== Object.keys(manifest.digests).length) {
      throw new Error('Intégrité : nombre d\'entrées incohérent (fichier modifié)');
    }
    const entries = new Map();
    for (const e of file.entries) {
      if (manifest.digests[e.id] !== await digest(e)) throw new Error('Intégrité : entrée modifiée ou remplacée');
      const data = await C.openJson(key, e, entryAad(vaultId, e.id));
      if (data.id !== e.id) throw new Error('Intégrité : identifiant incohérent');
      entries.set(e.id, data);
    }
    return { key, raw, entries, seq: manifest.seq };
  }

  static async unlock(file, password, secretKey) {
    const sk = typeof secretKey === 'string' ? C.parseSecretKey(secretKey) : secretKey;
    const { key, raw, entries, seq } = await Vault.#openFile(file, password, sk);
    return new Vault({ header: file.header, wrappedKey: file.wrappedKey, key, keyRaw: raw, sk, entries, seq });
  }

  // Ré-authentification : vérifie le mot de passe en refaisant la dérivation complète.
  async verifyPassword(password) {
    try {
      const kek = await C.deriveKek(password, this.#sk, this.header);
      const { raw } = await C.unwrapVaultKey(kek, this.wrappedKey, this.header);
      C.wipe(raw);
      return true;
    } catch {
      return false;
    }
  }

  list() {
    return [...this.entries.values()].filter((e) => !e.deleted)
      .sort((a, b) => a.title.localeCompare(b.title, 'fr', { sensitivity: 'base' }));
  }

  get(id) {
    const e = this.entries.get(id);
    return e && !e.deleted ? structuredClone(e) : null;
  }

  upsert(input) {
    const prev = this.entries.get(input.id);
    const now = Date.now();
    const e = prev ? structuredClone(prev) : blankEntry();
    if (!prev && input.id) e.id = input.id;
    for (const f of FIELDS) if (typeof input[f] === 'string') e[f] = input[f];
    if (prev && prev.password && prev.password !== e.password) {
      e.history = [{ password: prev.password, changedAt: now }, ...(prev.history || [])].slice(0, 20);
    }
    e.updatedAt = Math.max(now, (prev?.updatedAt ?? 0) + 1);
    e.deleted = false;
    this.entries.set(e.id, e);
    return structuredClone(e);
  }

  // Rotation sûre : le nouveau mot de passe est enregistré (chiffré) AVANT d'aller le changer sur le site.
  startRotation(id, newPassword) {
    if (!this.get(id)) throw new Error('Entrée introuvable');
    if (!newPassword) throw new Error('Nouveau mot de passe vide');
    return this.upsert({ id, pendingPassword: newPassword });
  }

  confirmRotation(id) {
    const e = this.get(id);
    if (!e?.pendingPassword) throw new Error('Aucun changement en attente');
    return this.upsert({ id, password: e.pendingPassword, pendingPassword: '' });
  }

  cancelRotation(id) {
    if (!this.get(id)) throw new Error('Entrée introuvable');
    return this.upsert({ id, pendingPassword: '' });
  }

  remove(id) {
    const prev = this.entries.get(id);
    if (!prev) return;
    // Tombstone : garde l'id et la date pour que la suppression se propage à la fusion.
    this.entries.set(id, { id, title: '', username: '', password: '', url: '', notes: '', totp: '', pendingPassword: '', history: [],
      createdAt: prev.createdAt, updatedAt: Math.max(Date.now(), prev.updatedAt + 1), deleted: true });
  }

  async serialize() {
    const vaultId = this.vaultId;
    const entries = [];
    const digests = {};
    for (const e of this.entries.values()) {
      const box = await C.sealJson(this.#key, e, entryAad(vaultId, e.id));
      const rec = { id: e.id, ...box };
      digests[e.id] = await digest(rec);
      entries.push(rec);
    }
    this.seq += 1;
    const manifest = await C.sealJson(this.#key, { seq: this.seq, savedAt: Date.now(), digests }, manifestAad(vaultId));
    return { format: FILE_FORMAT, header: this.header, wrappedKey: this.wrappedKey, manifest, entries };
  }

  async changePassword(oldPassword, newPassword) {
    if (!(await this.verifyPassword(oldPassword))) throw new Error('Mot de passe actuel incorrect');
    if (typeof newPassword !== 'string' || newPassword.length < 12) throw new Error('Nouveau mot de passe trop court (12 caractères minimum)');
    // Un coffre encore en PBKDF2 passe automatiquement à Argon2id.
    const kdf = C.kdfRank(this.header.kdf) >= C.kdfRank(C.DEFAULT_KDF) ? this.header.kdf : C.DEFAULT_KDF;
    await this.#rewrap(newPassword, kdf);
  }

  get needsKdfUpgrade() {
    return C.kdfRank(this.header.kdf) < C.kdfRank(C.DEFAULT_KDF);
  }

  // Migration PBKDF2 -> Argon2id : même mot de passe, nouveau sel, nouvelle KEK. Les entrées ne bougent pas.
  async upgradeKdf(password, kdf = C.DEFAULT_KDF) {
    if (!(await this.verifyPassword(password))) throw new Error('Mot de passe incorrect');
    if (C.kdfRank(kdf) < C.kdfRank(this.header.kdf)) throw new Error('Refusé : la nouvelle KDF serait plus faible');
    await this.#rewrap(password, kdf);
  }

  async #rewrap(password, kdf) {
    C.checkKdf(kdf);
    const header = { ...this.header, kdf: { ...kdf }, salt: C.b64encode(C.randomBytes(16)),
      keyUpdatedAt: Math.max(Date.now(), this.header.keyUpdatedAt + 1) };
    const kek = await C.deriveKek(password, this.#sk, header);
    this.wrappedKey = await C.wrapVaultKey(kek, this.#keyRaw, header);
    this.header = header;
  }

  // Fusion avec un fichier venant d'un autre appareil (même coffre). Dernière modification gagnante par entrée.
  async merge(file, password) {
    validateFile(file);
    if (file.header.vaultId !== this.vaultId) throw new Error('Ce fichier appartient à un autre coffre');
    const other = await Vault.#openFile(file, password, this.#sk);
    let added = 0, updated = 0, deleted = 0;
    for (const [id, theirs] of other.entries) {
      const mine = this.entries.get(id);
      if (!mine) { this.entries.set(id, theirs); theirs.deleted ? deleted++ : added++; continue; }
      if (theirs.updatedAt > mine.updatedAt) {
        this.entries.set(id, theirs);
        theirs.deleted && !mine.deleted ? deleted++ : updated++;
      }
    }
    // Mot de passe maître changé (ou KDF renforcée) sur l'autre appareil : on adopte l'en-tête le plus récent,
    // sauf s'il utilise une KDF plus faible que la nôtre (anti-downgrade).
    let headerAdopted = false, headerRejected = false;
    if (file.header.keyUpdatedAt > this.header.keyUpdatedAt) {
      if (C.kdfRank(file.header.kdf) >= C.kdfRank(this.header.kdf)) {
        this.header = file.header;
        this.wrappedKey = file.wrappedKey;
        headerAdopted = true;
      } else {
        headerRejected = true;
      }
    }
    this.seq = Math.max(this.seq, other.seq);
    C.wipe(other.raw);
    return { added, updated, deleted, headerAdopted, headerRejected };
  }

  lock() {
    C.wipe(this.#keyRaw);
    C.wipe(this.#sk);
    this.#key = null; this.#keyRaw = null; this.#sk = null;
    this.entries.clear();
  }
}
