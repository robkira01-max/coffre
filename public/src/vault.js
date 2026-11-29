// Coffre — modèle du coffre : création, déverrouillage, entrées, sérialisation, fusion multi-appareils.
import * as C from './crypto.js';

export const FILE_FORMAT = 'coffre-vault';

const entryAad = (vaultId, id) => `coffre/entry/${vaultId}/${id}`;
const manifestAad = (vaultId) => `coffre/manifest/${vaultId}`;
const metaAad = (vaultId) => `coffre/meta/${vaultId}`;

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

// Lie le manifeste à l'en-tête exact : impossible de greffer l'en-tête d'un autre fichier sur ce contenu.
async function headerDigest(header, wrappedKey) {
  return C.sha256b64('coffre/header-binding/' + C.canonical({ header, wrappedKey }));
}

// Déchiffre et vérifie un fichier complet avec la clé de coffre (preuve que l'auteur détient cette clé).
async function decryptFile(file, key) {
  const vaultId = file.header.vaultId;
  let manifest;
  try {
    manifest = await C.openJson(key, file.manifest, manifestAad(vaultId));
  } catch {
    throw new Error('Manifeste altéré : fichier corrompu, modifié ou d\'un autre coffre');
  }
  if (manifest.headerDigest && manifest.headerDigest !== await headerDigest(file.header, file.wrappedKey)) {
    throw new Error('Intégrité : en-tête remplacé (fichier modifié)');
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
  let meta = { updatedAt: 0 };
  if (manifest.metaDigest || file.meta) {
    if (!file.meta || !manifest.metaDigest || manifest.metaDigest !== await C.sha256b64(`meta|${file.meta.iv}|${file.meta.ct}`)) {
      throw new Error('Intégrité : réglages modifiés ou supprimés');
    }
    meta = await C.openJson(key, file.meta, metaAad(vaultId));
  }
  return { entries, meta, seq: manifest.seq };
}

async function stateHashOf(entries, header, meta) {
  const ids = [...entries.values()].map((e) => [e.id, e.updatedAt, e.deleted ? 1 : 0]).sort((a, b) => (a[0] < b[0] ? -1 : 1));
  return C.sha256b64(C.canonical({ ids, k: [header.keyUpdatedAt, header.salt], m: meta.updatedAt || 0 }));
}

export class Vault {
  #key; #keyRaw; #sk;
  constructor({ header, wrappedKey, key, keyRaw, sk, entries, meta, seq }) {
    this.header = header;
    this.wrappedKey = wrappedKey;
    this.#key = key;
    this.#keyRaw = keyRaw;
    this.#sk = sk;
    this.entries = entries; // Map id -> entrée déchiffrée (tombstones incluses)
    this.meta = meta || { updatedAt: 0 }; // réglages chiffrés et synchronisés (ex. configuration de synchro)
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

  static async unlock(file, password, secretKey) {
    validateFile(file);
    const sk = typeof secretKey === 'string' ? C.parseSecretKey(secretKey) : secretKey;
    const kek = await C.deriveKek(password, sk, file.header);
    const { key, raw } = await C.unwrapVaultKey(kek, file.wrappedKey, file.header);
    const { entries, meta, seq } = await decryptFile(file, key);
    return new Vault({ header: file.header, wrappedKey: file.wrappedKey, key, keyRaw: raw, sk, entries, meta, seq });
  }

  // Reprise de session (extension) : rouvre le coffre avec la clé gardée en mémoire de session du navigateur,
  // sans refaire Argon2id. Le contenu est vérifié comme à chaque ouverture (manifeste, empreintes, AEAD).
  static async resume(file, keyRaw, secretKey) {
    validateFile(file);
    const sk = typeof secretKey === 'string' ? C.parseSecretKey(secretKey) : secretKey;
    const raw = new Uint8Array(keyRaw);
    if (raw.length !== 32) throw new Error('Clé de session invalide');
    const key = await C.importVaultKey(raw);
    const { entries, meta, seq } = await decryptFile(file, key);
    return new Vault({ header: file.header, wrappedKey: file.wrappedKey, key, keyRaw: raw, sk, entries, meta, seq });
  }

  // Copie de la clé de coffre, uniquement pour la mémoire de session de l'extension (jamais écrite sur disque).
  sessionKey() {
    return new Uint8Array(this.#keyRaw);
  }

  // Ré-authentification : vérifie le mot de passe en refaisant la dérivation complète.
  async verifyPassword(password, header = this.header, wrappedKey = this.wrappedKey) {
    try {
      const kek = await C.deriveKek(password, this.#sk, header);
      const { raw } = await C.unwrapVaultKey(kek, wrappedKey, header);
      const same = raw.length === this.#keyRaw.length && raw.every((b, i) => b === this.#keyRaw[i]);
      C.wipe(raw);
      return same;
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

  // ---------- réglages chiffrés synchronisés ----------
  getMeta(key) {
    return structuredClone(this.meta[key] ?? null);
  }

  setMeta(key, value) {
    const meta = structuredClone(this.meta);
    if (value == null) delete meta[key]; else meta[key] = structuredClone(value);
    meta.updatedAt = Math.max(Date.now(), (this.meta.updatedAt || 0) + 1);
    this.meta = meta;
  }

  async stateHash() {
    return stateHashOf(this.entries, this.header, this.meta);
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
    const meta = await C.sealJson(this.#key, this.meta, metaAad(vaultId));
    this.seq += 1;
    const manifest = await C.sealJson(this.#key, {
      seq: this.seq, savedAt: Date.now(), digests,
      headerDigest: await headerDigest(this.header, this.wrappedKey),
      metaDigest: await C.sha256b64(`meta|${meta.iv}|${meta.ct}`),
    }, manifestAad(vaultId));
    return { format: FILE_FORMAT, header: this.header, wrappedKey: this.wrappedKey, manifest, meta, entries };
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

  // Fusion manuelle (fichier importé) : le mot de passe prouve que l'en-tête du fichier est légitime.
  async merge(file, password) {
    validateFile(file);
    if (file.header.vaultId !== this.vaultId) throw new Error('Ce fichier appartient à un autre coffre');
    C.checkKdf(file.header.kdf);
    if (!(await this.verifyPassword(password, file.header, file.wrappedKey))) throw new Error('Mot de passe ou Secret Key incorrect');
    return this.#apply(file);
  }

  // Fusion automatique (synchro) : pas de mot de passe. Le contenu n'est accepté que s'il est chiffré et
  // authentifié avec NOTRE clé de coffre (manifeste AEAD + empreintes) : un tiers qui contrôle le stockage
  // ne peut ni lire, ni modifier, ni injecter quoi que ce soit — au pire retenir ou servir une ancienne version,
  // que la fusion par date ignore.
  async mergeTrusted(file) {
    validateFile(file);
    if (file.header.vaultId !== this.vaultId) throw new Error('Le stockage contient un autre coffre');
    C.checkKdf(file.header.kdf);
    return this.#apply(file);
  }

  async #apply(file) {
    const other = await decryptFile(file, this.#key);
    const remoteHash = await stateHashOf(other.entries, file.header, other.meta);
    let added = 0, updated = 0, deleted = 0;
    for (const [id, theirs] of other.entries) {
      const mine = this.entries.get(id);
      if (!mine) { this.entries.set(id, theirs); theirs.deleted ? deleted++ : added++; continue; }
      if (theirs.updatedAt > mine.updatedAt) {
        this.entries.set(id, theirs);
        theirs.deleted && !mine.deleted ? deleted++ : updated++;
      }
    }
    let metaAdopted = false;
    if ((other.meta.updatedAt || 0) > (this.meta.updatedAt || 0)) { this.meta = other.meta; metaAdopted = true; }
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
    const changed = added + updated + deleted > 0 || metaAdopted || headerAdopted;
    return { added, updated, deleted, headerAdopted, headerRejected, metaAdopted, changed, remoteHash };
  }

  lock() {
    C.wipe(this.#keyRaw);
    C.wipe(this.#sk);
    this.#key = null; this.#keyRaw = null; this.#sk = null;
    this.entries.clear();
    this.meta = { updatedAt: 0 };
  }
}
