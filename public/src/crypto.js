// Coffre — noyau cryptographique (WebCrypto natif + Argon2id via hash-wasm intégré, voir vendor/VENDOR.md).
// Fonctionne dans le navigateur et dans Node >= 20 (globalThis.crypto, globalThis.hashwasm).
//
// Modèle (inspiré de 1Password 2SKD + leçons ETH Zurich 2026) :
//   pwKey  = Argon2id(mot de passe NFKC, sel, m=64 Mio, t=3, p=4)   [ancien format : PBKDF2-SHA256]
//   skKey  = HKDF-SHA256(Secret Key 256 bits, sel = vaultId)
//   KEK    = HKDF-SHA256(pwKey XOR skKey, info = en-tête canonique)
//   Vault Key (aléatoire 256 bits) chiffrée par la KEK (AES-256-GCM, AAD = en-tête)
//   Chaque entrée : AES-256-GCM avec la Vault Key, AAD = vaultId:entryId
//   Manifeste chiffré : empreinte de chaque entrée -> détecte suppression/rollback/échange.

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

export const FORMAT_VERSION = 1;
export const PBKDF2 = 'PBKDF2-SHA256';
export const ARGON2ID = 'Argon2id';
export const PBKDF2_MIN_ITERATIONS = 600_000; // plancher OWASP — jamais en dessous (anti-downgrade)

// RFC 9106 §4, 2e option recommandée (mémoire limitée) : t=3, m=64 Mio, p=4.
export const ARGON2_DEFAULT = Object.freeze({ name: ARGON2ID, memoryKiB: 65_536, iterations: 3, parallelism: 4 });
// Plancher OWASP (19 Mio, t=2) : jamais en dessous, même pour un fichier forgé.
export const ARGON2_MIN = Object.freeze({ name: ARGON2ID, memoryKiB: 19_456, iterations: 2, parallelism: 1 });
export const DEFAULT_KDF = ARGON2_DEFAULT;

// Rang de robustesse : on n'adopte jamais un en-tête dont la KDF est d'un rang inférieur (anti-downgrade).
export function kdfRank(kdf) {
  return kdf?.name === ARGON2ID ? 2 : kdf?.name === PBKDF2 ? 1 : 0;
}

export function describeKdf(kdf) {
  if (kdf.name === ARGON2ID) return `Argon2id (${Math.round(kdf.memoryKiB / 1024)} Mio, ${kdf.iterations} passes, ${kdf.parallelism} voies)`;
  return `PBKDF2-SHA256 (${kdf.iterations.toLocaleString('fr-FR')} itérations)`;
}

// ---------- utilitaires ----------
export function randomBytes(n) {
  const b = new Uint8Array(n);
  globalThis.crypto.getRandomValues(b);
  return b;
}

export function b64encode(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s);
}

export function b64decode(str) {
  if (typeof str !== 'string') throw new Error('base64 invalide');
  const s = atob(str);
  const out = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
  return out;
}

export function wipe(bytes) {
  if (bytes && bytes.fill) bytes.fill(0);
}

// JSON canonique (clés triées) pour l'AAD : la même structure donne toujours les mêmes octets.
export function canonical(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
}

// ---------- Secret Key ----------
// 32 octets aléatoires, encodés en base32 Crockford (pas de I, L, O, U), groupés par 5.
const B32 = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const SK_PREFIX = 'C1';

export function generateSecretKey() {
  return formatSecretKey(randomBytes(32));
}

export function formatSecretKey(bytes) {
  let bits = 0, value = 0, out = '';
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  const groups = out.match(/.{1,5}/g);
  return SK_PREFIX + '-' + groups.join('-');
}

export function parseSecretKey(text) {
  const clean = String(text).toUpperCase().replace(/[\s-]/g, '')
    .replace(/O/g, '0').replace(/[IL]/g, '1');
  if (!clean.startsWith(SK_PREFIX)) throw new Error('Secret Key invalide (préfixe)');
  const body = clean.slice(SK_PREFIX.length);
  if (body.length !== 52) throw new Error('Secret Key invalide (longueur)');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of body) {
    const v = B32.indexOf(ch);
    if (v < 0) throw new Error('Secret Key invalide (caractère)');
    value = ((value << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (out.length !== 32) throw new Error('Secret Key invalide');
  return new Uint8Array(out);
}

// ---------- dérivation ----------
const int = (v, min, max) => Number.isInteger(v) && v >= min && v <= max;

export function checkKdf(kdf) {
  if (kdf?.name === ARGON2ID) {
    const keys = Object.keys(kdf).sort().join();
    if (keys !== 'iterations,memoryKiB,name,parallelism') throw new Error('Paramètres KDF invalides');
    // Bornes hautes : empêche un fichier piégé de bloquer l'appareil (mémoire/temps).
    if (!int(kdf.memoryKiB, ARGON2_MIN.memoryKiB, 1_048_576) || !int(kdf.iterations, ARGON2_MIN.iterations, 10) || !int(kdf.parallelism, 1, 8)) {
      throw new Error('Paramètres KDF refusés (hors des bornes de sécurité)');
    }
    return;
  }
  if (kdf?.name === PBKDF2) {
    if (Object.keys(kdf).sort().join() !== 'iterations,name') throw new Error('Paramètres KDF invalides');
    if (!int(kdf.iterations, PBKDF2_MIN_ITERATIONS, 50_000_000)) throw new Error('Paramètres KDF refusés (sous le plancher de sécurité)');
    return;
  }
  throw new Error('KDF non supportée');
}

async function passwordKey(pwBytes, salt, kdf) {
  if (kdf.name === ARGON2ID) {
    const hw = globalThis.hashwasm;
    if (!hw?.argon2id) throw new Error('Argon2id indisponible (module non chargé)');
    return hw.argon2id({ password: pwBytes, salt, iterations: kdf.iterations, parallelism: kdf.parallelism,
      memorySize: kdf.memoryKiB, hashLength: 32, outputType: 'binary' });
  }
  const base = await subtle.importKey('raw', pwBytes, 'PBKDF2', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: kdf.iterations }, base, 256));
}

function headerAad(header) {
  // Tout ce qui pilote la dérivation est authentifié : modifier un paramètre casse le déchiffrement.
  const { v, vaultId, kdf, salt, createdAt, keyUpdatedAt } = header;
  return enc.encode('coffre/header/' + canonical({ v, vaultId, kdf, salt, createdAt, keyUpdatedAt }));
}

async function hkdf(ikm, salt, info, bits = 256) {
  const k = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, bits));
}

export async function deriveKek(password, secretKeyBytes, header) {
  if (header.v !== FORMAT_VERSION) throw new Error('Version de format non supportée');
  checkKdf(header.kdf);
  const salt = b64decode(header.salt);
  const pwBytes = enc.encode(String(password).normalize('NFKC'));
  let pwKey;
  try {
    pwKey = await passwordKey(pwBytes, salt, header.kdf);
  } finally {
    wipe(pwBytes);
  }
  const skKey = await hkdf(secretKeyBytes, enc.encode(header.vaultId), enc.encode('coffre/v1/secret-key'));
  const mixed = new Uint8Array(32);
  for (let i = 0; i < 32; i++) mixed[i] = pwKey[i] ^ skKey[i];
  wipe(pwKey); wipe(skKey);
  const kekRaw = await hkdf(mixed, salt, headerAad(header));
  wipe(mixed);
  const kek = await subtle.importKey('raw', kekRaw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  wipe(kekRaw);
  return kek;
}

// ---------- AEAD ----------
export async function seal(key, plaintextBytes, aadBytes) {
  const iv = randomBytes(12);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aadBytes }, key, plaintextBytes));
  return { iv: b64encode(iv), ct: b64encode(ct) };
}

export async function open(key, box, aadBytes) {
  try {
    return new Uint8Array(await subtle.decrypt(
      { name: 'AES-GCM', iv: b64decode(box.iv), additionalData: aadBytes }, key, b64decode(box.ct)));
  } catch {
    throw new Error('Déchiffrement impossible');
  }
}

export async function sealJson(key, obj, aad) {
  const bytes = enc.encode(JSON.stringify(obj));
  const box = await seal(key, bytes, enc.encode(aad));
  wipe(bytes);
  return box;
}

export async function openJson(key, box, aad) {
  const bytes = await open(key, box, enc.encode(aad));
  const obj = JSON.parse(dec.decode(bytes));
  wipe(bytes);
  return obj;
}

// ---------- clé de coffre ----------
export async function newHeader(kdf = DEFAULT_KDF) {
  checkKdf(kdf);
  const now = Date.now();
  return {
    v: FORMAT_VERSION,
    vaultId: b64encode(randomBytes(16)),
    kdf: { ...kdf },
    salt: b64encode(randomBytes(16)),
    createdAt: now,
    keyUpdatedAt: now,
  };
}

export async function wrapVaultKey(kek, vaultKeyRaw, header) {
  return seal(kek, vaultKeyRaw, headerAad(header));
}

export async function unwrapVaultKey(kek, wrapped, header) {
  let raw;
  try {
    raw = await open(kek, wrapped, headerAad(header));
  } catch {
    throw new Error('Mot de passe ou Secret Key incorrect');
  }
  const key = await importVaultKey(raw);
  return { key, raw };
}

export async function importVaultKey(raw) {
  return subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

export async function sha256b64(text) {
  return b64encode(new Uint8Array(await subtle.digest('SHA-256', enc.encode(text))));
}
