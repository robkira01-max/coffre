// Coffre — générateur de mots de passe, TOTP (RFC 6238), vérification de fuite HIBP (k-anonymity).
const subtle = globalThis.crypto.subtle;

// ---------- générateur ----------
const SETS = {
  lower: 'abcdefghijklmnopqrstuvwxyz',
  upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  digits: '0123456789',
  symbols: '!#$%&()*+,-./:;<=>?@[]^_{|}~',
};
const AMBIGUOUS = /[Il1O0o|]/g;

function randomIndex(max) {
  // Échantillonnage par rejet : aucun biais modulo.
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    globalThis.crypto.getRandomValues(buf);
    if (buf[0] < limit) return buf[0] % max;
  }
}

export function generatePassword({ length = 24, lower = true, upper = true, digits = true, symbols = true, avoidAmbiguous = false } = {}) {
  const groups = Object.entries({ lower, upper, digits, symbols }).filter(([, on]) => on)
    .map(([k]) => avoidAmbiguous ? SETS[k].replace(AMBIGUOUS, '') : SETS[k]);
  if (!groups.length) throw new Error('Choisir au moins un type de caractère');
  if (length < groups.length || length > 256) throw new Error('Longueur invalide');
  const all = groups.join('');
  for (;;) {
    let out = '';
    for (let i = 0; i < length; i++) out += all[randomIndex(all.length)];
    if (groups.every((g) => [...out].some((c) => g.includes(c)))) return out;
  }
}

export function entropyBits(opts) {
  const size = Object.entries(SETS).filter(([k]) => opts[k] ?? true)
    .reduce((n, [, s]) => n + (opts.avoidAmbiguous ? s.replace(AMBIGUOUS, '') : s).length, 0);
  return Math.floor((opts.length ?? 24) * Math.log2(size || 1));
}

// ---------- TOTP ----------
function base32Decode(str) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const clean = str.toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0, value = 0;
  const out = [];
  for (const ch of clean) {
    const v = A.indexOf(ch);
    if (v < 0) throw new Error('Secret TOTP invalide');
    value = ((value << 5) | v) & 0xffff;
    bits += 5;
    if (bits >= 8) { out.push((value >>> (bits - 8)) & 0xff); bits -= 8; }
  }
  if (!out.length) throw new Error('Secret TOTP vide');
  return new Uint8Array(out);
}

export function parseTotp(input) {
  const text = String(input || '').trim();
  if (!text) return null;
  if (text.startsWith('otpauth://')) {
    const u = new URL(text);
    if (u.host !== 'totp') throw new Error('Seul TOTP est supporté');
    const p = u.searchParams;
    const algo = (p.get('algorithm') || 'SHA1').toUpperCase();
    if (!['SHA1', 'SHA256', 'SHA512'].includes(algo)) throw new Error('Algorithme TOTP non supporté');
    const digits = Number(p.get('digits') || 6);
    const period = Number(p.get('period') || 30);
    if (![6, 7, 8].includes(digits) || !(period >= 10 && period <= 120)) throw new Error('Paramètres TOTP invalides');
    return { secret: base32Decode(p.get('secret') || ''), algo: 'SHA-' + algo.slice(3), digits, period };
  }
  return { secret: base32Decode(text), algo: 'SHA-1', digits: 6, period: 30 };
}

export async function totpCode(input, now = Date.now()) {
  const cfg = typeof input === 'string' ? parseTotp(input) : input;
  if (!cfg) return null;
  const counter = Math.floor(now / 1000 / cfg.period);
  const msg = new Uint8Array(8);
  let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
  const key = await subtle.importKey('raw', cfg.secret, { name: 'HMAC', hash: cfg.algo }, false, ['sign']);
  const mac = new Uint8Array(await subtle.sign('HMAC', key, msg));
  const off = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[off] & 0x7f) << 24) | (mac[off + 1] << 16) | (mac[off + 2] << 8) | mac[off + 3];
  const code = String(bin % 10 ** cfg.digits).padStart(cfg.digits, '0');
  const remaining = cfg.period - Math.floor(now / 1000) % cfg.period;
  return { code, remaining, period: cfg.period };
}

// ---------- HIBP (k-anonymity : seuls les 5 premiers caractères du SHA-1 quittent l'appareil) ----------
export async function pwnedCount(password, fetchImpl = globalThis.fetch) {
  const hash = [...new Uint8Array(await subtle.digest('SHA-1', new TextEncoder().encode(password)))]
    .map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  const prefix = hash.slice(0, 5), suffix = hash.slice(5);
  const res = await fetchImpl(`https://api.pwnedpasswords.com/range/${prefix}`, { headers: { 'Add-Padding': 'true' } });
  if (!res.ok) throw new Error('Service HIBP indisponible');
  const body = await res.text();
  for (const line of body.split('\n')) {
    const [suf, count] = line.trim().split(':');
    if (suf === suffix) return Number(count);
  }
  return 0;
}
