// Coffre — Assistant sécurité : analyse 100 % locale du coffre, aucune donnée ne quitte l'appareil.
// Moteur à règles déterministe (pas de modèle d'IA) : explicable, rapide, impossible à manipuler par une note piégée.

// Mots de passe les plus courants (fuites publiques), dont des classiques francophones.
const COMMON = new Set(`123456 123456789 12345678 12345 1234567 1234567890 111111 000000 123123 654321 666666 121212
password passw0rd password1 motdepasse azerty azertyuiop qwerty qwertyuiop abc123 iloveyou admin administrateur
welcome bienvenue letmein monkey dragon football baseball master shadow sunshine princess soleil doudou chouchou
loulou marseille paris nicolas camille jetaime bonjour coucou chocolat superman batman pokemon starwars freedom
trustno1 secret michael jordan charlie hello whatever qazwsx zaq12wsx 1q2w3e4r 1q2w3e4r5t asdfgh asdfghjkl
zxcvbn zxcvbnm changeme default root toor test test123 guest user login access internet djibouti`.split(/\s+/));

const SEQUENCES = ['abcdefghijklmnopqrstuvwxyz', '01234567890', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm', 'azertyuiop', 'qsdfghjklm', 'wxcvbn'];
const LEET = { '@': 'a', '4': 'a', '0': 'o', '1': 'i', '!': 'i', '3': 'e', '$': 's', '5': 's', '7': 't', '+': 't', '8': 'b', '9': 'g' };

// Sites connus pour proposer la 2FA par application (TOTP).
const TOTP_SITES = ['google.', 'gmail.', 'github.', 'gitlab.', 'microsoft.', 'live.', 'outlook.', 'office.', 'apple.',
  'icloud.', 'amazon.', 'aws.', 'facebook.', 'instagram.', 'x.com', 'twitter.', 'linkedin.', 'dropbox.', 'paypal.',
  'proton.', 'discord.', 'reddit.', 'twitch.', 'binance.', 'coinbase.', 'kraken.', 'ovh.', 'cloudflare.', 'vercel.',
  'supabase.', 'netlify.', 'digitalocean.', 'oracle.', 'slack.', 'notion.', 'stripe.', 'hetzner.', 'npmjs.', 'pypi.', 'docker.'];

const DAY = 86_400_000;
export const SEVERITY = { critical: 4, high: 3, medium: 2, low: 1 };

function deleet(s) {
  return [...s].map((c) => LEET[c] || c).join('');
}

function hostOf(url) {
  try { return new URL(url.includes('://') ? url : `https://${url}`).hostname.replace(/^www\./, ''); } catch { return ''; }
}

function charsetBits(pw) {
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  return Math.log2(pool || 1);
}

// Estimation prudente de la robustesse (bits), avec les raisons des pénalités.
export function analyzeStrength(pw, context = []) {
  const reasons = [];
  if (!pw) return { bits: 0, reasons: ['vide'] };
  const lower = pw.toLowerCase();
  const base = deleet(lower).replace(/[^a-z0-9]/g, '');
  const core = base.replace(/\d+$/, '').replace(/^\d+/, '');
  // « P@ssw0rd! » : on retire chiffres/symboles en bordure AVANT la conversion leet.
  const trimmed = deleet(lower.replace(/^[\d\W_]+|[\d\W_]+$/g, '')).replace(/[^a-z0-9]/g, '');
  if ([lower, base, core, trimmed].some((c) => COMMON.has(c))) {
    return { bits: 5, reasons: ['fait partie des mots de passe les plus utilisés'] };
  }
  // Longueur effective : les caractères répétés et les suites comptent peu.
  let effective = pw.length;
  if (/(.)\1{2,}/.test(pw)) { reasons.push('caractères répétés'); effective -= (pw.match(/(.)\1{2,}/g) || []).join('').length * 0.75; }
  for (const seq of SEQUENCES) {
    for (let n = seq.length; n >= 4; n--) {
      let hit = false;
      for (let i = 0; i + n <= seq.length; i++) {
        const part = seq.slice(i, i + n);
        if (lower.includes(part) || lower.includes([...part].reverse().join(''))) { hit = true; break; }
      }
      if (hit) { reasons.push('suite de clavier ou d\'alphabet'); effective -= n * 0.8; break; }
    }
  }
  if (/(19[5-9]\d|20[0-3]\d)/.test(pw)) { reasons.push('contient une année'); effective -= 3; }
  for (const word of context) {
    const w = deleet(String(word || '').toLowerCase()).replace(/[^a-z0-9]/g, '');
    if (w.length >= 3 && base.includes(w)) { reasons.push('contient le nom du site ou l\'identifiant'); effective -= w.length * 0.8; break; }
  }
  if (/^[A-Z][a-z]+\d+[^a-zA-Z0-9]?$/.test(pw)) { reasons.push('schéma prévisible (Mot + chiffres)'); effective *= 0.6; }
  if (pw.length < 12) reasons.push('moins de 12 caractères');
  const bits = Math.max(0, Math.round(Math.max(effective, 1) * charsetBits(pw)));
  return { bits, reasons };
}

function lastChange(e) {
  return e.history?.length ? Math.max(e.history[0].changedAt, e.createdAt) : e.createdAt;
}

// Analyse globale. `pwned` : Map id -> nombre d'apparitions dans des fuites (résultats HIBP de la session).
export function audit(entries, { now = Date.now(), pwned = new Map() } = {}) {
  const live = entries.filter((e) => !e.deleted);
  const byPw = new Map();
  for (const e of live) if (e.password) byPw.set(e.password, [...(byPw.get(e.password) || []), e]);

  const issues = [];
  const add = (e, type, severity, message, advice) => issues.push({ id: e.id, title: e.title || '(sans titre)', type, severity, message, advice });

  for (const e of live) {
    const host = hostOf(e.url);
    if (e.pendingPassword) add(e, 'pending', 'critical', 'Changement de mot de passe non confirmé',
      'Vous avez généré un nouveau mot de passe sans confirmer qu\'il a été enregistré sur le site. Confirmez ou annulez.');
    if (!e.password) continue;
    const leaks = pwned.get(e.id);
    if (leaks > 0) add(e, 'pwned', 'critical', `Présent dans ${leaks.toLocaleString('fr-FR')} fuites de données`,
      'Ce mot de passe est dans les listes utilisées par les attaquants. Changez-le en priorité.');
    const same = byPw.get(e.password);
    if (same.length > 1) add(e, 'reused', 'critical', `Réutilisé sur ${same.length - 1} autre(s) compte(s) : ${same.filter((o) => o.id !== e.id).map((o) => o.title).join(', ')}`,
      'Une seule fuite suffit pour ouvrir tous ces comptes. Chaque site doit avoir son propre mot de passe.');
    const s = analyzeStrength(e.password, [e.title, e.username?.split('@')[0], host.split('.')[0]]);
    if (s.bits < 45) add(e, 'weak', 'high', `Mot de passe faible (${s.reasons.join(', ') || 'trop court'})`,
      'Il peut être deviné rapidement. Remplacez-le par un mot de passe généré.');
    else if (s.bits < 70) add(e, 'fair', 'medium', `Robustesse moyenne${s.reasons.length ? ` (${s.reasons.join(', ')})` : ''}`,
      'Acceptable, mais un mot de passe généré de 20 caractères ou plus serait hors de portée.');
    const age = Math.floor((now - lastChange(e)) / DAY);
    if (age > 365) add(e, 'old', 'medium', `Pas changé depuis ${Math.floor(age / 30)} mois`,
      'Un mot de passe ancien a plus de chances d\'avoir été exposé dans une fuite non détectée.');
    if (!e.totp && host && TOTP_SITES.some((d) => host.includes(d) || host.endsWith(d.replace(/\.$/, '')))) {
      add(e, 'no2fa', 'low', 'Double authentification (2FA) disponible mais non enregistrée',
        'Activez la 2FA par application dans les réglages du site, puis collez la clé secrète dans le champ 2FA de cette entrée.');
    }
    if (e.url && /^http:\/\//i.test(e.url)) add(e, 'http', 'low', 'Adresse non sécurisée (http)', 'Utilisez l\'adresse en https:// si le site la propose.');
  }

  issues.sort((a, b) => SEVERITY[b.severity] - SEVERITY[a.severity] || a.title.localeCompare(b.title, 'fr'));

  // Score : chaque entrée part de 100, pénalisée par son pire problème.
  const penalty = { critical: 100, high: 60, medium: 25, low: 8 };
  const worst = new Map();
  for (const i of issues) worst.set(i.id, Math.max(worst.get(i.id) || 0, penalty[i.severity]));
  const withPw = live.filter((e) => e.password || e.pendingPassword);
  const score = withPw.length ? Math.round(withPw.reduce((sum, e) => sum + (100 - (worst.get(e.id) || 0)), 0) / withPw.length) : 100;

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const i of issues) counts[i.severity]++;
  return { score, issues, counts, total: live.length };
}
