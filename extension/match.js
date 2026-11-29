// Coffre (extension) — correspondance stricte entre une entrée et la page active. Pur, testé dans Node.

function parse(url, defaultScheme = 'https://') {
  if (!url) return null;
  try {
    const u = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(url) ? url : defaultScheme + url);
    if (!['https:', 'http:'].includes(u.protocol) || !u.hostname) return null;
    return { protocol: u.protocol, host: u.hostname.toLowerCase().replace(/\.$/, '').replace(/^www\./, ''), port: u.port, origin: u.origin };
  } catch { return null; }
}

// Retourne 'exact' | 'subdomain' | null.
// Règles : même hôte, ou sous-domaine (limite « . » : evilgithub.com ne correspond PAS à github.com) ;
// jamais de http si l'entrée est en https ; même port si l'entrée en précise un.
export function matchEntry(entryUrl, pageUrl) {
  const e = parse(entryUrl);
  const p = parse(pageUrl, '');
  if (!e || !p) return null;
  if (p.protocol === 'http:' && e.protocol !== 'http:') return null;
  if (e.port && e.port !== p.port) return null;
  if (p.host === e.host) return 'exact';
  if (p.host.endsWith('.' + e.host) && e.host.includes('.')) return 'subdomain';
  return null;
}

// Entrées correspondant à la page, meilleures d'abord (exact avant sous-domaine, puis titre).
export function matchesFor(entries, pageUrl) {
  return entries
    .map((e) => ({ e, m: matchEntry(e.url, pageUrl) }))
    .filter((x) => x.m)
    .sort((a, b) => (a.m === b.m ? a.e.title.localeCompare(b.e.title, 'fr') : a.m === 'exact' ? -1 : 1))
    .map((x) => x.e);
}

// La page peut-elle recevoir un remplissage ? (pages internes du navigateur, fichiers, extensions… exclues).
// Le http n'est accepté que pour une entrée explicitement en http:// (ex. box internet 192.168.1.1) : voir matchEntry.
export function fillablePage(pageUrl) {
  return !!parse(pageUrl, '');
}

export function pageOrigin(pageUrl) {
  return parse(pageUrl, '')?.origin || null;
}
