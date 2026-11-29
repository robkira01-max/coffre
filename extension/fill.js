// Coffre (extension) — fonction injectée dans l'onglet actif au clic sur « Remplir ».
// Autonome (sérialisée par chrome.scripting) : aucune variable extérieure.
export function coffreFill(expectedOrigin, username, password) {
  // L'onglet a pu changer de site entre l'ouverture du popup et le clic : on ne remplit que la page prévue.
  if (location.origin !== expectedOrigin) return { ok: false, reason: 'origin' };
  if (window.top !== window) return { ok: false, reason: 'frame' };

  const visible = (el) => {
    if (!el || el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    // Champs cachés, minuscules ou transparents = pièges classiques pour aspirer des identifiants.
    return r.width >= 8 && r.height >= 8 && st.visibility !== 'hidden' && st.display !== 'none' && Number(st.opacity) > 0.1;
  };
  // Vrai <input> uniquement : document.activeElement vaut <body> quand rien n'a le focus.
  const textLike = (el) => el instanceof HTMLInputElement && ['text', 'email', 'tel', ''].includes((el.getAttribute('type') || '').toLowerCase());
  const hint = (el) => `${el.name} ${el.id} ${el.autocomplete} ${el.placeholder} ${el.getAttribute('aria-label') || ''}`.toLowerCase();
  const isUserField = (el) => /user|email|e-mail|login|identifiant|ident|courriel|account|compte|username/.test(hint(el));

  const setValue = (el, value) => {
    el.focus();
    // Passe par le setter natif : indispensable pour les formulaires React/Vue qui surveillent la valeur.
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set;
    setter.call(el, value);
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
  };

  const passwords = [...document.querySelectorAll('input[type=password]')].filter(visible);
  const active = document.activeElement;
  const pwField = active && active.type === 'password' && visible(active) ? active : passwords[0] || null;

  let userField = null;
  const scope = pwField?.form || document;
  const texts = [...scope.querySelectorAll('input')].filter((el) => textLike(el) && visible(el));
  if (pwField) {
    // Le champ identifiant est le dernier champ texte visible situé AVANT le mot de passe.
    const before = texts.filter((el) => el.compareDocumentPosition(pwField) & Node.DOCUMENT_POSITION_FOLLOWING);
    userField = before.reverse().find(isUserField) || before[0] || null;
  } else {
    // Connexion en deux étapes (identifiant d'abord, mot de passe sur l'écran suivant).
    userField = (active && textLike(active) && visible(active) ? active : null) || texts.find(isUserField) || null;
  }

  if (userField && username) setValue(userField, username);
  if (pwField && password) setValue(pwField, password);
  if (pwField) pwField.focus();
  return { ok: !!(userField || pwField), user: !!userField, pass: !!pwField };
}
