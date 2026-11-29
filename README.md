# Coffre

Gestionnaire de mots de passe personnel, installable (PWA) sur téléphone et ordinateur.
Chiffré sur l'appareil, aucun serveur, aucune dépendance externe.

## Sécurité

| Couche | Choix |
|---|---|
| Facteurs | Mot de passe maître + **Secret Key 256 bits** générée sur l'appareil (2SKD, modèle 1Password) |
| KDF | **Argon2id** m=64 Mio, t=3, p=4 (RFC 9106), plancher 19 Mio/t=2 et plafond 1 Gio imposés ; combiné par XOR avec HKDF(Secret Key), puis HKDF. Les anciens coffres PBKDF2 (≥ 600 000 itérations) restent lisibles et se migrent en un clic |
| Chiffrement | AES-256-GCM (WebCrypto natif), une boîte par entrée, AAD = coffre + id d'entrée |
| Métadonnées | Tout est chiffré : titres, URLs, identifiants, notes, TOTP |
| Anti-downgrade | Paramètres KDF et version authentifiés (AAD de la clé de coffre), plancher refusé, en-tête plus faible jamais adopté lors d'une fusion |
| Intégrité | Manifeste chiffré : empreinte de chaque entrée → suppression, échange, rejeu détectés |
| Récupération | Aucun séquestre de clé (leçon ETH Zurich 2026) : Kit d'urgence papier |
| Web | CSP stricte (aucun script inline, réseau limité à HIBP et api.github.com, seul WebAssembly autorisé pour Argon2id), aucun `innerHTML` |
| Session | Verrouillage auto (inactivité + arrière-plan > 60 s), presse-papier vidé après 20 s |

Seule dépendance : `public/vendor/argon2.umd.min.js` (hash-wasm 4.13.0, MIT), intégrée au dépôt avec son
empreinte (voir `public/vendor/VENDOR.md`), vérifiée contre argon2-cffi et la RFC 9106 par les tests.

Limites connues : JavaScript ne garantit pas l'effacement mémoire des chaînes ; la Secret Key est
stockée sur chaque appareil de confiance (comme 1Password).

## Assistant sécurité

Analyse 100 % locale (moteur à règles, pas de modèle d'IA : il ne peut pas être manipulé par une note piégée) :
fuites (HIBP, à la demande), réutilisation, mots de passe courants ou prévisibles (leet, suites, années,
nom du site), ancienneté > 1 an, 2FA disponible mais absente, http. Score sur 100, problèmes triés par gravité.

Changement guidé en 2 étapes : le nouveau mot de passe est enregistré chiffré « en attente » **avant**
d'aller sur le site, puis confirmé ou annulé. L'ancien reste dans l'historique.

## Synchronisation

**Automatique (recommandée)** : via un dépôt GitHub **privé** (Réglages → Synchronisation automatique).
Le dépôt ne reçoit que le fichier chiffré ; chaque synchro est un commit, l'historique sert de sauvegarde.
Jeton à granularité fine limité à ce dépôt (Contents : lecture/écriture), stocké chiffré dans le coffre.

- Envoi 1,5 s après chaque modification ; réception toutes les 30 s, au retour au premier plan et au retour du réseau.
- Requêtes conditionnelles (ETag/304) : aucun commit ni téléchargement quand rien n'a changé.
- Écriture conditionnelle (sha) : en cas d'écriture concurrente, relecture, fusion par entrée et nouvel essai.
- Aucun mot de passe nécessaire : le contenu distant n'est accepté que s'il est authentifié avec la clé du coffre
  (manifeste AEAD lié à l'en-tête, empreintes par entrée). Quelqu'un qui contrôle le dépôt ne peut ni lire,
  ni modifier, ni injecter ; au pire bloquer ou servir une version ancienne, que la fusion par date ignore.
- Dépôt public refusé à l'activation. Nouvel appareil : « Ajouter cet appareil » → Depuis GitHub.

**Manuelle** : Exporter un fichier `.coffre` chiffré, puis « Importer et fusionner » sur l'autre appareil.

## Extension navigateur (remplissage automatique)

Chrome, Edge, Brave (Manifest V3) et Firefox ≥ 140. Une seule source, `extension/`. À la construction,
les modules crypto, coffre et synchro sont copiés depuis `public/src/`, et chaque navigateur reçoit son propre manifest.

- **Firefox** : `.xpi` signé par Mozilla (distribution personnelle, non listée) dans les releases GitHub,
  avec mises à jour automatiques. Lien : `releases/latest/download/coffre-firefox.xpi`.
- **Chrome / Edge / Brave** : Chrome Web Store en visibilité non répertoriée. En attendant, le `.zip`
  est publié sur le site et se charge en mode développeur.
- Publication : voir [docs/publication.md](docs/publication.md). Workflow *Extension navigateur* lancé à la main ;
  l'analyse Mozilla (`web-ext lint`) tourne à chaque push.

Sécurité (leçons des attaques par clickjacking sur les extensions, DEF CON 2025) :

- **aucune interface injectée dans les pages** : remplissage uniquement depuis le popup (ou Ctrl+Maj+L) ;
- **aucun accès permanent aux sites** : pas de content script ni de `<all_urls>`, seulement `activeTab` au clic ;
- **cadre principal uniquement** (jamais dans une iframe), origine revérifiée dans la page au moment du remplissage ;
- correspondance stricte (même hôte ou sous-domaine avec limite « . », jamais https → http, ports respectés) ;
- champs invisibles, minuscules ou transparents ignorés (pièges à identifiants) ;
- clé de coffre uniquement en `storage.session` (mémoire), verrouillage automatique et à la mise en veille.

Sur téléphone, iOS et Android réservent le remplissage aux applications natives : utilisez les boutons copier.
Politique de confidentialité : `public/confidentialite.html`.

```
npm run build:ext    # -> dist/chrome, dist/firefox, dist/coffre-chrome.zip, dist/coffre-firefox.zip
```

## Développement

```
npm test                               # 46 tests (noyau crypto, Argon2id, assistant, synchro, extension)
cd public && python3 -m http.server    # http://localhost:8000
```

Pour le téléphone, l'app doit être servie en HTTPS (contexte sécurisé requis par WebCrypto).
