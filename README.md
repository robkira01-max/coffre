# Coffre

Gestionnaire de mots de passe personnel, installable (PWA) sur téléphone et ordinateur.
Chiffré sur l'appareil, aucun serveur, aucune dépendance externe.

## Sécurité

| Couche | Choix |
|---|---|
| Facteurs | Mot de passe maître + **Secret Key 256 bits** générée sur l'appareil (2SKD, modèle 1Password) |
| KDF | PBKDF2-SHA256, 1 000 000 itérations (plancher 600 000 imposé), combiné par XOR avec HKDF(Secret Key), puis HKDF |
| Chiffrement | AES-256-GCM (WebCrypto natif), une boîte par entrée, AAD = coffre + id d'entrée |
| Métadonnées | Tout est chiffré : titres, URLs, identifiants, notes, TOTP |
| Anti-downgrade | Paramètres KDF et version authentifiés (AAD de la clé de coffre), plancher refusé |
| Intégrité | Manifeste chiffré : empreinte de chaque entrée → suppression, échange, rejeu détectés |
| Récupération | Aucun séquestre de clé (leçon ETH Zurich 2026) : Kit d'urgence papier |
| Web | CSP stricte (aucun script inline, réseau limité à HIBP), aucun `innerHTML` |
| Session | Verrouillage auto (inactivité + arrière-plan > 60 s), presse-papier vidé après 20 s |

Limites connues : JavaScript ne garantit pas l'effacement mémoire des chaînes ; la Secret Key est
stockée sur chaque appareil de confiance (comme 1Password) ; Argon2id n'est pas dans WebCrypto.

## Assistant sécurité

Analyse 100 % locale (moteur à règles, pas de modèle d'IA : il ne peut pas être manipulé par une note piégée) :
fuites (HIBP, à la demande), réutilisation, mots de passe courants ou prévisibles (leet, suites, années,
nom du site), ancienneté > 1 an, 2FA disponible mais absente, http. Score sur 100, problèmes triés par gravité.

Changement guidé en 2 étapes : le nouveau mot de passe est enregistré chiffré « en attente » **avant**
d'aller sur le site, puis confirmé ou annulé. L'ancien reste dans l'historique.

## Synchronisation

Réglages → Exporter (fichier `.coffre` chiffré) → transfert par n'importe quel moyen →
autre appareil : Importer et fusionner (la modification la plus récente gagne, par entrée).

## Développement

```
npm test                               # 19 tests (noyau crypto + assistant)
cd public && python3 -m http.server    # http://localhost:8000
```

Pour le téléphone, l'app doit être servie en HTTPS (contexte sécurisé requis par WebCrypto).
