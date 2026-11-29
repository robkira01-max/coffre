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

## Synchronisation

Réglages → Exporter (fichier `.coffre` chiffré) → transfert par n'importe quel moyen →
autre appareil : Importer et fusionner (la modification la plus récente gagne, par entrée).

## Développement

```
npm test                               # 13 tests du noyau crypto
cd public && python3 -m http.server    # http://localhost:8000
```

Pour le téléphone, l'app doit être servie en HTTPS (contexte sécurisé requis par WebCrypto).
