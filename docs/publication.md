# Publier l'extension Coffre (Firefox et Chrome)

Les deux paquets sont construits depuis la même source (`npm run build:ext`) :
`dist/coffre-firefox.zip` et `dist/coffre-chrome.zip`. À chaque push, le workflow
**Extension navigateur** lance les tests et l'analyse officielle de Mozilla (`web-ext lint`).
La publication ne part **que** sur action manuelle : *Actions → Extension navigateur → Run workflow*.

Les secrets ne passent jamais par le code ni par la conversation : saisissez-les vous-même avec
`gh secret set NOM` (la valeur est demandée de façon masquée) ou dans *Settings → Secrets and variables → Actions*.

---

## Firefox : signature Mozilla (gratuit, distribution personnelle)

Mode **non listé** : Mozilla signe le fichier (vérification automatique, quelques minutes), mais l'extension
n'apparaît pas sur addons.mozilla.org. Le `.xpi` signé est publié dans une release GitHub, et Firefox
se met ensuite à jour tout seul via `firefox-updates.json` (servi par GitHub Pages).

1. Créez un compte sur <https://addons.mozilla.org> (compte Mozilla, gratuit) et acceptez l'accord développeur.
2. Générez les clés d'API : <https://addons.mozilla.org/developers/addon/api/key/>
   → « Émetteur JWT » (`user:12345:67`) et « Secret JWT ».
3. Enregistrez-les dans le dépôt :
   ```
   gh secret set AMO_JWT_ISSUER --repo robkira01-max/coffre
   gh secret set AMO_JWT_SECRET --repo robkira01-max/coffre
   ```
4. Lancez *Run workflow* avec `publier = firefox`.
5. Installez : <https://github.com/robkira01-max/coffre/releases/latest/download/coffre-firefox.xpi>
   (Firefox propose l'installation ; sinon `about:addons` → ⚙ → *Installer depuis un fichier*).

Pour chaque nouvelle version : augmenter `version` dans `package.json`, pousser, relancer le workflow.
Mozilla refuse de signer deux fois le même numéro de version.

Points déjà réglés dans le manifest Firefox :
- identifiant fixe `coffre@robkira01-max.github.io` (ne plus jamais le changer après la première signature) ;
- `data_collection_permissions` : `authenticationInfo` (obligatoire depuis novembre 2025 : le coffre chiffré
  et le jeton partent vers GitHub, on le déclare honnêtement ; Firefox l'affiche à l'installation) ;
- Firefox 140 minimum (requis par cette déclaration) ;
- `update_url` pour les mises à jour automatiques.

---

## Chrome, Edge, Brave : Chrome Web Store (5 $ une fois)

Hors Web Store, Chrome n'accepte qu'une extension « non empaquetée » en mode développeur.
Elle reste installée après redémarrage, mais elle ne se met pas à jour seule. Le Web Store en
visibilité **Non répertoriée** donne une installation normale avec mises à jour automatiques,
et l'extension reste invisible dans les recherches. Edge et Brave installent aussi depuis le Chrome Web Store.

### Première publication (manuelle)

1. Inscription : <https://chrome.google.com/webstore/devconsole> (frais unique de 5 $, validation de l'identité).
2. *Nouvel élément* → envoyez `dist/coffre-chrome.zip` (ou l'artefact `paquets-extension` d'un run du workflow).
3. Fiche (textes ci-dessous) ; images dans `store/` : icône 128, capture 1280×800, petite tuile 440×280.
4. *Confidentialité* : objectif unique, justification des permissions (ci-dessous), URL de la politique :
   <https://robkira01-max.github.io/coffre/confidentialite.html>.
   Données : cocher « Informations d'authentification », puis certifier qu'elles ne sont ni vendues
   ni utilisées à d'autres fins que la fonction de l'extension.
5. *Instructions de test* : sans elles, l'examinateur ne peut pas ouvrir de coffre et risque de refuser l'extension.
   Un coffre de démonstration (données fictives) est prêt dans le dépôt **privé** `robkira01-max/coffre-demo`.
   - Créez un jeton à granularité fine dédié : <https://github.com/settings/personal-access-tokens/new>
     → nom « Examen Chrome Web Store », expiration 90 jours, *Only select repositories* → **coffre-demo**,
     *Contents* → **Read and write**. Il ne donne accès qu'aux données fictives.
   - Mot de passe maître et Secret Key de démo : fichier local `store/examinateurs.local.txt` (ignoré par git).
   - Collez le texte ci-dessous dans *Instructions de test* en remplaçant les trois valeurs entre chevrons.
   - Après l'approbation, vous pouvez révoquer ce jeton.
6. *Distribution* → Visibilité **Non répertoriée** → *Envoyer pour examen* (de quelques heures à quelques jours).

#### Texte pour « Instructions de test » (en anglais pour l'examinateur)

```
Coffre is a personal, end-to-end encrypted password manager. The extension joins an existing
encrypted vault through the user's own private GitHub repository. A demo vault with fictitious
data is provided for review.

1. Click the Coffre toolbar icon. On "Connecter Coffre" enter:
   - Dépôt GitHub privé:  robkira01-max/coffre-demo
   - Jeton GitHub:        <TOKEN>
   - Secret Key:          <SECRET KEY>
   - Mot de passe maître: <MASTER PASSWORD>
   then click "Connecter" (key derivation takes about one second).
2. Open https://robkira01-max.github.io/coffre/demo-connexion.html (a fictitious login form
   that sends nothing anywhere).
3. Click the Coffre icon (or press Ctrl+Shift+L): the entry "Page de démonstration Coffre" is
   listed for this site. Click "Remplir": the e-mail and password fields are filled. The 2FA code
   is copied to the clipboard. Submitting the form only displays a local confirmation.
4. Other features: search box, copy buttons, lock button (padlock), settings (auto-lock delay).

Permissions: activeTab + scripting are used only when the user clicks "Remplir" (no content
scripts, no host access besides api.github.com for the encrypted sync). No remote code.
Privacy policy: https://robkira01-max.github.io/coffre/confidentialite.html
```

### Versions suivantes (automatiques par le workflow, API Chrome Web Store v2)

1. Google Cloud Console : créer un projet, activer *Chrome Web Store API*, écran de consentement OAuth
   (type externe, vous en utilisateur test), puis un ID client OAuth de type *Application de bureau*.
2. Obtenir un jeton d'actualisation (portée `https://www.googleapis.com/auth/chromewebstore`), par exemple
   avec OAuth Playground (*Use your own OAuth credentials*).
3. Secrets :
   ```
   gh secret set CWS_CLIENT_ID      --repo robkira01-max/coffre
   gh secret set CWS_CLIENT_SECRET  --repo robkira01-max/coffre
   gh secret set CWS_REFRESH_TOKEN  --repo robkira01-max/coffre
   gh secret set CWS_PUBLISHER_ID   --repo robkira01-max/coffre   # tableau de bord → Compte
   gh secret set CWS_EXTENSION_ID   --repo robkira01-max/coffre   # identifiant de 32 lettres de l'élément
   ```
4. *Run workflow* avec `publier = chrome` (ou `les-deux`).

### Textes de la fiche

**Nom** : Coffre

**Résumé (132 caractères max.)** :
Remplissage automatique pour Coffre, gestionnaire de mots de passe personnel chiffré de bout en bout (Argon2id, AES-256).

**Description** :
> Coffre remplit vos identifiants en un clic sur la page ouverte, à partir de votre coffre Coffre personnel.
>
> • Chiffrement de bout en bout sur votre appareil : AES-256-GCM, clé dérivée par Argon2id de votre mot de passe maître et d'une Secret Key de 256 bits.
> • Aucun serveur Coffre, aucun compte, aucune statistique. Synchronisation facultative via un dépôt GitHub privé qui vous appartient (le fichier y est déjà chiffré).
> • Remplissage uniquement quand vous le demandez (clic ou Ctrl+Maj+L) : aucune interface n'est ajoutée dans les pages et l'extension ne lit pas votre navigation.
> • Correspondance stricte des domaines (les sites sosies sont refusés), cadre principal seulement, champs piégés ignorés.
> • Codes 2FA (TOTP) copiés automatiquement après le remplissage.
> • Verrouillage automatique, et immédiat quand l'ordinateur se verrouille.
>
> Nécessite l'application web Coffre : https://robkira01-max.github.io/coffre/
> Code source : https://github.com/robkira01-max/coffre

**Catégorie** : Outils · **Langue** : français

**Objectif unique** :
Remplir les identifiants enregistrés dans le coffre chiffré de l'utilisateur sur la page ouverte, à sa demande.

**Justification des permissions** :

| Permission | Justification |
|---|---|
| `activeTab` | Accéder à l'onglet actif seulement quand l'utilisateur clique sur « Remplir », pour connaître le site et y remplir l'identifiant. |
| `scripting` | Injecter, à ce moment-là uniquement, la fonction qui remplit les champs identifiant et mot de passe de la page. |
| `storage` | Conserver le coffre chiffré sur l'appareil et, en mémoire de session seulement, la clé du coffre déverrouillé. |
| `alarms` | Verrouiller automatiquement le coffre après la durée d'inactivité choisie. |
| `idle` | Verrouiller immédiatement le coffre quand l'ordinateur se verrouille. |
| Hôte `https://api.github.com/*` | Synchroniser le coffre chiffré avec le dépôt GitHub privé de l'utilisateur. |
| Code distant | Aucun : tout le code est dans le paquet. |
