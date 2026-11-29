// Construit l'extension pour Chrome et Firefox à partir d'une seule source :
// extension/ + modules partagés de l'app (public/src) -> dist/{chrome,firefox}/ et dist/coffre-{chrome,firefox}.zip
import { cp, mkdir, rm, readFile, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';

const root = new URL('../', import.meta.url).pathname;
export const FIREFOX_ID = 'coffre@robkira01-max.github.io';
export const UPDATE_URL = 'https://robkira01-max.github.io/coffre/firefox-updates.json';

const pkg = JSON.parse(await readFile(`${root}package.json`, 'utf8'));
const base = JSON.parse(await readFile(`${root}extension/manifest.json`, 'utf8'));
base.version = pkg.version;

const manifests = {
  // Chrome : service worker ; aucune clé propre à Firefox (évite les avertissements du Web Store).
  chrome: (() => {
    const m = structuredClone(base);
    m.background = { service_worker: 'background.js' };
    delete m.browser_specific_settings;
    return m;
  })(),
  // Firefox : script d'arrière-plan, identifiant fixe, déclaration de données (obligatoire sur AMO depuis nov. 2025),
  // mises à jour automatiques depuis GitHub Pages (le .xpi doit rester signé par Mozilla avec le même identifiant).
  firefox: (() => {
    const m = structuredClone(base);
    m.background = { scripts: ['background.js'] };
    m.browser_specific_settings = {
      gecko: {
        id: FIREFOX_ID,
        strict_min_version: '140.0',
        update_url: UPDATE_URL,
        // Le coffre chiffré et le jeton GitHub sont envoyés à GitHub (le dépôt de l'utilisateur) : on le déclare.
        data_collection_permissions: { required: ['authenticationInfo'] },
      },
      // Firefox pour Android ne gère cette déclaration qu'à partir de la 142.
      gecko_android: { strict_min_version: '142.0' },
    };
    return m;
  })(),
};

await rm(`${root}dist`, { recursive: true, force: true });
for (const [target, manifest] of Object.entries(manifests)) {
  const out = `${root}dist/${target}`;
  await mkdir(`${out}/lib`, { recursive: true });
  await cp(`${root}extension`, out, { recursive: true });
  for (const f of ['crypto.js', 'vault.js', 'sync.js', 'tools.js']) await cp(`${root}public/src/${f}`, `${out}/lib/${f}`);
  await cp(`${root}public/vendor/argon2.umd.min.js`, `${out}/lib/argon2.umd.min.js`);
  await cp(`${root}public/vendor/hash-wasm.LICENSE`, `${out}/lib/hash-wasm.LICENSE`);
  await writeFile(`${out}/manifest.json`, JSON.stringify(manifest, null, 2) + '\n');
  execFileSync('zip', ['-qrX', `../coffre-${target}.zip`, '.'], { cwd: out });
}
console.log(`Extension ${pkg.version} -> dist/chrome, dist/firefox, dist/coffre-chrome.zip, dist/coffre-firefox.zip`);
