// Construit l'extension : extension/ + modules partagés de l'app (une seule source) -> dist/coffre-extension(.zip)
import { cp, mkdir, rm, readFile, writeFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';

const root = new URL('../', import.meta.url).pathname;
const out = `${root}dist/coffre-extension`;
await rm(`${root}dist`, { recursive: true, force: true });
await mkdir(`${out}/lib`, { recursive: true });
await cp(`${root}extension`, out, { recursive: true });
for (const f of ['crypto.js', 'vault.js', 'sync.js', 'tools.js']) await cp(`${root}public/src/${f}`, `${out}/lib/${f}`);
await cp(`${root}public/vendor/argon2.umd.min.js`, `${out}/lib/argon2.umd.min.js`);
await cp(`${root}public/vendor/hash-wasm.LICENSE`, `${out}/lib/hash-wasm.LICENSE`);
// Version de l'extension = version du package
const pkg = JSON.parse(await readFile(`${root}package.json`, 'utf8'));
const manifest = JSON.parse(await readFile(`${out}/manifest.json`, 'utf8'));
manifest.version = pkg.version;
await writeFile(`${out}/manifest.json`, JSON.stringify(manifest, null, 2) + '\n');
execFileSync('zip', ['-qrX', '../coffre-extension.zip', '.'], { cwd: out });
console.log(`Extension ${pkg.version} -> dist/coffre-extension/ et dist/coffre-extension.zip`);
