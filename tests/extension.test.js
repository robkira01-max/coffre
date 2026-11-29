import './setup.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, access } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import * as C from '../public/src/crypto.js';
import { Vault } from '../public/src/vault.js';
import { matchEntry, matchesFor, fillablePage, pageOrigin } from '../extension/match.js';

test('correspondance : hôte exact, www, sous-domaine', () => {
  assert.equal(matchEntry('https://github.com', 'https://github.com/login'), 'exact');
  assert.equal(matchEntry('github.com', 'https://www.github.com/login'), 'exact');
  assert.equal(matchEntry('https://www.github.com', 'https://github.com/'), 'exact');
  assert.equal(matchEntry('github.com', 'https://gist.github.com/'), 'subdomain');
  assert.equal(matchEntry('GitHub.com', 'https://GITHUB.COM./x'), 'exact');
});

test('correspondance : sosies et pièges refusés', () => {
  for (const page of ['https://evilgithub.com/', 'https://github.com.evil.net/', 'https://github.co/', 'https://githu.b.com/',
    'https://xn--gthub-cta.com/', 'https://github.com@evil.net/']) {
    assert.equal(matchEntry('https://github.com', page), null, page);
  }
  assert.equal(matchEntry('https://com', 'https://github.com'), null, 'pas de correspondance sur un TLD nu');
  assert.equal(matchEntry('', 'https://github.com'), null);
  assert.equal(matchEntry('javascript:alert(1)', 'https://github.com'), null);
});

test('correspondance : jamais de https vers http, ports respectés', () => {
  assert.equal(matchEntry('https://banque.fr', 'http://banque.fr/login'), null);
  assert.equal(matchEntry('banque.fr', 'http://banque.fr/login'), null);
  assert.equal(matchEntry('http://192.168.1.1', 'http://192.168.1.1/'), 'exact');
  assert.equal(matchEntry('https://nas.local:5001', 'https://nas.local:5001/'), 'exact');
  assert.equal(matchEntry('https://nas.local:5001', 'https://nas.local:8443/'), null);
});

test('pages compatibles et origine', () => {
  assert.equal(fillablePage('chrome://settings'), false);
  assert.equal(fillablePage('about:blank'), false);
  assert.equal(fillablePage('file:///etc/passwd'), false);
  assert.equal(fillablePage('https://github.com/login'), true);
  assert.equal(pageOrigin('https://github.com/login?x=1'), 'https://github.com');
});

test('tri des correspondances : exact avant sous-domaine', () => {
  const list = matchesFor([
    { title: 'B', url: 'github.com' }, { title: 'A', url: 'gist.github.com' }, { title: 'Z', url: 'gitlab.com' },
  ], 'https://gist.github.com/');
  assert.deepEqual(list.map((e) => e.title), ['A', 'B']);
});

test('reprise de session : clé de session, contenu vérifié, mauvaise clé refusée', async () => {
  const { vault, secretKey } = await Vault.create('phrase de test assez longue', C.ARGON2_MIN);
  vault.upsert({ title: 'GitHub', password: 'x', url: 'github.com' });
  const file = await vault.serialize();
  const key = vault.sessionKey();
  const v2 = await Vault.resume(file, key, secretKey);
  assert.equal(v2.list()[0].title, 'GitHub');
  await assert.rejects(Vault.resume(file, C.randomBytes(32), secretKey), /Manifeste/);
  await assert.rejects(Vault.resume(file, new Uint8Array(16), secretKey), /session invalide/);
  key.fill(0);
  assert.equal(v2.list().length, 1, 'la copie de clé est indépendante');
});

test('paquets Chrome et Firefox : modules identiques à l\'app, permissions minimales', async () => {
  execFileSync('node', ['scripts/build-extension.mjs'], { cwd: new URL('../', import.meta.url).pathname });
  const pkg = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  for (const target of ['chrome', 'firefox']) {
    const dist = new URL(`../dist/${target}/`, import.meta.url);
    for (const f of ['crypto.js', 'vault.js', 'sync.js', 'tools.js']) {
      assert.equal(await readFile(new URL(`lib/${f}`, dist), 'utf8'), await readFile(new URL(`../public/src/${f}`, import.meta.url), 'utf8'), `${target} ${f}`);
    }
    await access(new URL('lib/argon2.umd.min.js', dist));
    await access(new URL(`../dist/coffre-${target}.zip`, import.meta.url));
    const m = JSON.parse(await readFile(new URL('manifest.json', dist), 'utf8'));
    assert.equal(m.manifest_version, 3);
    assert.equal(m.version, pkg.version, 'version du manifest = version du package');
    assert.deepEqual([...m.permissions].sort(), ['activeTab', 'alarms', 'idle', 'scripting', 'storage']);
    assert.deepEqual(m.host_permissions, ['https://api.github.com/*'], 'aucun accès à tous les sites');
    assert.equal(m.content_scripts, undefined, 'aucun script injecté en permanence dans les pages');
    assert.match(m.content_security_policy.extension_pages, /script-src 'self' 'wasm-unsafe-eval'/);
    if (target === 'chrome') {
      assert.deepEqual(m.background, { service_worker: 'background.js' });
      assert.equal(m.browser_specific_settings, undefined);
    } else {
      assert.deepEqual(m.background, { scripts: ['background.js'] });
      const g = m.browser_specific_settings.gecko;
      assert.equal(g.id, 'coffre@robkira01-max.github.io');
      assert.equal(g.strict_min_version, '140.0', 'data_collection_permissions exige Firefox 140');
      assert.deepEqual(g.data_collection_permissions, { required: ['authenticationInfo'] });
      assert.equal(m.browser_specific_settings.gecko_android.strict_min_version, '142.0');
      assert.equal(g.update_url, 'https://robkira01-max.github.io/coffre/firefox-updates.json');
    }
  }
});

test('manifeste de mises à jour Firefox : seulement les releases ext-v* signées, triées', async () => {
  const { buildUpdates } = await import('../scripts/firefox-updates.mjs');
  const xpi = (v, digest) => ({ name: 'coffre-firefox.xpi', browser_download_url: `https://github.com/robkira01-max/coffre/releases/download/ext-v${v}/coffre-firefox.xpi`, digest });
  const out = buildUpdates([
    { tag_name: 'ext-v1.10.0', assets: [xpi('1.10.0', 'sha256:' + 'a'.repeat(64))] },
    { tag_name: 'ext-v1.4.1', assets: [xpi('1.4.1')] },
    { tag_name: 'ext-v1.5.0', draft: true, assets: [xpi('1.5.0')] },
    { tag_name: 'v2.0.0', assets: [xpi('2.0.0')] },
    { tag_name: 'ext-v1.6.0', assets: [] },
    { tag_name: 'ext-v1.7.0', assets: [{ name: 'coffre-firefox.xpi', browser_download_url: 'https://evil.example/x.xpi' }] },
  ]);
  const u = out.addons['coffre@robkira01-max.github.io'].updates;
  assert.deepEqual(u.map((x) => x.version), ['1.4.1', '1.10.0']);
  assert.equal(u[1].update_hash, 'sha256:' + 'a'.repeat(64));
  assert.equal(u[0].update_hash, undefined);
});
