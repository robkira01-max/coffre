import './setup.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../public/src/crypto.js';
import { Vault } from '../public/src/vault.js';
import { GitHubStore, Syncer, SyncError, validateConfig } from '../public/src/sync.js';

const PW = 'correct horse battery staple';
const KDF = C.ARGON2_MIN;
const TOKEN = 'github_pat_' + 'A1b2'.repeat(20);
const CFG = { repo: 'moi/coffre-data', token: TOKEN };

// Faux GitHub fidèle aux points qui comptent : auth, dépôt privé, sha (verrou optimiste), ETag/304, 409.
function fakeGitHub({ isPrivate = true } = {}) {
  const s = { content: null, sha: null, n: 0, puts: 0, gets304: 0, beforePut: null, offline: false };
  const resp = (status, json = {}, headers = {}) => ({ status, ok: status >= 200 && status < 300, json: async () => json,
    headers: { get: (k) => headers[k.toLowerCase()] ?? null } });
  s.fetch = async (url, opts) => {
    if (s.offline) throw new TypeError('Failed to fetch');
    if (opts.headers.Authorization !== `Bearer ${TOKEN}`) return resp(401);
    const path = new URL(url).pathname;
    if (path === '/repos/moi/coffre-data') return resp(200, { private: isPrivate, permissions: { push: true } });
    if (path !== '/repos/moi/coffre-data/contents/vault.coffre') return resp(404);
    if (opts.method === 'GET') {
      if (!s.content) return resp(404);
      const etag = `"${s.sha}"`;
      if (opts.headers['If-None-Match'] === etag) { s.gets304++; return resp(304); }
      return resp(200, { content: s.content.replace(/(.{60})/g, '$1\n'), sha: s.sha, size: s.content.length }, { etag });
    }
    if (opts.method === 'PUT') {
      if (s.beforePut) { const f = s.beforePut; s.beforePut = null; await f(); }
      const body = JSON.parse(opts.body);
      if ((body.sha || null) !== s.sha) return resp(409);
      s.content = body.content; s.sha = `sha${++s.n}`; s.puts++;
      return resp(200, { content: { sha: s.sha } });
    }
    return resp(405);
  };
  s.file = () => JSON.parse(Buffer.from(s.content, 'base64').toString('utf8'));
  s.setFile = (f) => { s.content = Buffer.from(JSON.stringify(f)).toString('base64'); s.sha = `sha${++s.n}`; };
  return s;
}

async function device(gh, vault) {
  const saves = [];
  const syncer = new Syncer(vault, new GitHubStore(CFG, gh.fetch), { save: async () => saves.push(1) });
  return { vault, syncer, saves };
}

async function twoDevices() {
  const gh = fakeGitHub();
  const { vault, secretKey } = await Vault.create(PW, KDF);
  const laptop = await device(gh, vault);
  await laptop.syncer.sync();
  const phone = await device(gh, await Vault.unlock(gh.file(), PW, secretKey));
  return { gh, laptop, phone, secretKey };
}

test('configuration : dépôt et jeton validés, dépôt public refusé', async () => {
  assert.throws(() => validateConfig({ repo: 'pas un depot', token: TOKEN }), /Dépôt invalide/);
  assert.throws(() => validateConfig({ repo: 'moi/x', token: 'motdepasse' }), /Jeton/);
  await new GitHubStore(CFG, fakeGitHub().fetch).checkRepo();
  await assert.rejects(new GitHubStore(CFG, fakeGitHub({ isPrivate: false }).fetch).checkRepo(), /PUBLIC/);
  await assert.rejects(new GitHubStore({ ...CFG, token: 'github_pat_' + 'Z'.repeat(40) }, fakeGitHub().fetch).checkRepo(), /refusé/);
});

test('premier envoi puis ajout sur le téléphone visible sur le laptop', async () => {
  const { gh, laptop, phone } = await twoDevices();
  assert.equal(gh.puts, 1);
  phone.vault.upsert({ title: 'Banque', password: 'p1' });
  assert.deepEqual(await phone.syncer.sync().then((r) => r.pushed), true);
  const r = await laptop.syncer.sync();
  assert.equal(r.merged.added, 1);
  assert.equal(laptop.vault.list()[0].title, 'Banque');
  assert.equal(gh.puts, 2, 'le laptop n\'a rien à renvoyer');
});

test('aucun commit inutile : 304 quand rien n\'a changé', async () => {
  const { gh, laptop } = await twoDevices();
  const before = gh.puts;
  await laptop.syncer.sync();
  await laptop.syncer.sync();
  assert.equal(gh.puts, before);
  assert.ok(gh.gets304 >= 1);
  laptop.vault.upsert({ title: 'X' });
  await laptop.syncer.sync();
  assert.equal(gh.puts, before + 1);
});

test('modifications simultanées sur deux appareils : les deux convergent', async () => {
  const { laptop, phone } = await twoDevices();
  laptop.vault.upsert({ title: 'Mail', password: 'a' });
  phone.vault.upsert({ title: 'Forum', password: 'b' });
  await laptop.syncer.sync();
  await phone.syncer.sync();
  await laptop.syncer.sync();
  const titles = (v) => v.list().map((e) => e.title).join();
  assert.equal(titles(laptop.vault), 'Forum,Mail');
  assert.equal(titles(phone.vault), 'Forum,Mail');
});

test('conflit (écriture concurrente pendant la synchro) : relecture, fusion, réessai', async () => {
  const { gh, laptop, phone } = await twoDevices();
  laptop.vault.upsert({ title: 'Laptop', password: 'l' });
  const laptopFile = await laptop.vault.serialize();
  phone.vault.upsert({ title: 'Phone', password: 'p' });
  gh.beforePut = async () => gh.setFile(laptopFile); // le laptop écrit juste avant le téléphone
  const r = await phone.syncer.sync();
  assert.equal(r.pushed, true);
  assert.deepEqual(phone.vault.list().map((e) => e.title), ['Laptop', 'Phone']);
  await laptop.syncer.sync();
  assert.deepEqual(laptop.vault.list().map((e) => e.title), ['Laptop', 'Phone']);
});

test('stockage compromis : contenu modifié rejeté, coffre local intact', async () => {
  const { gh, laptop, phone } = await twoDevices();
  laptop.vault.upsert({ title: 'Banque', password: 'secret' });
  await laptop.syncer.sync();
  const f = gh.file();
  f.entries[0].ct = f.entries[0].ct.slice(0, -4) + 'AAA=';
  gh.setFile(f);
  await assert.rejects(phone.syncer.sync(), /Intégrité|Déchiffrement/);
  assert.equal(phone.vault.list().length, 0);
});

test('stockage compromis : en-tête d\'un autre coffre ou fichier forgé rejetés', async () => {
  const { gh, phone } = await twoDevices();
  const { vault: other } = await Vault.create(PW, KDF);
  gh.setFile(await other.serialize());
  await assert.rejects(phone.syncer.sync(), /autre coffre/);
  const forged = await other.serialize();
  forged.header = { ...forged.header, vaultId: phone.vault.vaultId };
  gh.setFile(forged);
  await assert.rejects(phone.syncer.sync(), /Manifeste|en-tête/);
});

test('greffe d\'en-tête (ancien mot de passe) détectée', async () => {
  const { gh, laptop, phone } = await twoDevices();
  const oldFile = gh.file();
  await laptop.vault.changePassword(PW, 'un nouveau mot de passe tout neuf');
  await laptop.syncer.sync();
  const f = gh.file();
  f.header = oldFile.header; f.wrappedKey = oldFile.wrappedKey; // remet l'ancien mot de passe
  gh.setFile(f);
  await assert.rejects(phone.syncer.sync(), /en-tête remplacé/);
});

test('réglages chiffrés synchronisés : le jeton voyage chiffré, jamais en clair', async () => {
  const { gh, laptop, phone } = await twoDevices();
  laptop.vault.setMeta('sync', CFG);
  await laptop.syncer.sync();
  assert.ok(!Buffer.from(gh.content, 'base64').toString().includes(TOKEN));
  const r = await phone.syncer.sync();
  assert.equal(r.merged.metaAdopted, true);
  assert.deepEqual(phone.vault.getMeta('sync'), CFG);
});

test('changement de mot de passe propagé par la synchro', async () => {
  const { gh, laptop, phone, secretKey } = await twoDevices();
  await laptop.vault.changePassword(PW, 'un nouveau mot de passe tout neuf');
  await laptop.syncer.sync();
  const r = await phone.syncer.sync();
  assert.equal(r.merged.headerAdopted, true);
  assert.ok(await phone.vault.verifyPassword('un nouveau mot de passe tout neuf'));
  await Vault.unlock(gh.file(), 'un nouveau mot de passe tout neuf', secretKey);
});

test('hors ligne : erreur explicite, aucune perte', async () => {
  const { gh, phone } = await twoDevices();
  phone.vault.upsert({ title: 'Hors ligne' });
  gh.offline = true;
  await assert.rejects(phone.syncer.sync(), (e) => e instanceof SyncError && e.kind === 'offline');
  gh.offline = false;
  assert.equal((await phone.syncer.sync()).pushed, true);
  assert.ok(gh.file().entries.length === 1);
});

test('synchros concurrentes sur le même appareil regroupées', async () => {
  const { gh, laptop } = await twoDevices();
  laptop.vault.upsert({ title: 'A' });
  const before = gh.puts;
  await Promise.all([laptop.syncer.sync(), laptop.syncer.sync(), laptop.syncer.sync()]);
  assert.equal(gh.puts, before + 1);
});
