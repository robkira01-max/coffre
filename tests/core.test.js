import { test } from 'node:test';
import assert from 'node:assert/strict';
import './setup.js';
import * as C from '../public/src/crypto.js';
import { Vault } from '../public/src/vault.js';
import { generatePassword, totpCode, parseTotp, pwnedCount } from '../public/src/tools.js';

const PW = 'correct horse battery staple';
const KDF = C.ARGON2_MIN; // paramètres minimaux autorisés : tests rapides

test('Secret Key : aller-retour et tolérance de saisie', () => {
  const sk = C.generateSecretKey();
  assert.match(sk, /^C1(-[0-9A-Z]{1,5}){11}$/);
  const bytes = C.parseSecretKey(sk);
  assert.equal(bytes.length, 32);
  assert.equal(C.formatSecretKey(bytes), sk);
  assert.deepEqual(C.parseSecretKey(sk.toLowerCase().replace(/-/g, ' ')), bytes);
  assert.throws(() => C.parseSecretKey('C1-ABCDE'));
});

test('création, sauvegarde, déverrouillage', async () => {
  const { vault, secretKey } = await Vault.create(PW, KDF);
  vault.upsert({ title: 'GitHub', username: 'moi', password: 's3cret!', url: 'https://github.com' });
  const file = await vault.serialize();
  const json = JSON.stringify(file);
  assert.ok(!json.includes('GitHub') && !json.includes('github.com') && !json.includes('moi'), 'aucune métadonnée en clair');
  const v2 = await Vault.unlock(JSON.parse(json), PW, secretKey);
  assert.equal(v2.list()[0].title, 'GitHub');
  assert.equal(v2.list()[0].password, 's3cret!');
});

test('mauvais mot de passe ou mauvaise Secret Key refusés', async () => {
  const { vault, secretKey } = await Vault.create(PW, KDF);
  const file = await vault.serialize();
  await assert.rejects(Vault.unlock(file, PW + 'x', secretKey), /incorrect/);
  await assert.rejects(Vault.unlock(file, PW, C.generateSecretKey()), /incorrect/);
});

test('anti-downgrade : itérations abaissées ou en-tête modifié refusés', async () => {
  const { vault, secretKey } = await Vault.create(PW, KDF);
  const file = await vault.serialize();
  const low = structuredClone(file); low.header.kdf.iterations = 1;
  await assert.rejects(Vault.unlock(low, PW, secretKey), /bornes/);
  const higher = structuredClone(file); higher.header.kdf.iterations = KDF.iterations + 1;
  await assert.rejects(Vault.unlock(higher, PW, secretKey), /incorrect/);
  const algo = structuredClone(file); algo.header.kdf.name = 'MD5';
  await assert.rejects(Vault.unlock(algo, PW, secretKey), /KDF/);
});

test('intégrité : suppression, échange et rejeu d\'entrées détectés', async () => {
  const { vault, secretKey } = await Vault.create(PW, KDF);
  vault.upsert({ title: 'A', password: '1' });
  vault.upsert({ title: 'B', password: '2' });
  const file = await vault.serialize();
  const removed = structuredClone(file); removed.entries.pop();
  await assert.rejects(Vault.unlock(removed, PW, secretKey), /Intégrité/);
  const swapped = structuredClone(file);
  [swapped.entries[0].ct, swapped.entries[1].ct] = [swapped.entries[1].ct, swapped.entries[0].ct];
  await assert.rejects(Vault.unlock(swapped, PW, secretKey), /Intégrité/);
  vault.upsert({ ...vault.list()[0], password: 'nouveau' });
  const newer = await vault.serialize();
  const replay = structuredClone(newer); replay.entries[0] = file.entries.find((e) => e.id === replay.entries[0].id);
  await assert.rejects(Vault.unlock(replay, PW, secretKey), /Intégrité/);
});

test('historique des mots de passe et suppression (tombstone)', async () => {
  const { vault } = await Vault.create(PW, KDF);
  const e = vault.upsert({ title: 'X', password: 'v1' });
  vault.upsert({ id: e.id, password: 'v2' });
  assert.equal(vault.get(e.id).history[0].password, 'v1');
  vault.remove(e.id);
  assert.equal(vault.get(e.id), null);
  assert.equal(vault.list().length, 0);
});

test('fusion multi-appareils : ajouts, modifications, suppressions', async () => {
  const { vault: laptop, secretKey } = await Vault.create(PW, KDF);
  const a = laptop.upsert({ title: 'A', password: '1' });
  const b = laptop.upsert({ title: 'B', password: '2' });
  const phone = await Vault.unlock(await laptop.serialize(), PW, secretKey);
  await new Promise((r) => setTimeout(r, 5));
  phone.upsert({ id: a.id, password: 'modifié-tel' });
  phone.remove(b.id);
  phone.upsert({ title: 'C', password: '3' });
  const stats = await laptop.merge(await phone.serialize(), PW);
  assert.deepEqual({ ...stats, remoteHash: undefined, changed: undefined, metaAdopted: undefined },
    { added: 1, updated: 1, deleted: 1, headerAdopted: false, headerRejected: false, remoteHash: undefined, changed: undefined, metaAdopted: undefined });
  assert.deepEqual(laptop.list().map((e) => e.title), ['A', 'C']);
  assert.equal(laptop.get(a.id).password, 'modifié-tel');
});

test('changement de mot de passe maître et propagation', async () => {
  const { vault: laptop, secretKey } = await Vault.create(PW, KDF);
  laptop.upsert({ title: 'A', password: '1' });
  const phone = await Vault.unlock(await laptop.serialize(), PW, secretKey);
  await assert.rejects(laptop.changePassword('faux', 'nouveau mot de passe long'), /incorrect/);
  await laptop.changePassword(PW, 'nouveau mot de passe long');
  const file = await laptop.serialize();
  await assert.rejects(Vault.unlock(file, PW, secretKey), /incorrect/);
  await Vault.unlock(file, 'nouveau mot de passe long', secretKey);
  await assert.rejects(phone.merge(file, PW), /incorrect/);
  const stats = await phone.merge(file, 'nouveau mot de passe long');
  assert.equal(stats.headerAdopted, true);
  assert.ok(await phone.verifyPassword('nouveau mot de passe long'));
});

test('fusion refusée pour un autre coffre', async () => {
  const { vault: v1 } = await Vault.create(PW, KDF);
  const { vault: v2 } = await Vault.create(PW, KDF);
  await assert.rejects(v1.merge(await v2.serialize(), PW), /autre coffre/);
});

test('verrouillage efface les secrets', async () => {
  const { vault } = await Vault.create(PW, KDF);
  vault.upsert({ title: 'A' });
  vault.lock();
  assert.equal(vault.entries.size, 0);
  await assert.rejects(vault.serialize());
});

test('générateur : longueur, classes, pas de caractères ambigus', () => {
  for (let i = 0; i < 200; i++) {
    const p = generatePassword({ length: 16, avoidAmbiguous: true });
    assert.equal(p.length, 16);
    assert.match(p, /[a-z]/); assert.match(p, /[A-Z]/); assert.match(p, /[0-9]/);
    assert.doesNotMatch(p, /[Il1O0o|]/);
  }
  assert.throws(() => generatePassword({ lower: false, upper: false, digits: false, symbols: false }));
});

test('TOTP : vecteurs RFC 6238', async () => {
  const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const uri = `otpauth://totp/test?secret=${secret}&digits=8`;
  assert.equal((await totpCode(uri, 59_000)).code, '94287082');
  assert.equal((await totpCode(uri, 1111111109_000)).code, '07081804');
  assert.equal((await totpCode(uri, 20000000000_000)).code, '65353130');
  assert.equal((await totpCode(secret, 59_000)).code, '287082');
  assert.throws(() => parseTotp('otpauth://hotp/x?secret=ABC'));
});

test('HIBP : seul le préfixe de 5 caractères est envoyé', async () => {
  // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
  let url;
  const fake = async (u) => { url = u; return { ok: true, text: async () => '1E4C9B93F3F0682250B6CF8331B7EE68FD8:42\r\nABC:0' }; };
  assert.equal(await pwnedCount('password', fake), 42);
  assert.equal(url, 'https://api.pwnedpasswords.com/range/5BAA6');
  assert.equal(await pwnedCount('autre-chose-unique', fake), 0);
});
