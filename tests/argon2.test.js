import './setup.js';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import * as C from '../public/src/crypto.js';
import { Vault } from '../public/src/vault.js';

const PW = 'correct horse battery staple';
const PBKDF2_KDF = { name: C.PBKDF2, iterations: C.PBKDF2_MIN_ITERATIONS };

test('fichier intégré : empreinte SHA-256 identique à VENDOR.md', async () => {
  const bytes = await readFile(new URL('../public/vendor/argon2.umd.min.js', import.meta.url));
  const doc = await readFile(new URL('../public/vendor/VENDOR.md', import.meta.url), 'utf8');
  const sha = createHash('sha256').update(bytes).digest('hex');
  assert.equal(sha, 'acfe11b015852f593aaddc51116f71dc7850e4551e6b34d42c1f88cf39635f03');
  assert.ok(doc.includes(sha));
});

test('Argon2id : identique aux implémentations de référence (argon2-cffi, cryptography/RFC 9106)', async () => {
  // Vecteurs calculés par deux implémentations indépendantes ; « cryptography » vérifiée sur RFC 9106 §5.3.
  const vectors = [
    { password: new Uint8Array(32).fill(1), salt: new Uint8Array(16).fill(2), secret: new Uint8Array(8).fill(3),
      iterations: 3, memorySize: 32, parallelism: 4, tag: '0034de3c8a75efc1148100eaf5ba9b1ce6d50ba5cdf6ae4018c54a4fc03ac10d' },
    { password: new TextEncoder().encode('correct horse battery staple'), salt: new TextEncoder().encode('0123456789abcdef'),
      iterations: 2, memorySize: 19456, parallelism: 1, tag: '832e52b959b967b570ee4781f6c7bda7ced019ca266ac781fd2d94d4e853b0cd' },
    { password: new TextEncoder().encode('Mot de passe é 🔐'), salt: new TextEncoder().encode('S'.repeat(16)),
      iterations: 3, memorySize: 65536, parallelism: 4, tag: 'a1b720f3aa2fa77e04f8131d008133f03bac2f947ffd1cde854c9119f3490a50' },
  ];
  for (const { tag, ...opts } of vectors) {
    const out = await globalThis.hashwasm.argon2id({ ...opts, hashLength: 32, outputType: 'hex' });
    assert.equal(out, tag);
  }
});

test('nouveau coffre : Argon2id 64 Mio / t=3 / p=4 par défaut (RFC 9106)', async () => {
  assert.deepEqual({ ...C.DEFAULT_KDF }, { name: 'Argon2id', memoryKiB: 65536, iterations: 3, parallelism: 4 });
  const { vault, secretKey } = await Vault.create(PW);
  assert.deepEqual(vault.header.kdf, { ...C.DEFAULT_KDF });
  const v2 = await Vault.unlock(await vault.serialize(), PW, secretKey);
  assert.equal(v2.needsKdfUpgrade, false);
});

test('bornes Argon2id : plancher, plafond anti-blocage, champs inattendus refusés', () => {
  assert.throws(() => C.checkKdf({ ...C.ARGON2_MIN, memoryKiB: 8192 }), /bornes/);
  assert.throws(() => C.checkKdf({ ...C.ARGON2_MIN, iterations: 1 }), /bornes/);
  assert.throws(() => C.checkKdf({ ...C.ARGON2_MIN, memoryKiB: 4_194_304 }), /bornes/);
  assert.throws(() => C.checkKdf({ ...C.ARGON2_MIN, parallelism: 64 }), /bornes/);
  assert.throws(() => C.checkKdf({ ...C.ARGON2_MIN, version: 16 }), /invalides/);
  assert.throws(() => C.checkKdf({ name: C.PBKDF2, iterations: 1000 }), /plancher/);
  C.checkKdf(C.ARGON2_MIN); C.checkKdf(C.DEFAULT_KDF); C.checkKdf(PBKDF2_KDF);
});

test('migration PBKDF2 -> Argon2id : entrées conservées, ancien en-tête invalidé', async () => {
  const { vault, secretKey } = await Vault.create(PW, PBKDF2_KDF);
  vault.upsert({ title: 'Banque', password: 'x' });
  assert.equal(vault.needsKdfUpgrade, true);
  await assert.rejects(vault.upgradeKdf('faux', C.ARGON2_MIN), /incorrect/);
  await vault.upgradeKdf(PW, C.ARGON2_MIN);
  assert.equal(vault.header.kdf.name, 'Argon2id');
  assert.equal(vault.needsKdfUpgrade, false);
  const v2 = await Vault.unlock(await vault.serialize(), PW, secretKey);
  assert.equal(v2.list()[0].title, 'Banque');
  await assert.rejects(vault.upgradeKdf(PW, PBKDF2_KDF), /plus faible/);
});

test('changer le mot de passe d\'un coffre PBKDF2 le passe en Argon2id', async () => {
  const { vault } = await Vault.create(PW, PBKDF2_KDF);
  await vault.changePassword(PW, 'un tout nouveau mot de passe');
  assert.deepEqual(vault.header.kdf, { ...C.DEFAULT_KDF });
});

test('fusion : la migration se propage, un en-tête plus faible est refusé (anti-downgrade)', async () => {
  const { vault: laptop, secretKey } = await Vault.create(PW, PBKDF2_KDF);
  const phone = await Vault.unlock(await laptop.serialize(), PW, secretKey);
  const oldTablet = await Vault.unlock(await laptop.serialize(), PW, secretKey);
  await laptop.upgradeKdf(PW, C.ARGON2_MIN);
  const r1 = await phone.merge(await laptop.serialize(), PW);
  assert.equal(r1.headerAdopted, true);
  assert.equal(phone.header.kdf.name, 'Argon2id');
  // Une tablette restée en PBKDF2 produit un en-tête PLUS RÉCENT mais plus faible : il ne doit pas être adopté.
  await oldTablet.upgradeKdf(PW, { name: C.PBKDF2, iterations: 700_000 });
  const r2 = await phone.merge(await oldTablet.serialize(), PW);
  assert.equal(r2.headerAdopted, false);
  assert.equal(r2.headerRejected, true);
  assert.equal(phone.header.kdf.name, 'Argon2id');
});
