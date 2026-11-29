import { test } from 'node:test';
import assert from 'node:assert/strict';
import { analyzeStrength, audit } from '../public/src/assistant.js';
import { Vault } from '../public/src/vault.js';
import { generatePassword } from '../public/src/tools.js';
import './setup.js';
import * as C from '../public/src/crypto.js';

const NOW = Date.UTC(2026, 10, 29);
const entry = (o) => ({ id: o.id || Math.random().toString(36).slice(2), title: '', username: '', password: '', url: '', notes: '',
  totp: '', pendingPassword: '', history: [], createdAt: NOW, updatedAt: NOW, deleted: false, ...o });

test('robustesse : mots de passe courants et variantes leet', () => {
  for (const p of ['azerty', 'Password1', 'P@ssw0rd!', 'motdepasse2024', 'Soleil123', '123456789']) {
    assert.ok(analyzeStrength(p).bits < 45, p);
  }
});

test('robustesse : schémas prévisibles pénalisés', () => {
  assert.ok(analyzeStrength('Github2024!', ['GitHub']).bits < 45);
  assert.match(analyzeStrength('abcdefgh1234').reasons.join(), /suite/);
  assert.match(analyzeStrength('Zx9aaaaaaaaa').reasons.join(), /répétés/);
});

test('robustesse : mots de passe générés et phrases longues jugés forts', () => {
  for (let i = 0; i < 50; i++) assert.ok(analyzeStrength(generatePassword({ length: 20 })).bits >= 70);
  assert.ok(analyzeStrength('cheval-agrafe-nuage-boussole-7').bits >= 70);
});

test('audit : réutilisation, faiblesse, ancienneté, 2FA, http, tri par gravité', () => {
  const strong = generatePassword({ length: 24 });
  const r = audit([
    entry({ id: 'a', title: 'Banque', password: 'MemeMotDePasse#2019x', url: 'https://banque.fr' }),
    entry({ id: 'b', title: 'Mail', password: 'MemeMotDePasse#2019x', url: 'https://mail.fr' }),
    entry({ id: 'c', title: 'Forum', password: 'azerty', url: 'http://forum.fr' }),
    entry({ id: 'd', title: 'GitHub', password: strong, url: 'https://github.com' }),
    entry({ id: 'e', title: 'Vieux', password: generatePassword({ length: 24 }), createdAt: NOW - 400 * 86_400_000 }),
    entry({ id: 'f', title: 'Supprimé', password: 'azerty', deleted: true }),
  ], { now: NOW });
  const types = (id) => r.issues.filter((i) => i.id === id).map((i) => i.type).sort();
  assert.deepEqual(types('a'), ['reused']);
  assert.deepEqual(types('c'), ['http', 'weak']);
  assert.deepEqual(types('d'), ['no2fa']);
  assert.deepEqual(types('e'), ['old']);
  assert.deepEqual(types('f'), []);
  assert.equal(r.issues[0].severity, 'critical');
  assert.equal(r.total, 5);
  assert.ok(r.score < 60);
});

test('audit : fuites HIBP de la session et coffre sain', () => {
  const p = generatePassword({ length: 24 });
  const clean = audit([entry({ id: 'x', password: p, totp: 'JBSWY3DPEHPK3PXP', url: 'https://github.com' })], { now: NOW });
  assert.equal(clean.score, 100);
  assert.equal(clean.issues.length, 0);
  const leaked = audit([entry({ id: 'x', password: p })], { now: NOW, pwned: new Map([['x', 3]]) });
  assert.equal(leaked.issues[0].type, 'pwned');
  assert.equal(leaked.score, 0);
});

test('rotation sûre : en attente, confirmation, annulation, persistance chiffrée', async () => {
  const { vault, secretKey } = await Vault.create('phrase de test assez longue', C.ARGON2_MIN);
  const e = vault.upsert({ title: 'Site', password: 'ancien' });
  vault.startRotation(e.id, 'nouveau-1');
  assert.equal(vault.get(e.id).password, 'ancien');
  assert.equal(audit(vault.list()).issues[0].type, 'pending');
  // L'app se ferme avant confirmation : le nouveau mot de passe survit au rechargement.
  const v2 = await Vault.unlock(await vault.serialize(), 'phrase de test assez longue', secretKey);
  assert.equal(v2.get(e.id).pendingPassword, 'nouveau-1');
  v2.confirmRotation(e.id);
  assert.equal(v2.get(e.id).password, 'nouveau-1');
  assert.equal(v2.get(e.id).pendingPassword, '');
  assert.equal(v2.get(e.id).history[0].password, 'ancien');
  v2.startRotation(e.id, 'nouveau-2');
  v2.cancelRotation(e.id);
  assert.equal(v2.get(e.id).password, 'nouveau-1');
  assert.throws(() => v2.confirmRotation(e.id), /attente/);
});
