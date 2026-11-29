# Dépendances intégrées

| Fichier | Paquet | Version | Licence | SHA-256 |
|---|---|---|---|---|
| `argon2.umd.min.js` | [hash-wasm](https://github.com/Daninet/hash-wasm) `dist/argon2.umd.min.js` | 4.13.0 | MIT | `acfe11b015852f593aaddc51116f71dc7850e4551e6b34d42c1f88cf39635f03` |

Tarball npm vérifié : `sha512-GrWl7wsV46fKIXQZB5ebskLZLAmKL6d9RS0fspCxDeQyjoNu1AfTJTMLPOJyfzaQm0ldFiwFN21/w+sE/kgEFQ==`
(identique à `npm view hash-wasm@4.13.0 dist.integrity`).

Contrôles effectués avant intégration (2026-11-29) : aucun appel réseau, `eval`, `Function`, accès DOM ou stockage ;
WebAssembly embarqué en base64. Sorties comparées aux implémentations de référence argon2-cffi (C) et
`cryptography` (conforme RFC 9106 §5.3) : voir `tests/argon2.test.js`. L'empreinte est revérifiée par les tests.
