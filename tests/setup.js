// Charge le module Argon2id intégré (UMD) comme le fait la page : il s'enregistre sur globalThis.hashwasm.
await import('../public/vendor/argon2.umd.min.js');
if (!globalThis.hashwasm?.argon2id) throw new Error('hash-wasm non chargé');
