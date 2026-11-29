// Coffre (extension) — arrière-plan : verrouillage automatique uniquement.
// La clé de coffre ne vit que dans storage.session (mémoire, contextes de l'extension seulement, jamais sur disque).
const api = globalThis.browser ?? globalThis.chrome;
const LOCK = 'coffre-lock';

async function lock() {
  await api.storage.session.clear();
  await api.alarms.clear(LOCK);
}

api.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === LOCK) lock();
});

// Écran de l'ordinateur verrouillé ou mise en veille : verrouillage immédiat.
api.idle?.onStateChanged.addListener((state) => {
  if (state === 'locked') lock();
});

api.runtime.onMessage.addListener((msg, _sender, reply) => {
  if (msg?.type === 'lock') { lock().then(() => reply({ ok: true })); return true; }
  return false;
});
