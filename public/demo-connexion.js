// Démonstration : confirme le remplissage sans rien envoyer (le mot de passe n'est jamais affiché).
document.getElementById('demo').addEventListener('submit', (e) => {
  e.preventDefault();
  const f = e.target;
  document.getElementById('resultat').textContent = f.email.value && f.password.value
    ? `✓ Rempli : ${f.email.value} et un mot de passe de ${f.password.value.length} caractères. Rien n'a été envoyé.`
    : 'Champs vides : ouvrez Coffre (Ctrl+Maj+L) et cliquez sur « Remplir ».';
});
