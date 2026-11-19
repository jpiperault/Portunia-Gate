// Portail web de Portunia Gate : terminal, Bureau à distance ou navigateur ouverts dans un onglet
// de l'espace de travail du portail (Gate 0.58), c'est-à-dire dans un cadre de la même origine.
// « Mes serveurs » et « Fermer » parlent alors à l'espace au lieu de changer de page.
'use strict';
(() => {
  let framed = false;
  try { framed = window.parent !== window && window.parent.location.origin === location.origin; } catch { framed = false; }
  const tell = (what) => window.parent.postMessage({ espace: what }, location.origin);
  if (framed) document.documentElement.classList.add('cadre');
  window.Espace = {
    framed,
    home() {
      if (framed) tell('accueil');
      else location.href = '/?accueil';
    },
    // Session fermée par son bouton : dans l'espace, son onglet se ferme (vrai) ; seule, la page
    // essaie de fermer l'onglet du navigateur (faux : à elle d'afficher la suite).
    closed() {
      if (framed) { tell('fermer'); return true; }
      window.close();
      return false;
    },
  };
  if (framed) {
    document.addEventListener('click', (e) => {
      const a = e.target.closest?.('a[href="/?accueil"]');
      if (a) { e.preventDefault(); tell('accueil'); }
    });
  }
})();
