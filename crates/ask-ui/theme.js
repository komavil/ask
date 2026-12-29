// SPDX-License-Identifier: AGPL-3.0-or-later
// ASK — thème de l'interface posé avant le premier rendu (fichier séparé : CSP script-src 'self', aucun script
// en ligne). Choix gardé dans localStorage « ask.theme » (« clair » ou « sombre ») ; absent = thème du système.
// L'interface (crate ask-ui) reprend ensuite la main : bouton de la barre du haut, Préférences › Thème.
(function () {
  var d = "sombre";
  try {
    var c = window.localStorage.getItem("ask.theme");
    if (c === "clair" || c === "sombre") d = c;
    else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) d = "clair";
  } catch (e) {
    /* stockage indisponible : thème sombre */
  }
  document.documentElement.setAttribute("data-theme", d);
})();
