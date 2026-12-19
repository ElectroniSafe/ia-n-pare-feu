/* IA-N Pare-feu — page « Blocage par pays » : recherche immédiate et « tout cocher » par continent.
   Aucun appel réseau, aucune donnée envoyée. Sans ce script : recherche par le serveur (bouton Chercher).
   Les lignes masquées gardent leurs cases : elles sont toujours envoyées avec le formulaire.
   Licence : GPL-3.0-or-later */
(function () {
  "use strict";
  function normaliser(t) {
    return (t || "").normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().trim();
  }
  function pret() {
    var champ = document.getElementById("pays-recherche");
    var continents = document.querySelectorAll("details.pays-continent");
    var vide = document.querySelector(".pays-vide");
    function filtrer() {
      var q = normaliser(champ ? champ.value : "");
      var total = 0;
      Array.prototype.forEach.call(continents, function (d) {
        var n = 0;
        Array.prototype.forEach.call(d.querySelectorAll("tr[data-cle]"), function (tr) {
          var ok = !q || tr.getAttribute("data-cle").indexOf(q) !== -1;
          tr.hidden = !ok;
          if (ok) { n += 1; }
        });
        d.hidden = n === 0;
        if (q && n > 0) { d.open = true; }
        total += n;
      });
      if (vide) { vide.hidden = total !== 0; }
    }
    if (champ) {
      champ.addEventListener("input", filtrer);
      champ.addEventListener("keydown", function (ev) { if (ev.key === "Enter") { ev.preventDefault(); filtrer(); } });
    }
    Array.prototype.forEach.call(document.querySelectorAll(".pays-outils"), function (o) { o.hidden = false; });
    Array.prototype.forEach.call(document.querySelectorAll("button[data-cocher]"), function (b) {
      b.addEventListener("click", function () {
        var d = b.closest("details.pays-continent");
        var col = b.getAttribute("data-cocher");
        var val = b.getAttribute("data-valeur") === "1";
        if (!d || !/^[eso]$/.test(col)) { return; }
        /* seulement les lignes visibles (recherche en cours) */
        Array.prototype.forEach.call(d.querySelectorAll("tr[data-cle]"), function (tr) {
          if (tr.hidden) { return; }
          var c = tr.querySelector("input[name^='" + col + "_']");
          if (c) { c.checked = val; }
        });
      });
    });
  }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", pret); } else { pret(); }
}());
