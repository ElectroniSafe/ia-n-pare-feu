/* IA-N Pare-feu — petit script de confort de l'interface (aucune donnée envoyée, aucun appel réseau).
   Sans lui, tout fonctionne : formulaires classiques, tiroir mobile en CSS pur.
   - menu latéral replié / déplié, mémorisé dans le navigateur (localStorage, enveloppé de try/catch) ;
   - choix de la langue appliqué dès la sélection ;
   - page rechargée seule pendant une opération longue ([data-rafraichir]) ;
   - menus déroulants (compte) refermés par Échap ou clic à l'extérieur ; tiroir mobile refermé par Échap.
   Licence : GPL-3.0-or-later */
(function () {
  "use strict";
  var CLE = "ianpf.menu-replie";
  var racine = document.documentElement;
  racine.classList.add("js");
  try {
    if (window.localStorage.getItem(CLE) === "1") { racine.classList.add("menu-replie"); }
  } catch (e) { /* stockage indisponible : menu déplié */ }

  function pret() {
    var b = document.getElementById("bouton-replier");
    if (b) {
      b.hidden = false;
      var maj = function () { b.setAttribute("aria-expanded", racine.classList.contains("menu-replie") ? "false" : "true"); };
      maj();
      b.addEventListener("click", function () {
        var replie = racine.classList.toggle("menu-replie");
        maj();
        try { window.localStorage.setItem(CLE, replie ? "1" : "0"); } catch (e) { /* rien */ }
      });
    }
    Array.prototype.forEach.call(document.querySelectorAll("select[data-envoi-auto]"), function (s) {
      s.addEventListener("change", function () { if (s.form) { s.form.submit(); } });
    });
    // opération longue en cours (ex. installation de l'IA locale) : la page se recharge seule tant que l'élément
    // [data-rafraichir] est présent, sauf si l'utilisateur est en train de remplir un champ
    var rafr = document.querySelector("[data-rafraichir]");
    if (rafr) {
      var sec = Math.max(2, Math.min(60, parseInt(rafr.getAttribute("data-rafraichir"), 10) || 3));
      window.setInterval(function () {
        var a = document.activeElement;
        if (a && /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName)) { return; }
        // revue de sécurité n° 30 : « auto=1 » = rechargement automatique, qui ne compte pas comme une activité
        var u = new URL(window.location.href);
        u.searchParams.set("auto", "1");
        window.location.replace(u.toString());
      }, sec * 1000);
    }
    var deroulants = document.querySelectorAll("details.deroulant");
    document.addEventListener("click", function (ev) {
      Array.prototype.forEach.call(deroulants, function (d) {
        if (d.open && !d.contains(ev.target)) { d.open = false; }
      });
    });
    document.addEventListener("keydown", function (ev) {
      if (ev.key !== "Escape") { return; }
      Array.prototype.forEach.call(deroulants, function (d) {
        if (d.open) { d.open = false; var s = d.querySelector("summary"); if (s) { s.focus(); } }
      });
      var t = document.getElementById("tiroir");
      if (t && t.checked) { t.checked = false; }
    });
  }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", pret); } else { pret(); }
})();
