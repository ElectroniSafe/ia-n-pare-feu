/* IA-N Pare-feu — pages « Règles », « Objets », « Redirections » : petit confort, sans bibliothèque,
   sans appel réseau autre que les formulaires de la page (CSP 'self'). Sans ce script, tout fonctionne :
   boutons monter / descendre, bouton « Garder ces règles ».
   - confirmation automatique des nouvelles règles : si cette page s'affiche, l'interface est joignable
     après le changement ; le formulaire « Garder » est envoyé seul (sinon retour arrière en 90 s) ;
   - décompte des secondes restantes ;
   - glisser-déposer des lignes de règles (poignée ⋮⋮), envoyé comme un déplacement (id + position).
   Licence : GPL-3.0-or-later */
(function () {
  "use strict";

  function confirmer() {
    var f = document.querySelector("form[data-confirmer-auto]");
    if (!f) { return; }
    var b = f.querySelector(".rg-decompte");
    var reste = b ? parseInt(b.getAttribute("data-reste"), 10) || 0 : 0;
    if (b) {
      var maj = function () { b.textContent = "(" + reste + " s)"; };
      maj();
      window.setInterval(function () { if (reste > 0) { reste -= 1; maj(); } }, 1000);
    }
    // une seule fois par jeton (un rechargement de page ne renvoie pas en boucle)
    var jeton = (f.querySelector("input[name=jeton]") || {}).value || "";
    var cle = "ianpf.regles.confirme." + jeton;
    try {
      if (window.sessionStorage.getItem(cle) === "1") { return; }
      window.sessionStorage.setItem(cle, "1");
    } catch (e) { /* stockage indisponible : on confirme quand même */ }
    window.setTimeout(function () { f.submit(); }, 800);
  }

  function glisser() {
    var corps = document.getElementById("rg-corps");
    var form = document.getElementById("rg-form-deplacer");
    if (!corps || !form) { return; }
    var lignes = corps.querySelectorAll("tr[data-id]");
    if (lignes.length < 2) { return; }
    var tiree = null;
    Array.prototype.forEach.call(lignes, function (tr) {
      tr.setAttribute("draggable", "true");
      tr.classList.add("rg-glissable");
      tr.addEventListener("dragstart", function (ev) {
        tiree = tr;
        tr.classList.add("rg-tiree");
        try { ev.dataTransfer.effectAllowed = "move"; ev.dataTransfer.setData("text/plain", tr.getAttribute("data-id")); } catch (e) { /* rien */ }
      });
      tr.addEventListener("dragend", function () {
        tr.classList.remove("rg-tiree");
        Array.prototype.forEach.call(corps.querySelectorAll(".rg-cible"), function (x) { x.classList.remove("rg-cible"); });
      });
      tr.addEventListener("dragover", function (ev) {
        if (!tiree || tiree === tr) { return; }
        ev.preventDefault();
        var r = tr.getBoundingClientRect();
        var avant = ev.clientY < r.top + r.height / 2;
        corps.insertBefore(tiree, avant ? tr : tr.nextSibling);
      });
      tr.addEventListener("drop", function (ev) {
        ev.preventDefault();
        if (!tiree) { return; }
        var ordre = Array.prototype.slice.call(corps.querySelectorAll("tr[data-id]"));
        var position = ordre.indexOf(tiree);
        var avant = parseInt(tiree.getAttribute("data-pos"), 10);
        tiree = null;
        if (position < 0 || position === avant) { return; }
        form.querySelector("input[name=id]").value = ordre[position].getAttribute("data-id");
        form.querySelector("input[name=position]").value = String(position);
        form.submit();
      });
    });
  }

  function pret() { confirmer(); glisser(); }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", pret); } else { pret(); }
})();
