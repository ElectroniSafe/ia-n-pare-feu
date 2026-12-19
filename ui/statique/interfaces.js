// IA-N Pare-feu — page « Interfaces et ports » : confort d'affichage seulement (la page fonctionne sans script).
//  - accès Internet : seuls les champs du type choisi (IP fixe, PPPoE) restent visibles ; second accès replié ;
//  - matrice : la liste des services n'apparaît que pour « Services choisis » ;
//  - essai d'une nouvelle configuration : compte à rebours (temps restant donné par le serveur).
// Licence : GPL-3.0-or-later
document.addEventListener("DOMContentLoaded", function () {
  function typeAcces(bloc) {
    var coche = bloc.querySelector("input[type=radio][name$=_type]:checked");
    return coche ? coche.value : "dhcp";
  }
  document.querySelectorAll("fieldset[data-wan]").forEach(function (bloc) {
    var corps = bloc.querySelector("[data-wan-corps]");
    var actif = bloc.querySelector("[data-wan2-actif]");
    function majTypes() {
      var t = typeAcces(bloc);
      bloc.querySelectorAll("[data-si-type]").forEach(function (champ) {
        champ.hidden = champ.getAttribute("data-si-type") !== t;
      });
    }
    function majActif() {
      if (!actif || !corps) return;
      corps.hidden = !actif.checked;
      corps.querySelectorAll("select, input").forEach(function (c) { c.disabled = !actif.checked; });
    }
    bloc.addEventListener("change", function () { majTypes(); majActif(); });
    majTypes(); majActif();
  });

  document.querySelectorAll("select[data-matrice]").forEach(function (choix) {
    var services = choix.parentNode.querySelector("[data-services]");
    if (!services) return;
    function maj() {
      services.hidden = choix.value !== "services";
    }
    choix.addEventListener("change", function () {
      maj();
      if (choix.value === "services") services.open = true;
    });
    maj();
  });

  document.querySelectorAll("[data-reste]").forEach(function (el) {
    var reste = parseInt(el.getAttribute("data-reste"), 10) || 0;
    var fin = Date.now() + reste * 1000;
    var bloc = el.closest("section") || document;
    var depasse = bloc.querySelector("[data-fin]");
    function affiche() {
      var s = Math.max(0, Math.round((fin - Date.now()) / 1000));
      el.textContent = Math.floor(s / 60) + ":" + String(s % 60).padStart(2, "0");
      if (s <= 0) {
        if (depasse) depasse.hidden = false;
        return;
      }
      setTimeout(affiche, 500);
    }
    affiche();
  });
});
