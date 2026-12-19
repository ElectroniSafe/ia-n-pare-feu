// IA-N Pare-feu — page « Adresses IP » : choisir un fichier CSV le recopie dans la zone de texte
// (le formulaire reste un simple envoi de texte ; sans script, on colle le contenu à la main).
// Licence : GPL-3.0-or-later
document.addEventListener("DOMContentLoaded", function () {
  document.querySelectorAll("input[type=file][data-csv-vers]").forEach(function (champ) {
    var cible = document.getElementById(champ.getAttribute("data-csv-vers"));
    if (!cible || !window.FileReader) return;
    champ.hidden = false;
    champ.addEventListener("change", function () {
      var f = champ.files && champ.files[0];
      if (!f || f.size > 18000) { champ.value = ""; return; }
      var l = new FileReader();
      l.onload = function () { cible.value = String(l.result || ""); };
      l.readAsText(f, "utf-8");
    });
  });
});
