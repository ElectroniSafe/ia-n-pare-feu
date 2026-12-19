/* IA-N Pare-feu — page « Relier une boîte mail » : confort FACULTATIF (aucune donnée envoyée, aucun appel réseau).
   Sans ce script tout fonctionne : le serveur est rempli à l'envoi par le pare-feu, d'après la même table
   (agent/ianpf_courrier_serveurs.py, transmise dans l'attribut data-serveurs du formulaire).
   - remplit le serveur IMAP (et le port, le chiffrement) pendant la saisie de l'adresse, sans écraser une saisie ;
   - Outlook, Hotmail, Live : affiche « utilisez la méthode Microsoft » ;
   - ouvre le volet des méthodes avancées quand l'adresse se termine par #avancees.
   Licence : GPL-3.0-or-later */
(function () {
  "use strict";
  function pret() {
    var volet = document.getElementById("avancees");
    if (volet && window.location.hash === "#avancees") { volet.open = true; }
    var f = document.getElementById("form-imap");
    if (!f) { return; }
    var table = {};
    try { table = JSON.parse(f.getAttribute("data-serveurs") || "{}"); } catch (e) { table = {}; }
    var serveurs = table.serveurs || {};
    var rxMs = table.microsoft ? new RegExp("^(?:" + table.microsoft + ")$") : null;
    var adresse = f.elements.adresse, hote = f.elements.hote, port = f.elements.port, tls = f.elements.tls;
    var info = document.getElementById("info-microsoft");
    var rempli = "";   // valeur mise par ce script : on peut la remplacer, pas une saisie de l'utilisateur
    function maj() {
      var a = (adresse.value || "").trim().toLowerCase();
      var d = a.indexOf("@") > 0 ? a.slice(a.lastIndexOf("@") + 1) : "";
      var s = serveurs[d];
      if (info) { info.hidden = !(rxMs && d && rxMs.test(d)); }
      if (s && (hote.value === "" || hote.value === rempli)) {
        hote.value = s[0]; rempli = s[0];
        if (port) { port.value = s[1]; }
        if (tls) { tls.value = s[2]; }
      } else if (!s && hote.value === rempli && rempli !== "") {
        hote.value = ""; rempli = "";
      }
    }
    adresse.addEventListener("input", maj);
    adresse.addEventListener("change", maj);
    maj();
  }
  if (document.readyState === "loading") { document.addEventListener("DOMContentLoaded", pret); } else { pret(); }
}());
