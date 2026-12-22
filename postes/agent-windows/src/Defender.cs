// IA-N Agent — pilote de Microsoft Defender (pas de nouvel antivirus).
// Lecture et réglage par WMI (root\Microsoft\Windows\Defender, classes MSFT_MpComputerStatus et
// MSFT_MpPreference) : aucune fenêtre PowerShell, aucune commande construite.
// Principes :
//  - ne JAMAIS affaiblir un réglage existant (une règle déjà en « Bloquer » le reste) ;
//  - antivirus tiers actif (Defender passif) ou Defender piloté par stratégie (GPO/Intune) : lecture seule ;
//  - protection contre la falsification : lecture seule (Windows ne permet pas de l'activer par script),
//    signalée à la box si elle est désactivée ;
//  - mode apprentissage : accès contrôlé aux dossiers et règles ASR en AUDIT ; ensuite BLOQUER, sauf
//    les deux règles qui cassent les outils de prise en main / RMM (laissées en audit : voir AUDIT_PERMANENT).
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Management;
using System.Xml;
using Microsoft.Win32;

namespace IAN.Agent
{
    public static class Defender
    {
        const string ESPACE = @"root\Microsoft\Windows\Defender";

        // Règles de réduction de la surface d'attaque (GUID officiels Microsoft, documentation
        // « Attack surface reduction rules reference »), ciblées rançongiciel et propagation.
        public static readonly string[] REGLES_ASR = {
            "c1db55ab-c21a-4637-bb3f-a12568109d35", // protection avancée contre les rançongiciels
            "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", // vol d'identifiants dans LSASS
            "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", // processus non signés lancés depuis une clé USB
            "5beb7efe-fd9a-4556-801d-275e5ffc04cc", // scripts obscurcis
            "d3e037e1-3eb8-44c8-a917-57927947596d", // JavaScript/VBScript lançant un exécutable téléchargé
            "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", // exécutable reçu par courriel ou messagerie web
            "d4f940ab-401b-4efc-aadc-ad5f3c50688a", // Office crée des processus enfants
            "3b576869-a4ec-4529-8536-b80a7769e899", // Office crée du contenu exécutable
            "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", // Office injecte du code dans d'autres processus
            "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", // appels d'API Win32 depuis les macros Office
            "26190899-1602-49e8-8b27-eb1d0a1ce869", // Outlook crée des processus enfants
            "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", // Adobe Reader crée des processus enfants
            "e6db77e5-3df2-4cf1-b95a-636979351e5b", // persistance par abonnement WMI
            "56a863a9-875e-4185-98a7-b882c64b5ce5", // pilotes signés vulnérables
            "33ddedf1-c6e0-47cb-833e-de6133960387", // redémarrage en mode sans échec
            "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", // outils système copiés ou usurpés
            "d1e49aac-8f56-4280-b9ba-993a6d77406c", // processus lancés par PSExec et WMI      (AUDIT PERMANENT)
            "01443614-cd74-433a-b99e-2ecdc07bfc25", // exécutables peu répandus / non approuvés (AUDIT PERMANENT)
        };
        // Bloquer ces deux règles casserait des outils de prise en main et de gestion à distance
        // (Kaseya, Datto, N-able, ManageEngine passent par WMI/PSExec ; installeurs RMM peu répandus) :
        // exigence absolue du client -> audit seulement, jamais « Bloquer » posé par l'agent.
        public static readonly string[] AUDIT_PERMANENT = { "d1e49aac-8f56-4280-b9ba-993a6d77406c", "01443614-cd74-433a-b99e-2ecdc07bfc25" };
        public const string GUID_CFA = "00000000-0000-0000-0000-00000000cfa0";   // pseudo-règle « accès contrôlé aux dossiers »

        public class Statut
        {
            public bool? TempsReel, Cloud, Falsification;
            public string Cfa = "inconnu", Mode = "inconnu";
            public int AsrBloque, AsrAudit, AsrArret;
            public int? SignaturesJours;
            public bool Strategie;
            public Dictionary<string, int> Asr = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            public int CfaValeur = -1;
        }

        static ManagementObject Premier(string classe)
        {
            using (var s = new ManagementObjectSearcher(ESPACE, "SELECT * FROM " + classe))
                foreach (ManagementObject o in s.Get()) return o;
            return null;
        }

        public static bool GereParStrategie()
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows Defender"))
                {
                    if (k == null) return false;
                    if (k.ValueCount > 0) return true;
                    foreach (string sous in new[] { @"Real-Time Protection", @"Spynet",
                        @"Windows Defender Exploit Guard\ASR", @"Windows Defender Exploit Guard\Controlled Folder Access" })
                        using (var k2 = k.OpenSubKey(sous)) if (k2 != null && (k2.ValueCount > 0 || k2.SubKeyCount > 0)) return true;
                }
            }
            catch { return true; }   // stratégie illisible : lecture seule
            return false;
        }

        internal static bool AsrCoherentes(string[] ids, byte[] actions)
        {
            return (ids == null && actions == null) || (ids != null && actions != null && ids.Length == actions.Length);
        }

        public static Statut Lire()
        {
            var s = new Statut { Strategie = GereParStrategie() };
            try
            {
                using (var st = Premier("MSFT_MpComputerStatus"))
                {
                    if (st == null) { s.Mode = "indisponible"; s.Cfa = "indisponible"; return s; }
                    string mode = Convert.ToString(st["AMRunningMode"]) ?? "";
                    // « Not running » au démarrage de Windows (Defender pas encore prêt) n'est PAS un antivirus tiers
                    // (sinon : « Un autre antivirus est actif » après chaque redémarrage, Defender non réglé pendant 1 h)
                    s.Mode = mode == "" ? "inconnu" : mode.Equals("Normal", StringComparison.OrdinalIgnoreCase) ? "normal"
                           : mode.IndexOf("Passive", StringComparison.OrdinalIgnoreCase) >= 0 ? "passif"
                           : mode.IndexOf("EDR", StringComparison.OrdinalIgnoreCase) >= 0 ? "passif"
                           : mode.IndexOf("Not running", StringComparison.OrdinalIgnoreCase) >= 0 ? "inconnu" : "tiers";
                    if (st["RealTimeProtectionEnabled"] != null) s.TempsReel = (bool)st["RealTimeProtectionEnabled"];
                    if (st["IsTamperProtected"] != null) s.Falsification = (bool)st["IsTamperProtected"];
                    if (st["AntivirusSignatureAge"] != null) s.SignaturesJours = (int)Math.Min(9999, Convert.ToInt64(st["AntivirusSignatureAge"]));
                }
                using (var p = Premier("MSFT_MpPreference"))
                {
                    if (p == null) { s.Mode = "inconnu"; return s; }
                    if (p["MAPSReporting"] != null) s.Cloud = Convert.ToInt32(p["MAPSReporting"]) > 0;
                    if (p["EnableControlledFolderAccess"] != null)
                    {
                        s.CfaValeur = Convert.ToInt32(p["EnableControlledFolderAccess"]);
                        s.Cfa = s.CfaValeur == 1 ? "bloque" : s.CfaValeur == 2 ? "audit" : s.CfaValeur == 0 ? "arret" : "inconnu";
                    }
                    else s.Cfa = "indisponible";   // Windows Server 2016 : pas d'accès contrôlé aux dossiers
                    var ids = p["AttackSurfaceReductionRules_Ids"] as string[];
                    var act = p["AttackSurfaceReductionRules_Actions"] as byte[];
                    if (!AsrCoherentes(ids, act) || (p["AttackSurfaceReductionRules_Ids"] != null && ids == null) ||
                        (p["AttackSurfaceReductionRules_Actions"] != null && act == null)) { s.Mode = "inconnu"; return s; }
                    if (ids != null)
                        for (int i = 0; i < ids.Length; i++) s.Asr.Add(ids[i], act[i]);
                    foreach (string g in REGLES_ASR)
                    {
                        int a;
                        if (!s.Asr.TryGetValue(g, out a) || a == 0) s.AsrArret++;
                        else if (a == 1) s.AsrBloque++;
                        else s.AsrAudit++;   // 2 = audit, 6 = avertir
                    }
                }
            }
            catch (ManagementException) { s.Mode = "indisponible"; if (s.Cfa == "inconnu") s.Cfa = "indisponible"; }
            catch (Exception e) { s.Mode = "inconnu"; Journal.Ecrire("lecture Defender : " + e.Message); }
            return s;
        }

        /// <summary>Désinstallation : retire l'agent lui-même des applications autorisées de l'accès contrôlé aux dossiers
        /// (les exceptions validées par l'administrateur et les outils de prise en main sont laissés).</summary>
        public static bool RetirerAppliAutorisee(string chemin)
        {
            try
            {
                using (var p = Premier("MSFT_MpPreference"))
                {
                    if (p == null) return true;
                    var apps = p["ControlledFolderAccessAllowedApplications"] as string[];
                    if (apps == null || !Array.Exists(apps, x => string.Equals(x, chemin, StringComparison.OrdinalIgnoreCase))) return true;
                }
                return Appeler("Remove", new Dictionary<string, object> { { "ControlledFolderAccessAllowedApplications", new[] { chemin } } });
            }
            catch (ManagementException e)
            {
                // Serveur sans Defender ou fournisseur ne proposant pas le contrôle des dossiers.
                if (e.ErrorCode == ManagementStatus.InvalidNamespace || e.ErrorCode == ManagementStatus.InvalidClass ||
                    e.ErrorCode == ManagementStatus.NotFound) return true;
                Journal.Ecrire("Defender : " + e.ErrorCode);
                return false;
            }
        }

        static bool Appeler(string methode, Dictionary<string, object> p)
        {
            try
            {
                using (var c = new ManagementClass(ESPACE, "MSFT_MpPreference", null))
                {
                    var e = c.GetMethodParameters(methode);
                    foreach (var kv in p) e[kv.Key] = kv.Value;
                    var r = c.InvokeMethod(methode, e, null);
                    uint rc = r != null && r["ReturnValue"] != null ? Convert.ToUInt32(r["ReturnValue"]) : 0;
                    if (rc != 0) Journal.Ecrire("Defender " + methode + " : code " + rc);
                    return rc == 0;
                }
            }
            catch (Exception e) { Journal.Ecrire("Defender " + methode + " : " + e.Message); return false; }
        }

        // Préserver aussi les modes spécialisés (protection des secteurs) et inconnus.
        internal static bool RenforcerCfa(int valeur, bool apprentissage)
        {
            return valeur == 0 || (valeur == 2 && !apprentissage);
        }

        /// <summary>Vérifie et corrige. Renvoie la liste des corrections faites (pour le journal).</summary>
        public static List<string> Appliquer(bool apprentissage, string agent)
        {
            var faits = new List<string>();
            var s = Lire();
            if (s.Mode == "inconnu" || s.Mode == "indisponible") return null;   // Defender pas encore prêt : nouvel essai au prochain entretien
            if (s.Mode != "normal") { Journal.Ecrire(Langues.T("defender.tiers")); return faits; }
            if (s.Strategie) { Journal.Ecrire(Langues.T("defender.strategie")); return faits; }
            if (s.TempsReel == false && Appeler("Set", new Dictionary<string, object> { { "DisableRealtimeMonitoring", false } }))
                faits.Add("temps_reel");
            // Le client choisit la protection cloud et la soumission d'échantillons. Ne modifier ni l'une ni l'autre.
            // accès contrôlé aux dossiers : audit pendant l'apprentissage, puis activé ; jamais rétrogradé
            if (s.CfaValeur >= 0)
            {
                int voulu = apprentissage ? 2 : 1;
                if (RenforcerCfa(s.CfaValeur, apprentissage) &&
                    Appeler("Set", new Dictionary<string, object> { { "EnableControlledFolderAccess", (byte)voulu } }))
                    faits.Add("cfa=" + voulu);
            }
            // règles ASR : seules celles à changer, en un appel « Add » (ne touche pas aux autres règles)
            var ids = new List<string>();
            var acts = new List<byte>();
            foreach (string g in REGLES_ASR)
            {
                int actuel;
                s.Asr.TryGetValue(g, out actuel);
                byte voulu = (byte)(apprentissage || Array.IndexOf(AUDIT_PERMANENT, g) >= 0 ? 2 : 1);
                if (actuel != 0 && !(voulu == 1 && (actuel == 2 || actuel == 6))) continue;   // jamais affaibli
                ids.Add(g); acts.Add(voulu);
            }
            if (ids.Count > 0 && Appeler("Add", new Dictionary<string, object> {
                    { "AttackSurfaceReductionRules_Ids", ids.ToArray() }, { "AttackSurfaceReductionRules_Actions", acts.ToArray() } }))
                faits.Add("asr:" + ids.Count);
            // Un audit, un nom de RMM ou un chemin transmis par le boîtier ne crée jamais d'exclusion ASR ou CFA.
            // Seul l'agent lui-même, installé dans Program Files (écriture réservée aux administrateurs, sans lien),
            // est ajouté aux applications autorisées de l'accès contrôlé aux dossiers, comme en 0.4.1 : il doit pouvoir
            // reposer ses appâts dans Documents. Aucune signature exigée (l'intégrité du paquet est vérifiée à l'installation).
            string installe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"IA-N\Agent\IA-N-Agent.exe");
            if (s.CfaValeur >= 0 && string.Equals(agent, installe, StringComparison.OrdinalIgnoreCase) &&
                Outils.SansLien(Path.GetDirectoryName(agent)) && !Outils.EstLien(agent) &&
                Appeler("Add", new Dictionary<string, object> { { "ControlledFolderAccessAllowedApplications", new[] { agent } } }))
                faits.Add("cfa_agent");
            if (s.Falsification == false) Journal.Ecrire(Langues.T("defender.falsification_off"));
            return faits;
        }

        /// <summary>Bloque = Defender a réellement bloqué (1121, 1123) ; Detection = logiciel malveillant détecté (1116, 1117) :
        /// jamais une proposition « Autoriser » (un rançongiciel bloqué en 1123 ne doit jamais être proposé).</summary>
        public class Audit { public string Regle, Chemin; public bool Bloque, Detection; }

        /// <summary>Événements Defender « aurait bloqué » / « a bloqué » (ASR 1121/1122, dossiers 1123/1124) et détections
        /// (1116/1117) depuis un numéro d'enregistrement.</summary>
        public static List<Audit> LireAudits(ref long dernier)
        {
            var r = new List<Audit>();
            try
            {
                var q = new EventLogQuery("Microsoft-Windows-Windows Defender/Operational", PathType.LogName,
                    "*[System[(EventID=1116 or EventID=1117 or EventID=1121 or EventID=1122 or EventID=1123 or EventID=1124) and TimeCreated[timediff(@SystemTime) <= 86400000]]]");
                using (var lec = new EventLogReader(q))
                {
                    for (EventRecord ev = lec.ReadEvent(); ev != null; ev = lec.ReadEvent())
                        using (ev)
                        {
                            long n = ev.RecordId ?? 0;
                            if (n <= dernier || r.Count >= 200) continue;
                            dernier = Math.Max(dernier, n);
                            var x = new XmlDocument();
                            x.LoadXml(ev.ToXml());
                            string id = "", proc = "";
                            var chemins = new List<string>();
                            foreach (XmlNode d in x.GetElementsByTagName("Data"))
                            {
                                string nom = d.Attributes != null && d.Attributes["Name"] != null ? d.Attributes["Name"].Value : "";
                                if (nom == "ID") id = d.InnerText.Trim().ToLowerInvariant();
                                if (nom == "Process Name") proc = d.InnerText.Trim();
                                if (nom == "Path" && (ev.Id == 1116 || ev.Id == 1117)) chemins.Add(d.InnerText.Trim());
                            }
                            if (ev.Id == 1116 || ev.Id == 1117)
                            {
                                // détection : objets détectés (« file:_C:\…\x.exe », plusieurs séparés par « ; ») = suspects
                                foreach (string brut in chemins)
                                    foreach (string morceau in brut.Split(';'))
                                    {
                                        string c = morceau.Trim();
                                        int i = c.IndexOf(":_", StringComparison.Ordinal);
                                        if (i >= 0) c = c.Substring(i + 2);
                                        int j = c.IndexOf("->", StringComparison.Ordinal);   // fichier dans une archive
                                        if (j >= 0) c = c.Substring(0, j);
                                        if (c.Length > 3 && c.Length < 1024 && c[1] == ':') r.Add(new Audit { Regle = "", Chemin = c, Detection = true });
                                    }
                                continue;
                            }
                            if (ev.Id == 1123 || ev.Id == 1124) id = GUID_CFA;
                            if (proc.Length > 0 && proc.Length < 1024)
                                r.Add(new Audit { Regle = id, Chemin = proc, Bloque = ev.Id == 1121 || ev.Id == 1123 });
                        }
                }
            }
            catch (EventLogNotFoundException) { }
            catch (Exception e) { Journal.Ecrire("journal Defender : " + e.Message); }
            return r;
        }
    }
}
