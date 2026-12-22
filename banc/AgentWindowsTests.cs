// IA-N Pare-feu — banc non privilégié de l'agent Windows. GPL-3.0-or-later.
// Uniquement des fichiers synthétiques dans un dossier temporaire créé par cet essai.
// Aucun réseau, service, changement de règle Windows ou de stratégie d'audit. Seul processus arrêté : le programme d'essai lancé par ce banc.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using Objet = System.Collections.Generic.Dictionary<string, object>;

namespace IAN.Agent
{
    internal static class AgentWindowsTests
    {
        static int ok;
        static void Exiger(bool vrai, string nom)
        {
            if (!vrai) throw new InvalidOperationException(nom);
            ok++;
        }

        static string Nom(int n) { return "essai-" + n + (n % 2 == 0 ? ".csv" : ".txt"); }

        static void Fenetres()
        {
            var f = new Rafale();
            for (int i = 0; i < 7; i++)
                Exiger(!f.Renommage(Nom(i), Nom(i) + ".simule", i), "pas avant le seuil");
            Exiger(!f.Renommage("ESSAI-0.csv", "ESSAI-0.csv.simule", 40), "doublon");
            Exiger(!f.Renommage(Nom(7), Nom(7) + ".autre", 50), "suffixes différents");
            Exiger(f.Renommage(Nom(7), Nom(7) + ".SIMULE", 5000), "seuil exact et casse");
            Exiger(f.Nombre == 0, "réinitialisation de la fenêtre");
            for (int i = 0; i < 8; i++) Exiger(!f.Renommage(Nom(i), Nom(i) + ".simule", i * 1000), "hors fenêtre");
            f = new Rafale();
            for (int i = 0; i < 30; i++)
            {
                string nom = Nom(i);
                if (f.Renommage(nom, nom + ".bak", i) || f.Renommage(nom, "final-" + nom, i) ||
                    f.Renommage("~$" + nom, "~$" + nom + ".essaix", i) || f.Renommage(nom, nom + ".zip", i))
                    throw new Exception("activité légitime classée comme incident");
            }
            Exiger(f.Nombre == 0, "archives, sauvegardes, fichiers temporaires et déplacements ignorés");
            for (int i = 0; i < 1000; i++)
            {
                string nom = i + ".docx";
                if (f.Renommage(nom, nom + ".simule", i)) throw new Exception("une seule extension");
            }
            Exiger(f.Nombre == Rafale.Maximum, "mémoire bornée pour un lot homogène");
            Exiger(!f.Renommage(null, "test", 0) && !f.Renommage("test", null, 0), "événement incomplet");
            // Activité légitime : export daté d'un même type et rotation numérotée de journaux, 8 fichiers chacun.
            f = new Rafale();
            for (int i = 0; i < 8; i++)
            {
                string csv = "export-" + i + ".csv";
                if (f.Renommage(csv, csv + ".20261222", i * 10) || f.Renommage("trace-" + i + ".log", "trace-" + i + ".log.1", i * 10 + 1))
                    throw new Exception("export daté ou rotation classés comme rafale");
            }
            // Réglages de la box : bornés, hors bornes = défaut.
            Rafale.Regler(4, 2);
            Exiger(Rafale.Seuil == 4 && Rafale.FenetreMs == 2000, "seuil et fenêtre réglés depuis la box");
            f = new Rafale();
            for (int i = 0; i < 3; i++) Exiger(!f.Renommage(Nom(i), Nom(i) + ".simule", i), "seuil réglé : pas avant");
            Exiger(f.Renommage(Nom(3), Nom(3) + ".simule", 3), "seuil réglé atteint");
            Rafale.Regler(1, 3600);
            Exiger(Rafale.Seuil == Rafale.SeuilDefaut && Rafale.FenetreMs == Rafale.FenetreDefautS * 1000, "hors bornes : défaut");
            Rafale.Regler(Rafale.SeuilDefaut, Rafale.FenetreDefautS);
            var reg = Reglages.Depuis(new Objet { { "rafale", new Objet { { "seuil", 65 }, { "fenetre_s", 60 } } } }, null);
            Exiger(reg.RafaleSeuil == Rafale.SeuilDefaut && reg.RafaleFenetreS == 60, "bornes côté agent");
        }

        static void Notifications(string chemin)
        {
            string d = Directory.CreateDirectory(Path.Combine(chemin, "appats")).FullName;
            string lot = Directory.CreateDirectory(Path.Combine(d, "lot")).FullName;
            string prefixe = Appats.NouveauPrefixe();
            using (var a = new Appats(prefixe) { Amovibles = false })
            using (var alerte = new ManualResetEvent(false))
            using (var piege = new ManualResetEvent(false))
            {
                int n = 0;
                a.SurIncident = (type, lieu, f) => {
                    Interlocked.Increment(ref n);
                    if (type == Rafale.Type && lieu == "documents" && f == "") alerte.Set();
                    if (type == "appat_renomme" && lieu == "documents" && f.EndsWith("Scan.pdf")) piege.Set();
                };
                Exiger(a.Proteger(d, "documents") == 3 && a.Surveilles == 1, "pose des appâts");
                Exiger(a.Proteger(d, "documents") == 3 && a.Surveilles == 1, "entretien idempotent");
                for (int i = 0; i < 12; i++)
                {
                    string p = Path.Combine(lot, Nom(i));
                    File.WriteAllText(p, "test synthétique " + i);
                    File.Move(p, p + ".bak");
                    File.Move(p + ".bak", p);
                }
                Exiger(!alerte.WaitOne(250) && n == 0, "lot de sauvegarde sans alerte");
                var chrono = Stopwatch.StartNew();
                for (int i = 0; i < 12; i++)
                {
                    string p = Path.Combine(lot, Nom(i));
                    File.Move(p, p + ".simule");
                }
                Exiger(alerte.WaitOne(5000), "renommages dans un sous-dossier sans toucher aux appâts");
                Console.WriteLine("Notification locale, du premier renommage au rappel : {0} ms", chrono.ElapsedMilliseconds);
                string pdf = Path.Combine(d, prefixe + "0000-Scan.pdf");
                File.Move(pdf, pdf + ".simule");
                Exiger(piege.WaitOne(5000), "l'appât reste prioritaire après une rafale");
                File.Delete(pdf + ".simule");
                Thread.Sleep(150);
                Exiger(n == 2, "pas de doublon après effacement du reste renommé");
            }
            using (var a = new Appats(prefixe) { Amovibles = false })
            using (var alerte = new ManualResetEvent(false))
            {
                a.SurIncident = (type, lieu, f) => { if (type == "appat_supprime") alerte.Set(); };
                a.Proteger(d, "documents");
                a.Perte(d);
                Exiger(a.Surveilles == 0, "perte simulée de notifications");
                File.Delete(Path.Combine(d, prefixe + "0000-Scan.pdf"));
                a.ControlerAmovibles();
                Exiger(a.Surveilles == 1 && alerte.WaitOne(5000), "rattrapage avant recréation de l'appât");
            }
            using (var a = new Appats(prefixe) { Amovibles = false })
            using (var alerte = new ManualResetEvent(false))
            {
                a.SurIncident = (type, lieu, f) => { if (type == "appat_modifie") alerte.Set(); };
                a.Proteger(d, "bureau");
                using (var fs = new FileStream(Path.Combine(d, prefixe + "0000-Scan.pdf"), FileMode.Open, FileAccess.Write))
                    fs.SetLength(4000);
                Exiger(alerte.WaitOne(5000), "modification directe de l'appât");
            }
            string autre = "!22222222" == prefixe ? "!33333333" : "!22222222";
            string temoin = Path.Combine(d, autre + "0000-Scan.pdf");
            File.WriteAllBytes(temoin, new byte[4096]);
            File.SetAttributes(temoin, FileAttributes.Hidden);
            Exiger(Appats.RetirerDans(d, "../") == 0, "préfixe invalide ignoré");
            Exiger(Appats.RetirerDans(d, prefixe) == 2 && File.Exists(temoin), "désinstallation limitée au préfixe du poste");
            Exiger(Programme.DonneeAgent("etat.json") && !Programme.DonneeAgent("copie-locale.bin") &&
                !Programme.DonneeAgent("archive-privee.bin"), "purge ciblée");
        }

        // Copies de documents d'une version d'essai : effacées à la désinstallation, rien d'autre.
        static void RestesCopie(string chemin)
        {
            string iaN = Directory.CreateDirectory(Path.Combine(chemin, "restes", "IA-N")).FullName;
            string agent = Directory.CreateDirectory(Path.Combine(iaN, "Agent")).FullName;
            string guid = Guid.NewGuid().ToString("N");
            foreach (string f in new[] { "copie-locale.bin", "copie-locale.bin." + guid + ".tmp", "etat.json", "copie-locale.bin.old" })
                File.WriteAllText(Path.Combine(agent, f), "synthétique");
            string rendu = Directory.CreateDirectory(Path.Combine(iaN, "Rendu")).FullName;
            File.WriteAllText(Path.Combine(rendu, "a.docx"), "synthétique");
            File.WriteAllText(Path.Combine(rendu, "b.pdf"), "synthétique");
            string reprise = Directory.CreateDirectory(Path.Combine(iaN, "reprise-" + guid)).FullName;
            File.WriteAllText(Path.Combine(reprise, "c.txt"), "synthétique");
            string tiers = Directory.CreateDirectory(Path.Combine(iaN, "Tiers")).FullName;
            File.WriteAllText(Path.Combine(tiers, "outil.exe"), "synthétique");
            string imbrique = Directory.CreateDirectory(Path.Combine(iaN, "Imbrique", "sous")).FullName;
            File.WriteAllText(Path.Combine(imbrique, "d.txt"), "synthétique");
            Exiger(Restes.Effacer(agent) == 4, "copie, temporaire et deux dossiers rendus effacés");
            Exiger(!File.Exists(Path.Combine(agent, "copie-locale.bin")) && File.Exists(Path.Combine(agent, "etat.json")) &&
                File.Exists(Path.Combine(agent, "copie-locale.bin.old")) && !Directory.Exists(rendu) && !Directory.Exists(reprise) &&
                Directory.Exists(tiers) && Directory.Exists(imbrique), "dossiers et fichiers tiers conservés");
            string ailleurs = Directory.CreateDirectory(Path.Combine(chemin, "ailleurs", "Donnees")).FullName;
            string voisin = Directory.CreateDirectory(Path.Combine(chemin, "ailleurs", "Voisin")).FullName;
            File.WriteAllText(Path.Combine(voisin, "e.txt"), "synthétique");
            Exiger(Restes.Effacer(ailleurs) == 0 && File.Exists(Path.Combine(voisin, "e.txt")), "hors de IA-N\\Agent : aucun dossier voisin touché");
        }

        static void Attribution()
        {
            const string appat = @"C:\Tests\appat.pdf", image = @"C:\Tests\editeur.exe";
            var t = DateTime.UtcNow;
            string xml = @"<Event><EventData><Data Name='ObjectType'>File</Data><Data Name='ObjectName'>" + appat +
                @"</Data><Data Name='ProcessName'>" + image + @"</Data><Data Name='ProcessId'>0x64</Data>" +
                @"<Data Name='AccessMask'>0x2</Data></EventData></Event>";
            var e = Processus.LirePreuve(xml, t, appat, t);
            Exiger(e != null && e.Pid == 100 && e.Image == image, "attribution synthétique 4663");
            Exiger(Processus.LirePreuve(xml, t, appat + ".autre", t) == null, "autre fichier");
            Exiger(Processus.LirePreuve(xml.Replace("0x2", "0x1"), t, appat, t) == null, "simple lecteur");
            Exiger(Processus.LirePreuve(xml, t.AddSeconds(-4), appat, t) == null, "écriture trop ancienne");
            Exiger(Processus.Correspond(e, 100, t.AddSeconds(-1), image, 1, false), "même processus");
            Exiger(!Processus.Correspond(e, 100, t.AddSeconds(1), image, 1, false), "PID réutilisé");
            Exiger(!Processus.Correspond(e, 100, t, image, 0, false), "session service");
            Exiger(!Processus.Correspond(e, 100, t, image, 1, true), "processus critique");
            Exiger(!Processus.Correspond(e, 100, t, image + ".autre", 1, false), "image différente");
            // Plafond de lecture du journal : la preuve trouvée est rendue, même après plus de 256 événements.
            var serie = new List<Processus.Ecriture>();
            for (int i = 0; i < 300; i++) serie.Add(i % 3 == 0 ? e : null);
            Exiger(Processus.Choisir(serie) == e, "preuve rendue au-delà de 256 événements");
            serie.Add(new Processus.Ecriture { Pid = 101, Image = image, Instant = t });
            Exiger(Processus.Choisir(serie) == null, "deux programmes : aucune attribution");
            var mesure = new Processus.Ecriture { Pid = 100, Image = image, Instant = t, Mesure = true };
            Exiger(Processus.Correspond(mesure, 100, t.AddSeconds(-1), image, 0, false), "mesure : session de service admise (0.4.1)");
            Exiger(!Processus.Correspond(mesure, 100, t, image, 0, true), "mesure : processus critique exclu");
        }

        // Mesure des écritures, sans audit Windows : un programme d'essai (copie de ce banc, non signée, hors de Windows)
        // tient et écrit un fichier ; il doit être désigné puis arrêté. Seul ce programme d'essai est arrêté.
        static void Mesure(string chemin)
        {
            string fichier = Path.Combine(chemin, "appat-mesure.pdf");
            File.WriteAllBytes(fichier, new byte[4096]);
            var depart = new ProcessStartInfo(Process.GetCurrentProcess().MainModule.FileName, "--ecrire \"" + fichier + "\"")
                { UseShellExecute = false, CreateNoWindow = true };
            using (var ecrivain = Process.Start(depart))
            {
                try
                {
                    var chrono = Stopwatch.StartNew();
                    int pid = 0;
                    while (pid != ecrivain.Id && chrono.ElapsedMilliseconds < 10000) { Thread.Sleep(200); pid = Processus.Mesurer(fichier); }
                    Exiger(pid == ecrivain.Id, "mesure : programme qui tient l'appât désigné sans audit");
                    var e = Processus.Identifier(fichier, DateTime.UtcNow, false);
                    Exiger(e != null && e.Mesure && e.Pid == ecrivain.Id, "identification par défaut = mesure");
                    string nom;
                    Exiger(Processus.Arreter(e, out nom) == "fait" && ecrivain.WaitForExit(8000), "programme d'essai arrêté");
                    Console.WriteLine("Mesure : désigné puis arrêté en {0} ms", chrono.ElapsedMilliseconds);
                }
                finally { if (!ecrivain.HasExited) ecrivain.Kill(); }
            }
        }

        static int Ecrire(string fichier)
        {
            using (var f = new FileStream(fichier, FileMode.Open, FileAccess.ReadWrite, FileShare.ReadWrite))
                for (int i = 0; i < 600; i++) { f.Position = 0; f.Write(new byte[4096], 0, 4096); f.Flush(true); Thread.Sleep(50); }
            return 0;
        }

        static void Politiques()
        {
            var serie = new List<object>();
            for (int i = 1; i <= 50; i++) Moteur.AjouterIncident(serie, new Objet { { "id", i } }, 1);
            Exiger(serie.Count == 20 && Json.Entier((Objet)serie[0], "id", 0) == 1 &&
                Json.Entier((Objet)serie[19], "id", 0) == 50, "isolement conservé après 50 incidents");
            Moteur.AjouterIncident(serie, new Objet { { "id", 51 } }, 0);
            Exiger(Json.Entier((Objet)serie[0], "id", 0) != 1, "ancien identifiant libéré");
            Exiger(!PareFeu.MemesPorts("139", "139,445") && PareFeu.MemesPorts("445, 139", "139,445"), "ports contrôlés");
            Exiger(!Defender.AsrCoherentes(new[] { "id" }, new byte[0]) &&
                !Defender.AsrCoherentes(null, new byte[1]) && Defender.AsrCoherentes(null, null), "lecture ASR incomplète");
            Exiger(!ControleDossier.ADesDroits(new System.Security.AccessControl.DirectorySecurity()) &&
                ControleDossier.ADesDroits(ControleDossier.Fermee(true)), "liste de droits vide refusée");
            var compteurs = new Dictionary<string, int>();
            for (int i = 0; i < 1000; i++) Observation.Compter(compteurs, "lot-" + i, 1);
            Observation.Compter(compteurs, "lot-0", int.MaxValue);
            Exiger(compteurs.Count == 512 && compteurs["lot-0"] == 100000, "compteurs hors ligne bornés");
            long[] locaux = { 7, 9 };
            const long T = 1800000000, R = T - 60;
            Exiger(PareFeu.Confirme(true, false, 9, 7, locaux, R, T), "isolement du même incident");
            Exiger(!PareFeu.Confirme(false, false, 9, 7, locaux, R, T), "pas de blocage sur serveur");
            Exiger(!PareFeu.Confirme(true, false, 9, 9, locaux, R, T), "acquittement");
            Exiger(!PareFeu.Confirme(true, false, 8, 7, locaux, R, T), "aucune preuve locale correspondante");
            Exiger(!PareFeu.Confirme(true, true, 9, 7, locaux, R, T), "lecture seule");
            Exiger(!PareFeu.Confirme(true, false, 0, 0, locaux, R, T), "aucune décision");
            Exiger(PareFeu.Confirme(true, false, 9, 7, locaux, T - PareFeu.SMB_SANS_BOX_S, T) &&
                !PareFeu.Confirme(true, false, 9, 7, locaux, T - PareFeu.SMB_SANS_BOX_S - 1, T) &&
                !PareFeu.Confirme(true, false, 9, 7, locaux, 0, T), "règle SMB retirée si la box ne répond plus depuis 1 h");
            var vieux = new List<object> { new Objet { { "id", 1 }, { "heure", T - 91 * 86400 } }, new Objet { { "id", 2 }, { "heure", T - 89 * 86400 } } };
            Exiger(Moteur.PurgerIncidents(vieux, T) && vieux.Count == 1 && !Moteur.PurgerIncidents(vieux, T), "incidents purgés après 90 jours");
            Exiger(PareFeu.RegleActive("IANagent-SMB-Bloquer", true, 1, 0, 6, int.MaxValue, "139,445"), "règle active");
            Exiger(!PareFeu.RegleActive("IANagent-SMB-Bloquer", false, 1, 0, 6, int.MaxValue, "139,445"), "règle désactivée");
            Exiger(!PareFeu.RegleActive("IANagent-SMB-Bloquer", true, 1, 1, 6, int.MaxValue, "139,445"), "autorisation ignorée");
            Exiger(!Defender.RenforcerCfa(1, true) && !Defender.RenforcerCfa(3, true) && !Defender.RenforcerCfa(-1, false),
                "aucune rétrogradation CFA");
            Exiger(Defender.RenforcerCfa(2, false) && Defender.RenforcerCfa(0, true), "CFA audit et blocage");
            Exiger(Reseau.Normaliser(new string('F', 64)).Length == 64 && Reseau.Normaliser(new string('F', 64) + "?") == "",
                "empreinte mal formée refusée");
        }

        static void Charge()
        {
            var audits = new List<object>();
            var incidents = new List<Objet>();
            var entrees = new List<Objet>();
            var outils = new List<Objet>();
            string exe = new string('x', 60) + ".exe";
            for (int i = 0; i < 50; i++)
            {
                audits.Add(new Objet { { "h", new string('b', 16) }, { "exe", exe }, { "regle", Defender.GUID_CFA } });
                entrees.Add(new Objet { { "ip", "192.168.100." + (100 + i) }, { "service", "netbios" }, { "n", 80000 } });
                if (i >= 20) continue;
                outils.Add(new Objet { { "outil", "screenconnect" }, { "evt", "premiere_fois" }, { "heure", 22 } });
                incidents.Add(new Objet { { "type", "appat_modifie" }, { "id", i + 1 }, { "lieu", "bureau" },
                    { "processus", exe }, { "arret", "non_tente" }, { "heure", 1111111111 } });
            }
            var corps = new Objet { { "etat", "compromis" }, { "seq", 18 }, { "incidents", incidents },
                { "prises_en_main", outils }, { "blocages", new List<Objet>(entrees) },
                { "apprentissage", new Objet { { "entrants", entrees }, { "asr_audit", audits } } } };
            int brut = Encoding.UTF8.GetByteCount(Json.Ecrire(corps));
            Exiger(brut > Reseau.TAILLE_MAX, "lot initial saturé");
            Moteur.Borner(corps);
            int taille = Encoding.UTF8.GetByteCount(Json.Ecrire(corps));
            Exiger(taille <= Reseau.TAILLE_MAX && audits.Count < 50, "lot borné en octets");
            Exiger(incidents.Count == 20 && Json.Entier(corps, "seq", 0) == 18 && (string)corps["etat"] == "compromis", "20 incidents préservés");
            var restant = new Dictionary<string, int> { { "192.168.100.100|netbios", 80003 } };
            Moteur.Deduire(restant, entrees);
            Exiger(restant["192.168.100.100|netbios"] == 3, "conservation des nouvelles observations");
            Console.WriteLine("Lot synthétique : {0} -> {1} octets, {2} incidents", brut, taille, incidents.Count);
        }

        public static int Main(string[] args)
        {
            if (args.Length == 2 && args[0] == "--ecrire") return Ecrire(args[1]);
            string dossier = Path.Combine(Path.GetTempPath(), "IAN-essai-" + Guid.NewGuid().ToString("N"));
            Environment.SetEnvironmentVariable("IANPF_AGENT_DOSSIER", dossier);
            Directory.CreateDirectory(dossier);
            try
            {
                Fenetres();
                Notifications(dossier);
                Attribution();
                Mesure(dossier);
                Politiques();
                Charge();
                RestesCopie(dossier);
                Console.WriteLine("{0} contrôles agent réussis.", ok);
                return 0;
            }
            catch (Exception e) { Console.Error.WriteLine(e); return 1; }
            finally { Directory.Delete(dossier, true); }
        }
    }
}
