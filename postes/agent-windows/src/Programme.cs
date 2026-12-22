// IA-N Agent pour postes Windows — point d'entrée.
//   IA-N-Agent.exe                         (lancé par le Gestionnaire de services : service « IANAgent »)
//   IA-N-Agent.exe --version
//   IA-N-Agent.exe --copier-documents <dossier> | --restaurer-copie <nouveau-dossier> | --supprimer-copie
//   IA-N-Agent.exe --appairer <box> --code-stdin --empreinte <sha256> (script signé)
//   IA-N-Agent.exe --appairer <box> <code> [--empreinte <sha256>] [--nom <nom>] [--port 8444] [--langue fr]
//   IA-N-Agent.exe --etat                  état en LECTURE SEULE (Defender, pare-feu, appairage) ; ne change rien
//   IA-N-Agent.exe --essai-reseau          un battement avec l'état lu (lecture seule) ; ne change rien au poste
//   IA-N-Agent.exe --retirer-regles        retire les règles « IA-N Agent » du Pare-feu Windows (désinstallation)
//   IA-N-Agent.exe --nettoyer [--purger]   désinstallation : règles, appâts, autorisation de l'agent dans l'accès
//                                          contrôlé ; --purger efface aussi C:\ProgramData\IA-N\Agent
//   IA-N-Agent.exe --console               fait tourner l'agent au premier plan (VM d'essai seulement : il AGIT)
//   IA-N-Agent.exe --preparer-dossier [D]  installation (MSI, script) : crée le dossier de données FERMÉ s'il n'existe
//                                          pas, sinon le CONTRÔLE ; code 3 = refusé. D : essais seulement
//   IA-N-Agent.exe --verifier-dossier [D]  contrôle en lecture seule (propriétaire, liste d'accès, liens, fichiers)
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.ServiceProcess;

namespace IAN.Agent
{
    public static class Programme
    {
        public const string VERSION = "0.4.2";

        static string Option(string[] a, string nom, string defaut)
        {
            for (int i = 0; i < a.Length - 1; i++) if (a[i] == nom) return a[i + 1];
            return defaut;
        }

        internal static bool DonneeAgent(string nom)
        {
            switch (nom)
            {
                case "config.json": case "config.json.tmp": case "etat.json": case "etat.json.tmp":
                case "jeton.bin": case "agent.log": case "agent.log.1": case "copie-locale.bin": return true;
                default: return false;
            }
        }

        public static int Main(string[] args)
        {
            if (args.Length == 0)
            {
                if (Environment.UserInteractive) { Console.WriteLine("IA-N Agent " + VERSION + " : voir --etat, --appairer, --version."); return 2; }
                ServiceBase.Run(new ServiceAgent());
                return 0;
            }
            Journal.Console_ = true;
            try
            {
                switch (args[0])
                {
                    case "--preparer-dossier":
                    case "--verifier-dossier":
                    {
                        string d = args.Length > 1 ? args[1] : Dossiers.Racine;
                        string raison = args[0] == "--preparer-dossier" ? ControleDossier.PreparerEtVerifier(d) : ControleDossier.Verifier(d);
                        if (raison.Length == 0) { Console.WriteLine("dossier sûr : " + d); return 0; }
                        Console.Error.WriteLine("REFUS : " + d + " : " + raison);
                        if (args.Length == 1)
                            try { System.Diagnostics.EventLog.WriteEntry("IA-N Agent", "Dossier de données refusé : " + d + " : " + raison, EventLogEntryType.Error, 20); } catch { }
                        return 3;
                    }
                    case "--version":
                        Console.WriteLine("IA-N Agent " + VERSION + " (GPL-3.0-or-later)");
                        return 0;
                    case "--copier-documents":
                        if (args.Length != 2) return 2;
                        Console.WriteLine(CopieLocale.Creer(args[1]) + " document(s) copié(s) sur ce poste.");
                        return 0;
                    case "--restaurer-copie":
                        if (args.Length != 2) return 2;
                        Console.WriteLine(CopieLocale.Restaurer(args[1]) + " document(s) restauré(s) hors place.");
                        return 0;
                    case "--supprimer-copie":
                        if (args.Length != 1) return 2;
                        CopieLocale.Supprimer();
                        return 0;
                    case "--appairer":
                        if (args.Length < 3) { Console.Error.WriteLine("usage : --appairer <box> <code> [--empreinte X] [--nom N] [--port P] [--langue L]"); return 2; }
                        bool essai = args[1] == "127.0.0.1" && Environment.GetEnvironmentVariable("IANPF_AGENT_DOSSIER") != null;
                        if (!Outils.IpLan(args[1]) && !essai) { Console.Error.WriteLine("adresse de box invalide (IPv4 privée attendue)"); return 2; }
                        int port;
                        if (!int.TryParse(Option(args, "--port", "8444"), out port) || port < 1024 || port > 65535) return 2;
                        Langues.Charger(Option(args, "--langue", ""));
                        // 16/12/2026 : une empreinte DONNÉE mais mal formée était ramenée à « aucune »
                        // (tout certificat accepté) ; elle est maintenant refusée avant tout contact avec la box
                        string empreinte = Option(args, "--empreinte", "");
                        if (empreinte.Length > 0 && Reseau.Normaliser(empreinte).Length == 0)
                        { Console.Error.WriteLine("empreinte du certificat invalide (SHA-256 : 64 chiffres hexadécimaux attendus)"); return 2; }
                        if (args[2] == "--code-stdin")
                        {
                            if (!Console.IsInputRedirected || empreinte.Length == 0) return 2;
                            string code = Console.ReadLine();
                            if (string.IsNullOrEmpty(code) || code.Length > 20) return 2;
                            Reseau.Appairer(args[1], port, code, empreinte, Option(args, "--nom", ""), Option(args, "--langue", ""));
                        }
                        else Reseau.Appairer(args[1], port, args[2], empreinte, Option(args, "--nom", ""), Option(args, "--langue", ""));
                        Console.WriteLine(Langues.T("appairage.ok", Json.Texte(Json.LireFichier(Dossiers.Config), "poste", "?")));
                        return 0;
                    case "--etat":
                        return Etat();
                    case "--essai-reseau":
                    {
                        var m = new Moteur(true);
                        m.Charger();
                        if (!m.Appaire) { Console.Error.WriteLine("non appairé"); return 1; }
                        Console.WriteLine(Json.Ecrire(m.Corps()));
                        bool ok = m.Battre();
                        Console.WriteLine(ok ? "battement : OK" : "battement : ÉCHEC (voir ci-dessus)");
                        return ok ? 0 : 1;
                    }
                    case "--retirer-regles":
                        Console.WriteLine(PareFeu.Retirer() + " règle(s) « IA-N Agent » retirée(s).");
                        return 0;
                    case "--nettoyer":
                    {
                        // désinstallation (MSI ou desinstaller-agent.ps1), service DÉJÀ arrêté : règles du pare-feu, appâts,
                        // autorisation de l'agent dans l'accès contrôlé ; --purger efface aussi le dossier de données
                        // Ne jamais lancer la purge récursive sur un dossier non contrôlé ou redirigé.
                        if (Environment.GetEnvironmentVariable("IANPF_AGENT_DOSSIER") != null) return 3;
                        bool purge = Array.IndexOf(args, "--purger") > 0;
                        string prefixe = "";
                        if (System.IO.Directory.Exists(Dossiers.Racine))
                        {
                            string refus = ControleDossier.Verifier(Dossiers.Racine);
                            if (refus.Length > 0) throw new DossierNonSur(Dossiers.Racine, refus);
                            prefixe = Json.Texte(Json.LireFichier(Dossiers.Etat), "prefixe_appats", "");
                            if (purge)
                                foreach (string f in System.IO.Directory.GetFiles(Dossiers.Racine))
                                    if (!DonneeAgent(System.IO.Path.GetFileName(f)))
                                        throw new DossierNonSur(Dossiers.Racine, "Fichier étranger conservé, purge refusée.");
                        }
                        Console.WriteLine(PareFeu.Retirer(true) + " règle(s) IA-N retirée(s).");
                        Console.WriteLine(Appats.RetirerTous(prefixe) + " appât(s) retiré(s).");
                        if (!Defender.RetirerAppliAutorisee(Process.GetCurrentProcess().MainModule.FileName))
                        {
                            Console.Error.WriteLine("Vérifier le retrait de l'agent des applications autorisées de Defender.");
                            return 1;
                        }
                        if (purge && System.IO.Directory.Exists(Dossiers.Racine))
                        {
                            foreach (string f in System.IO.Directory.GetFiles(Dossiers.Racine))
                                if (DonneeAgent(System.IO.Path.GetFileName(f))) System.IO.File.Delete(f);
                            System.IO.Directory.Delete(Dossiers.Racine, false);
                            Console.WriteLine("Données, y compris la copie locale éventuelle, effacées.");
                        }
                        return 0;
                    }
                    case "--console":
                    {
                        Console.WriteLine("ATTENTION : l'agent AGIT (Defender, pare-feu, appâts). Réservé à une VM d'essai. Entrée pour arrêter.");
                        var m = new Moteur(false);
                        m.Charger();
                        m.Demarrer();
                        Console.ReadLine();
                        m.Annoncer("service");
                        m.Arreter();
                        return 0;
                    }
                }
                Console.Error.WriteLine("option inconnue : " + args[0]);
                return 2;
            }
            catch (ErreurBox e) { Console.Error.WriteLine("box : " + e.Code + " " + e.Message); return 1; }
            catch (DossierNonSur e) { Console.Error.WriteLine("REFUS dossier de données : " + e.Message); return 3; }
            catch (Exception e) { Console.Error.WriteLine(e.GetType().Name + " : " + e.Message); return 1; }
        }

        /// <summary>Lecture seule : rien n'est modifié sur le poste.</summary>
        static int Etat()
        {
            var c = Json.LireFichier(Dossiers.Config);
            Langues.Charger(Json.Texte(c, "langue", ""));
            var t0 = DateTime.UtcNow;
            var d = Defender.Lire();
            var p = PareFeu.Lire();
            var outils = new List<string>();
            foreach (var pr in Process.GetProcesses()) using (pr) { string o = Catalogue.OutilDe(pr.ProcessName + ".exe"); if (o != null && !outils.Contains(o)) outils.Add(o); }
            Console.WriteLine(Json.Ecrire(new Dictionary<string, object> {
                { "agent", VERSION },
                { "appairage", new Dictionary<string, object> { { "box", Json.Texte(c, "box", "") }, { "poste", Json.Texte(c, "poste", "") },
                    { "empreinte", Json.Texte(c, "empreinte", "") }, { "jeton_present", System.IO.File.Exists(Dossiers.Jeton) } } },
                { "defender", new Dictionary<string, object> { { "mode", d.Mode }, { "temps_reel", d.TempsReel }, { "cloud", d.Cloud },
                    { "cfa", d.Cfa }, { "asr_bloque", d.AsrBloque }, { "asr_audit", d.AsrAudit }, { "asr_arret", d.AsrArret },
                    { "falsification", d.Falsification }, { "signatures_jours", d.SignaturesJours }, { "strategie", d.Strategie } } },
                { "pare_feu", new Dictionary<string, object> { { "profils_actifs", p.ProfilsActifs }, { "regles_ian_agent", p.Regles },
                    { "doublon_script", p.Doublon } } },
                { "prises_en_main_en_cours", outils },
                { "duree_ms", (int)(DateTime.UtcNow - t0).TotalMilliseconds },
                { "memoire_mo", Process.GetCurrentProcess().WorkingSet64 / 1048576 },
                { "memoire_max_mo", Process.GetCurrentProcess().PeakWorkingSet64 / 1048576 } }));
            if (d.Falsification == false) Console.WriteLine(Langues.T("defender.falsification_off"));
            return 0;
        }
    }
}
