// IA-N Agent pour postes Windows — point d'entrée.
//   IA-N-Agent.exe                         (lancé par le Gestionnaire de services : service « IANAgent »)
//   IA-N-Agent.exe --version
//   IA-N-Agent.exe --appairer <box> <code> [--empreinte <sha256>] [--nom <nom>] [--port 8444] [--langue fr]
//   IA-N-Agent.exe --etat                  état en LECTURE SEULE (Defender, pare-feu, appairage) ; ne change rien
//   IA-N-Agent.exe --essai-reseau          un battement avec l'état lu (lecture seule) ; ne change rien au poste
//   IA-N-Agent.exe --retirer-regles        retire les règles « IA-N Agent » du Pare-feu Windows (désinstallation)
//   IA-N-Agent.exe --nettoyer [--purger]   désinstallation : règles, appâts, autorisation de l'agent dans l'accès
//                                          contrôlé ; --purger efface aussi C:\ProgramData\IA-N\Agent
//   IA-N-Agent.exe --console               fait tourner l'agent au premier plan (VM d'essai seulement : il AGIT)
//   IA-N-Agent.exe --preparer-dossier [D]  installation (MSI, script) : crée le dossier de données FERMÉ s'il n'existe
//                                          pas, sinon le CONTRÔLE ; code 3 = refusé (audit VPN-2). D : essais seulement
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
        public const string VERSION = "0.4.0";

        static string Option(string[] a, string nom, string defaut)
        {
            for (int i = 0; i < a.Length - 1; i++) if (a[i] == nom) return a[i + 1];
            return defaut;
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
                    case "--appairer":
                        if (args.Length < 3) { Console.Error.WriteLine("usage : --appairer <box> <code> [--empreinte X] [--nom N] [--port P] [--langue L]"); return 2; }
                        bool essai = args[1] == "127.0.0.1" && Environment.GetEnvironmentVariable("IANPF_AGENT_DOSSIER") != null;
                        if (!Outils.IpLan(args[1]) && !essai) { Console.Error.WriteLine("adresse de box invalide (IPv4 privée attendue)"); return 2; }
                        int port;
                        if (!int.TryParse(Option(args, "--port", "8444"), out port) || port < 1024 || port > 65535) return 2;
                        Langues.Charger(Option(args, "--langue", ""));
                        // revue de sécurité n° 27 (16/12) : une empreinte DONNÉE mais mal formée était ramenée à « aucune »
                        // (tout certificat accepté) ; elle est maintenant refusée avant tout contact avec la box
                        string empreinte = Option(args, "--empreinte", "");
                        if (empreinte.Length > 0 && Reseau.Normaliser(empreinte).Length == 0)
                        { Console.Error.WriteLine("empreinte du certificat invalide (SHA-256 : 64 chiffres hexadécimaux attendus)"); return 2; }
                        Reseau.Appairer(args[1], port, args[2], empreinte, Option(args, "--nom", ""), Option(args, "--langue", ""));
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
                        // (jeton, état, journal). Les réglages Defender (bons réglages) restent. Ne lève jamais d'erreur.
                        Console.WriteLine(PareFeu.Retirer() + " règle(s) « IA-N Agent » retirée(s).");
                        Console.WriteLine(Appats.RetirerTous() + " appât(s) retiré(s).");
                        try { Defender.RetirerAppliAutorisee(Process.GetCurrentProcess().MainModule.FileName); } catch { }
                        if (Array.IndexOf(args, "--purger") > 0 && Environment.GetEnvironmentVariable("IANPF_AGENT_DOSSIER") == null)
                        {
                            try { if (System.IO.Directory.Exists(Dossiers.Racine)) System.IO.Directory.Delete(Dossiers.Racine, true); Console.WriteLine("données effacées."); }
                            catch (Exception e) { Console.WriteLine("données non effacées : " + e.Message); }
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
