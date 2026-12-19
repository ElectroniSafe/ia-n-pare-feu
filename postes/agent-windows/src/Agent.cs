// IA-N Agent — moteur du service : boucle unique (un fil), tâches cadencées, incident, battement de cœur.
// Consommation visée : < 30 Mo de mémoire, processeur ~0 au repos (un réveil par seconde, travail
// réel toutes les 5 s à 10 min ; surveillance des appâts par notifications du système, sans balayage).
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.ServiceProcess;
using System.Threading;

namespace IAN.Agent
{
    public class Moteur
    {
        readonly ManualResetEvent arret = new ManualResetEvent(false);
        readonly object verrouBattement = new object();
        readonly bool lectureSeule;
        EtatAgent etat;
        Reglages reg;
        Observation obs;
        Appats appats;
        Defender.Statut defender;
        PareFeu.Lecture pareFeu;
        string box = "", poste = "", empreinte = "", jeton = "";
        int port = 8444;
        bool pfOk;
        long posRefus = -1;
        readonly Dictionary<string, int> refus = new Dictionary<string, int>();
        public bool Appaire { get { return poste.Length > 0 && jeton.Length > 0; } }

        public Moteur(bool lectureSeule) { this.lectureSeule = lectureSeule; }

        public void Charger()
        {
            Dossiers.Preparer();
            var c = Json.LireFichier(Dossiers.Config);
            box = Json.Texte(c, "box", ""); poste = Json.Texte(c, "poste", ""); empreinte = Json.Texte(c, "empreinte", "");
            port = (int)Json.Entier(c, "port", 8444);
            // audit VPN-2 : adresse de la box revalidée à CHAQUE chargement (IPv4 privée ; 127.0.0.1 seulement en essai),
            // port et empreinte aussi : un config.json modifié ne dirige jamais l'agent (et son jeton) ailleurs
            bool essai = box == "127.0.0.1" && Environment.GetEnvironmentVariable("IANPF_AGENT_DOSSIER") != null;
            if ((!Outils.IpLan(box) && !essai) || port < 1024 || port > 65535 || Reseau.Normaliser(empreinte).Length != 64)
            {
                if (box.Length > 0 || poste.Length > 0) Journal.Evenement(Langues.T("config.refusee"), EventLogEntryType.Error, 21);
                box = ""; poste = ""; empreinte = ""; port = 8444;
            }
            else empreinte = Reseau.Normaliser(empreinte);
            Langues.Charger(Json.Texte(c, "langue", ""));
            jeton = Reseau.LireJeton();
            etat = EtatAgent.Charger();
            reg = Reglages.Depuis(Json.Objet(etat.D, "reglages"), null);
            obs = new Observation(etat);
            string pref = Json.Texte(etat.D, "prefixe_appats", "");
            if (pref.Length == 0) { pref = Appats.NouveauPrefixe(); etat.Mettre("prefixe_appats", pref); etat.Sauver(); }
            appats = new Appats(pref) { SurIncident = Incident, Amovibles = Environment.GetEnvironmentVariable("IANPF_SANS_AMOVIBLES") == null };
        }

        bool Apprentissage { get { return reg.ApprentissageFin == 0 || reg.ApprentissageFin > Outils.Maintenant(); } }

        public void Demarrer() { new Thread(Boucle) { IsBackground = true, Name = "IA-N Agent" }.Start(); }
        public void Arreter() { arret.Set(); if (appats != null) appats.Dispose(); }

        void Boucle()
        {
            Journal.Evenement(Langues.T("service.demarre", Programme.VERSION, poste.Length > 0 ? poste : "-"), EventLogEntryType.Information, 1);
            long t = 0;
            Tache(Entretien);
            Tache(Alleger);   // WMI et pare-feu chargés pour l'entretien : mémoire rendue tout de suite (essai VM : 46 Mo sinon)
            Tache(() => Battre());
            while (!arret.WaitOne(1000))
            {
                t++;
                if (t % 5 == 0) Tache(appats.ControlerAmovibles);
                if (t % 20 == 0 && Apprentissage) Tache(obs.Entrants);
                if (t % 30 == 0) Tache(() => obs.Processus(Apprentissage, reg.Outils, reg.Heures, reg.Jours));
                if (t % reg.Intervalle == 0) Tache(() => Battre());
                if (t % 600 == 0 || entretienDemande) { entretienDemande = false; Tache(Entretien); Tache(Alleger); }
                if (t % 3600 == 0) Tache(Alleger);
            }
        }

        static void Tache(Action a)
        {
            try { a(); } catch (Exception e) { Journal.Ecrire("tâche " + a.Method.Name + " : " + e.GetType().Name + " " + e.Message); }
        }

        static void Alleger()
        {
            GC.Collect();
            try { SetProcessWorkingSetSize(Process.GetCurrentProcess().Handle, (IntPtr)(-1), (IntPtr)(-1)); } catch { }
        }
        [DllImport("kernel32.dll")] static extern bool SetProcessWorkingSetSize(IntPtr p, IntPtr min, IntPtr max);

        /// <summary>Toutes les 10 min : appâts, Defender, pare-feu, journaux « audit » et refus.</summary>
        void Entretien()
        {
            appats.Entretenir();
            bool app = Apprentissage;
            // Defender
            long dernier = etat.Entier("asr_dernier", 0);
            var props = etat.ListeObj("asr_props");
            var carte = etat.Sous("asr_map");
            string moi = Process.GetCurrentProcess().MainModule.FileName;
            foreach (var a in Defender.LireAudits(ref dernier))
            {
                // l'agent lui-même n'est jamais proposé comme exception (une exclusion ASR vaut pour TOUTES les règles)
                if (string.Equals(a.Chemin, moi, StringComparison.OrdinalIgnoreCase)) continue;
                // détecté par Defender, ou réellement BLOQUÉ par Defender (1121/1123 : c'est Defender qui a eu raison) :
                // jamais proposé à l'autorisation (essai VM 07/12/2026 : rançongiciel bloqué proposé avec « Autoriser »)
                if (a.Detection) { NoterSuspect(a.Chemin); continue; }
                if (a.Bloque) continue;
                string h = Outils.Sha256Hex(a.Chemin.ToLowerInvariant()).Substring(0, 16);
                if (Suspect(h)) continue;   // fautif d'un incident
                if (!carte.ContainsKey(h)) { if (carte.Count < 500) carte[h] = a.Chemin; }
                bool deja = false;
                foreach (object o in props) { var d = o as Dictionary<string, object>; if (d != null && Json.Texte(d, "h", "") == h && Json.Texte(d, "regle", "") == a.Regle) deja = true; }
                if (!deja && props.Count < 50 && a.Regle.Length == 36)
                    props.Add(new Dictionary<string, object> { { "regle", a.Regle }, { "exe", Outils.NomFichierSur(a.Chemin) }, { "h", h } });
            }
            etat.Mettre("asr_dernier", dernier);
            if (!lectureSeule)
            {
                var apps = new List<string>(obs.CheminsOutils);   // outils de prise en main : jamais gênés par l'accès contrôlé
                // l'agent lui-même : il repose les appâts de Documents et Bureau, dossiers protégés (essai VM :
                // Defender 1124 « IA-N-Agent.exe » en audit, donc bloqué une fois l'accès contrôlé en « Bloquer »)
                apps.Add(moi);
                var exc = new List<string>();
                // une autorisation venue de la box n'est JAMAIS appliquée à un programme suspect (fautif d'un incident, détecté)
                foreach (string h in reg.AsrAutorises) { object p; if (!Suspect(h) && carte.TryGetValue(h, out p) && p is string) { exc.Add((string)p); apps.Add((string)p); } }
                string sig = Outils.Sha256Hex((app ? "A" : "B") + string.Join("|", apps) + "#" + string.Join("|", exc));
                if (sig != Json.Texte(etat.D, "def_sig", "") || t_def++ % 6 == 0)   // corrections au plus toutes les heures sinon
                {
                    var faits = Defender.Appliquer(app, apps, exc);
                    if (faits == null) faits = new List<string>();   // Defender pas prêt (démarrage) : signature non gardée
                    else etat.Mettre("def_sig", sig);
                    if (faits.Count > 0)
                    {
                        Journal.Evenement(Langues.T("defender.applique", string.Join(", ", faits)), EventLogEntryType.Information, 10);
                        relireDefender = true;   // Defender met quelques secondes à refléter un réglage : relu au battement suivant
                    }
                }
            }
            defender = Defender.Lire();
            // pare-feu
            pareFeu = PareFeu.Lire();
            if (!lectureSeule)
            {
                if (app)
                {
                    if (pareFeu.Regles > 0) { PareFeu.Retirer(); pareFeu = PareFeu.Lire(); }   // apprentissage prolongé
                    pfOk = true;
                }
                else
                {
                    string sig = PareFeu.Signature(PareFeu.Complement(reg.Permises()));
                    if (sig != Json.Texte(etat.D, "pf_sig", "") || pareFeu.Regles != PareFeu.SERVICES.Length)
                    {
                        string s2;
                        pfOk = PareFeu.Appliquer(reg.Permises(), out s2);
                        if (pfOk) { etat.Mettre("pf_sig", s2); Journal.Evenement(Langues.T("parefeu.applique", reg.Permises().Count), EventLogEntryType.Information, 20); }
                        pareFeu = PareFeu.Lire();
                    }
                    else pfOk = true;
                    if (!Json.Booleen(etat.D, "pf_journal", false)) { PareFeu.ActiverJournalRefus(); etat.Mettre("pf_journal", true); }
                    if (posRefus < 0) posRefus = etat.Entier("pf_pos", 0);
                    foreach (var kv in PareFeu.LireRefus(ref posRefus)) lock (refus) { int n; refus.TryGetValue(kv.Key, out n); refus[kv.Key] = n + kv.Value; }
                    etat.Mettre("pf_pos", posRefus);
                }
                if (pareFeu.Doublon) Journal.Ecrire(Langues.T("parefeu.doublon"));
            }
            etat.Sauver();
        }
        int t_def;
        volatile bool relireDefender, entretienDemande;

        // ------------------------------------------------------------ incident (appât touché)
        void Incident(string type, string lieu, string chemin)
        {
            // 1) la box est prévenue AVANT l'identification du fautif (jusqu'à 5 s) et son arrêt (jusqu'à 8 s) :
            //    essai VM 07/12/2026, isolement 13 à 15 s après le 1er appât touché quand l'alerte attendait l'arrêt
            long id = etat.Suivant("incident_seq");
            var inc = new Dictionary<string, object> {
                { "id", id }, { "type", type }, { "lieu", lieu }, { "processus", "" }, { "arret", "en_cours" }, { "heure", Outils.Maintenant() } };
            lock (etat.Verrou)
            {
                var l = etat.ListeObj("incidents");
                l.Add(inc);
                if (l.Count > 20) l.RemoveRange(0, l.Count - 20);
            }
            etat.Sauver();
            Battre();   // tout de suite : « compromis », la box isole le poste
            // 2) identification et arrêt, puis second battement : la box complète le même incident (même id)
            int pid = Processus.Identifier(chemin);
            string nom = "", resultat = "inconnu", cheminFautif = pid > 0 ? Processus.Chemin(pid) : "";
            if (pid > 0 && lectureSeule) { resultat = "non_tente"; nom = Outils.NomFichierSur(cheminFautif); }
            else if (pid > 0) resultat = Processus.Arreter(pid, Catalogue.TousLesExe(), out nom);
            // le fautif n'est JAMAIS proposé à l'autorisation (exclusion ASR / accès contrôlé) dans la box
            if (cheminFautif.Length > 0 && resultat != "liste_blanche" && resultat != "systeme") NoterSuspect(cheminFautif);
            lock (etat.Verrou) { inc["processus"] = nom; inc["arret"] = resultat; }
            etat.Sauver();
            string texte = Langues.T("incident.texte", nom.Length > 0 ? nom : Langues.T("incident.non_identifie"),
                                     Langues.T("incident.arret_" + resultat));
            Journal.Evenement(texte, EventLogEntryType.Error, 100);
            Battre();   // la box complète l'incident (nom du programme, arrêt)
            Prevenir(Langues.T("incident.titre"), texte);   // en dernier : ne retarde rien
        }

        /// <summary>Programmes désignés fautifs (incident) ou détectés par Defender : empreintes de chemin, bornées
        /// (50), persistantes. Jamais proposés à l'autorisation ni exclus de Defender, même si la box le demande.</summary>
        void NoterSuspect(string chemin)
        {
            string h = Outils.Sha256Hex(chemin.ToLowerInvariant()).Substring(0, 16);
            lock (etat.Verrou)
            {
                var l = etat.ListeObj("suspects");
                if (l.Contains(h)) return;
                l.Add(h);
                if (l.Count > 50) l.RemoveRange(0, l.Count - 50);
                // propositions déjà en attente pour ce programme : retirées
                etat.ListeObj("asr_props").RemoveAll(o => { var d = o as Dictionary<string, object>; return d != null && Json.Texte(d, "h", "") == h; });
            }
        }

        bool Suspect(string h)
        {
            lock (etat.Verrou) return etat.ListeObj("suspects").Contains(h);
        }

        /// <summary>Message à l'utilisateur de la session ouverte (le service n'a pas d'écran à lui).</summary>
        static void Prevenir(string titre, string texte)
        {
            try
            {
                int session = WTSGetActiveConsoleSessionId();
                if (session < 0) return;
                int rep;
                WTSSendMessage(IntPtr.Zero, session, titre, titre.Length * 2, texte, texte.Length * 2, 0x30 | 0x40000, 0, out rep, false);
            }
            catch { }
        }
        [DllImport("kernel32.dll")] static extern int WTSGetActiveConsoleSessionId();
        [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode)]
        static extern bool WTSSendMessage(IntPtr serveur, int session, string titre, int lt, string msg, int lm, int style, int delai, out int rep, bool attendre);

        // ------------------------------------------------------------ battement de cœur
        List<Dictionary<string, object>> IncidentsOuverts()
        {
            var r = new List<Dictionary<string, object>>();
            foreach (object o in etat.ListeObj("incidents"))
            {
                var d = o as Dictionary<string, object>;
                if (d != null && Json.Entier(d, "id", 0) > reg.Acquitte) r.Add(d);
            }
            return r;
        }

        void Vider()
        {
            lock (refus) refus.Clear();
            obs.PrendreEvenements(true);
            obs.PrendreEntrants(true);
            etat.ListeObj("asr_props").Clear();
        }

        public Dictionary<string, object> Corps()
        {
            var d = defender ?? Defender.Lire();
            var pf = pareFeu ?? PareFeu.Lire();
            var inc = IncidentsOuverts();
            var blocs = new List<Dictionary<string, object>>();
            lock (refus)
            {
                foreach (var kv in refus) { string[] p = kv.Key.Split('|'); if (blocs.Count < 50) blocs.Add(new Dictionary<string, object> { { "ip", p[0] }, { "service", p[1] }, { "n", kv.Value } }); }
            }
            var asr = new List<object>(etat.ListeObj("asr_props"));
            return new Dictionary<string, object> {
                { "v", 1 }, { "poste", poste }, { "seq", etat.Suivant("seq") },
                { "etat", inc.Count > 0 ? "compromis" : "sain" }, { "agent", Programme.VERSION },
                { "systeme", Environment.OSVersion.Version.Major + "." + Environment.OSVersion.Version.Minor + "." + Environment.OSVersion.Version.Build },
                { "defender", new Dictionary<string, object> {
                    { "temps_reel", d.TempsReel }, { "cloud", d.Cloud }, { "cfa", d.Cfa },
                    { "asr", new Dictionary<string, object> { { "bloque", d.AsrBloque }, { "audit", d.AsrAudit }, { "arret", d.AsrArret } } },
                    { "falsification", d.Falsification }, { "mode", d.Mode }, { "signatures_jours", d.SignaturesJours }, { "strategie", d.Strategie } } },
                { "pare_feu", new Dictionary<string, object> {
                    { "regles", Apprentissage ? "apprentissage" : pfOk && pf.Regles == PareFeu.SERVICES.Length ? "appliquees" : "erreur" },
                    { "profils_actifs", pf.ProfilsActifs }, { "doublon_script", pf.Doublon } } },
                { "appats", new Dictionary<string, object> { { "poses", appats.Poses }, { "surveilles", appats.Surveilles } } },
                { "incidents", inc },
                { "prises_en_main", obs.PrendreEvenements(false) },
                { "apprentissage", new Dictionary<string, object> {
                    { "entrants", Apprentissage ? obs.PrendreEntrants(false) : new List<Dictionary<string, object>>() },
                    { "asr_audit", asr }, { "outils_vus", obs.OutilsVus() } } },
                { "blocages", blocs } };
        }

        public bool Battre() { return Battre(true); }

        bool Battre(bool reessayer)
        {
            if (!Appaire) return false;
            bool rejeu = false;
            lock (verrouBattement)
            {
                try
                {
                    string vue;
                    if (relireDefender) { relireDefender = false; defender = Defender.Lire(); }
                    var corps = Corps();
                    var rep = Reseau.Poster(box, port, "/v1/battement", corps, jeton, empreinte, out vue);
                    Vider();   // ce qui vient d'être transmis
                    bool etaitCompromis = IncidentsOuverts().Count > 0;
                    bool avant = Apprentissage;
                    string permisesAvant = string.Join(",", reg.Permises());
                    reg = Reglages.Depuis(rep, reg);
                    // fin d'apprentissage ou liste d'adresses changée dans la box : appliqué dans la seconde,
                    // pas au prochain entretien (jusqu'à 10 min ; essai VM : « appliquées » annoncé sans aucune règle)
                    if (avant != Apprentissage || permisesAvant != string.Join(",", reg.Permises())) entretienDemande = true;
                    etat.Mettre("reglages", rep);
                    if (etaitCompromis && IncidentsOuverts().Count == 0)
                    {
                        Journal.Evenement(Langues.T("incident.acquitte"), EventLogEntryType.Information, 101);
                        entretienDemande = true;   // appâts reposés tout de suite (essai VM : Documents resté sans appât jusqu'à 10 min)
                    }
                    etat.Sauver();
                    return true;
                }
                catch (ErreurBox e)
                {
                    if (e.Code == 409 && e.Data.Contains("seq")) { etat.Mettre("seq", e.Data["seq"]); rejeu = true; }
                    Journal.Ecrire(e.Code == 401 ? Langues.T("jeton.refuse") : e.Code == -2 ? Langues.T("empreinte.refusee") : "battement : " + e.Code + " " + e.Message);
                    if (!rejeu || !reessayer) return false;
                }
                catch (Exception e) { Journal.Ecrire("battement : " + e.Message); return false; }
            }
            // compteur recalé sur celui de la box (état restauré, copie du disque…) : nouvel essai tout de suite,
            // sinon le poste reste muet un intervalle de plus (essai VM : isolé pour silence avec un délai court)
            return Battre(false);
        }

        /// <summary>Arrêt propre annoncé à la box (extinction, veille) : pas d'isolement pour silence.</summary>
        public void Annoncer(string raison)
        {
            if (!Appaire) return;
            try { string v; Reseau.Poster(box, port, "/v1/arret", new Dictionary<string, object> { { "v", 1 }, { "poste", poste }, { "raison", raison } }, jeton, empreinte, out v, 3000); }
            catch (Exception e) { Journal.Ecrire("arrêt propre non annoncé : " + e.Message); }
        }
    }

    public class ServiceAgent : ServiceBase
    {
        Moteur m;
        volatile bool extinction;

        public ServiceAgent()
        {
            ServiceName = "IANAgent";
            CanStop = true; CanShutdown = true; CanHandlePowerEvent = true; CanPauseAndContinue = false;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            m = new Moteur(false);
            m.Charger();
            m.Demarrer();
        }

        protected override void OnStop()
        {
            if (!extinction) { m.Annoncer("service"); Journal.Evenement(Langues.T("service.arrete"), EventLogEntryType.Warning, 2); }
            m.Arreter();
        }

        protected override void OnShutdown()
        {
            extinction = true;
            m.Annoncer("extinction");
            m.Arreter();
        }

        protected override bool OnPowerEvent(PowerBroadcastStatus s)
        {
            if (s == PowerBroadcastStatus.Suspend) m.Annoncer("veille");
            else if (s == PowerBroadcastStatus.ResumeSuspend || s == PowerBroadcastStatus.ResumeAutomatic)
                ThreadPool.QueueUserWorkItem(_ => { Thread.Sleep(15000); m.Battre(); });   // réseau revenu
            return true;
        }
    }
}
