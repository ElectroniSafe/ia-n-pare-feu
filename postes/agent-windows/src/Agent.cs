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
        readonly bool posteClient = PareFeu.EstPoste();
        readonly object verrouSmb = new object();
        bool? smbActif;
        int relances;
        EtatAgent etat;
        volatile Reglages reg;
        Observation obs;
        Appats appats;
        Defender.Statut defender;
        PareFeu.Lecture pareFeu;
        string box = "", poste = "", empreinte = "", jeton = "";
        int port = 8444;
        bool pfOk, auditArret;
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
            // adresse de la box revalidée à CHAQUE chargement (IPv4 privée ; 127.0.0.1 seulement en essai),
            // port et empreinte aussi : un config.json modifié ne dirige jamais l'agent (et son jeton) ailleurs
            bool essai = box == "127.0.0.1" && Environment.GetEnvironmentVariable("IANPF_AGENT_DOSSIER") != null;
            if ((!Outils.IpLan(box) && !essai) || port < 1024 || port > 65535 || Reseau.Normaliser(empreinte).Length != 64)
            {
                if (box.Length > 0 || poste.Length > 0) Journal.Evenement(Langues.T("config.refusee"), EventLogEntryType.Error, 21);
                box = ""; poste = ""; empreinte = ""; port = 8444;
            }
            else empreinte = Reseau.Normaliser(empreinte);
            Langues.Charger(Json.Texte(c, "langue", ""));
            // Complément facultatif à la mesure des écritures : preuve lue dans l'audit Windows (4663). Éteint par défaut ;
            // l'administrateur l'active ici après avoir lui-même réglé l'audit. L'agent ne touche jamais à l'audit.
            auditArret = Json.Booleen(c, "arret_audit", false);
            jeton = Reseau.LireJeton();
            etat = EtatAgent.Charger();
            lock (etat.Verrou) etat.D.Remove("asr_map");   // plus de correspondance empreinte → chemin en clair
            reg = Reglages.Depuis(Json.Objet(etat.D, "reglages"), null);
            reg.Reponse = etat.Entier("reglages_recus", 0);
            Rafale.Regler(reg.RafaleSeuil, reg.RafaleFenetreS);
            if (IncidentsOuverts().Count > 0) relances = 6;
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
                bool urgent = t % 10 == 0 && Volatile.Read(ref relances) > 0;
                if (urgent) Interlocked.Decrement(ref relances);
                if (t % reg.Intervalle == 0 || urgent) Tache(() => Battre());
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
            lock (etat.Verrou)
                if (PurgerIncidents(etat.ListeObj("incidents"), Outils.Maintenant())) etat.Sauver();
            appats.Entretenir();
            bool app = Apprentissage;
            // Defender
            long dernier = etat.Entier("asr_dernier", 0);
            var props = etat.ListeObj("asr_props");
            string moi = Process.GetCurrentProcess().MainModule.FileName;
            foreach (var a in Defender.LireAudits(ref dernier))
            {
                // l'agent lui-même n'est jamais proposé comme exception (une exclusion ASR vaut pour TOUTES les règles)
                if (string.Equals(a.Chemin, moi, StringComparison.OrdinalIgnoreCase)) continue;
                // détecté par Defender, ou réellement BLOQUÉ par Defender (1121/1123 : c'est Defender qui a eu raison) :
                // jamais proposé à l'autorisation (un rançongiciel bloqué ne doit jamais apparaître comme programme à autoriser)
                if (a.Detection || a.Bloque) { NoterSuspect(a.Chemin); continue; }
                string h = Outils.Sha256Hex(a.Chemin.ToLowerInvariant()).Substring(0, 16);
                lock (etat.Verrou)
                {
                    if (Suspect(h) || props.Count >= 50 || a.Regle.Length != 36) continue;
                    bool deja = props.Exists(o => {
                        var d = o as Dictionary<string, object>;
                        return d != null && Json.Texte(d, "h", "") == h && Json.Texte(d, "regle", "") == a.Regle;
                    });
                    if (!deja) props.Add(new Dictionary<string, object> { { "regle", a.Regle }, { "exe", Outils.NomFichierSur(a.Chemin) }, { "h", h } });
                }
            }
            etat.Mettre("asr_dernier", dernier);
            if (!lectureSeule)
            {
                string sig = Outils.Sha256Hex((app ? "A" : "B") + moi);
                if (sig != Json.Texte(etat.D, "def_sig", "") || t_def++ % 6 == 0)   // corrections au plus toutes les heures sinon
                {
                    var faits = Defender.Appliquer(app, moi);
                    if (faits == null) { faits = new List<string>(); t_def = 0; }   // Defender pas prêt (démarrage) : signature non gardée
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
            if (!lectureSeule && posteClient)
            {
                lock (verrouSmb) smbActif = pareFeu.SmbBloque;
                ActualiserIsolement();
                if (app)
                {
                    if (pareFeu.Regles > 0) { PareFeu.Retirer(); pareFeu = PareFeu.Lire(); }   // apprentissage prolongé
                    pfOk = true;
                }
                else
                {
                    string sig = PareFeu.Signature(PareFeu.Complement(reg.Permises()));
                    if (sig != Json.Texte(etat.D, "pf_sig", "") || pareFeu.Actives != PareFeu.SERVICES.Length)
                    {
                        string s2;
                        pfOk = PareFeu.Appliquer(reg.Permises(), out s2);
                        if (pfOk) { etat.Mettre("pf_sig", s2); Journal.Evenement(Langues.T("parefeu.applique", reg.Permises().Count), EventLogEntryType.Information, 20); }
                        pareFeu = PareFeu.Lire();
                    }
                    else pfOk = true;
                    if (!Json.Booleen(etat.D, "pf_journal", false)) { PareFeu.ActiverJournalRefus(); etat.Mettre("pf_journal", true); }
                    if (posRefus < 0) posRefus = etat.Entier("pf_pos", 0);
                    foreach (var kv in PareFeu.LireRefus(ref posRefus)) lock (refus) Observation.Compter(refus, kv.Key, kv.Value);
                    etat.Mettre("pf_pos", posRefus);
                }
                if (pareFeu.Doublon) Journal.Ecrire(Langues.T("parefeu.doublon"));
            }
            etat.Sauver();
        }
        int t_def;
        volatile bool relireDefender, entretienDemande;

        void ActualiserIsolement()
        {
            if (lectureSeule || !posteClient) return;
            lock (verrouSmb)
            {
                var configuration = reg;
                var locaux = IncidentsOuverts().ConvertAll(i => Json.Entier(i, "id", 0));
                bool voulu = PareFeu.Confirme(posteClient, lectureSeule, configuration.Isolement, configuration.Acquitte, locaux,
                                              configuration.Reponse, Outils.Maintenant());
                if (smbActif == voulu) return;
                if (PareFeu.IsolerSmb(voulu)) smbActif = voulu;
                else Journal.Evenement("IA-N SMB : échec du changement de règle.", EventLogEntryType.Warning, 104);
            }
        }

        internal const long INCIDENTS_JOURS = 90;

        /// <summary>Durée de conservation des incidents sur le poste : 90 jours, comme sur la box. Vrai si retrait.</summary>
        internal static bool PurgerIncidents(List<object> l, long maintenant)
        {
            return l.RemoveAll(o => {
                var d = o as Dictionary<string, object>;
                return d == null || maintenant - Json.Entier(d, "heure", 0) > INCIDENTS_JOURS * 86400;
            }) > 0;
        }

        internal static void AjouterIncident(List<object> l, Dictionary<string, object> inc, long isole)
        {
            l.Add(inc);
            // Conserver l'identifiant confirmé par la box jusqu'à la libération, même après 20 alertes.
            while (l.Count > 20)
            {
                var premier = l[0] as Dictionary<string, object>;
                l.RemoveAt(isole > 0 && Json.Entier(premier, "id", 0) == isole ? 1 : 0);
            }
        }

        // L'envoi et l'attribution sont indépendants : ne jamais attendre une réponse réseau pour réagir.
        void Incident(string type, string lieu, string chemin)
        {
            if (arret.WaitOne(0)) return;
            DateTime maintenant = DateTime.UtcNow;
            bool rafale = type == Rafale.Type;
            string resultat = rafale ? "non_tente" : "inconnu", nom = "";
            var inc = new Dictionary<string, object> {
                { "type", type }, { "lieu", lieu }, { "processus", "" },
                { "arret", rafale ? "non_tente" : "en_cours" }, { "heure", Outils.Maintenant() } };
            lock (etat.Verrou)
            {
                inc["id"] = etat.Suivant("incident_seq");
                AjouterIncident(etat.ListeObj("incidents"), inc, reg.Isolement);
                etat.Sauver();
            }
            Interlocked.Exchange(ref relances, 6);
            ThreadPool.QueueUserWorkItem(_ => Tache(() => Battre()));
            if (!rafale)
            {
                try
                {
                    var preuve = Processus.Identifier(chemin, maintenant, auditArret);
                    if (lectureSeule) resultat = "non_tente";
                    else if (preuve != null)
                    {
                        resultat = Processus.Arreter(preuve, out nom);
                        if (nom.Length > 0 && resultat != "systeme") NoterSuspect(preuve.Image);
                    }
                }
                catch (Exception e) { Journal.Ecrire("attribution : " + e.GetType().Name); }
                lock (etat.Verrou) { inc["processus"] = nom; inc["arret"] = resultat; etat.Sauver(); }
            }
            if (rafale)
            {
                // Renommages en série : simple alerte envoyée à la box. Aucune fenêtre, aucun message « rançongiciel »
                // à l'utilisateur, aucune action locale ; la box seule peut décider d'isoler (signaux convergents).
                Journal.Evenement(Langues.T("rafale.journal"), EventLogEntryType.Warning, 105);
            }
            else
            {
                string texte = Langues.T("incident.texte", nom.Length > 0 ? nom : Langues.T("incident.non_identifie"),
                                         Langues.T("incident.arret_" + resultat));
                Journal.Evenement(type + " : " + texte, EventLogEntryType.Error, 100);
                Prevenir(Langues.T("incident.titre"), texte);
            }
            // Deuxième battement : résultat local et confirmation éventuelle de l'isolement par le surveillant.
            if (!arret.WaitOne(1500)) Battre();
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
            lock (etat.Verrou) foreach (object o in etat.ListeObj("incidents"))
            {
                var d = o as Dictionary<string, object>;
                if (d != null && Json.Entier(d, "id", 0) > reg.Acquitte) r.Add(new Dictionary<string, object>(d));
            }
            return r;
        }

        // Les incidents et le numéro de séquence sont prioritaires. Réduire les lots d'observation,
        // sans retirer de la file ce qui n'a pas été envoyé.
        internal static void Borner(Dictionary<string, object> corps)
        {
            var a = Json.Objet(corps, "apprentissage");
            foreach (var lot in new[] { a["asr_audit"], corps["blocages"], a["entrants"], corps["prises_en_main"] })
            {
                var l = (System.Collections.IList)lot;
                while (System.Text.Encoding.UTF8.GetByteCount(Json.Ecrire(corps)) > Reseau.TAILLE_MAX)
                {
                    if (l.Count == 0) break;
                    int n = (l.Count + 1) / 2;
                    while (n-- > 0) l.RemoveAt(l.Count - 1);
                }
                if (l.Count > 0) return;
            }
        }

        internal static void Deduire(Dictionary<string, int> compteurs, List<Dictionary<string, object>> recus)
        {
            foreach (var d in recus)
            {
                string cle = (string)d["ip"] + "|" + (string)d["service"];
                int n;
                if (!compteurs.TryGetValue(cle, out n)) continue;
                n -= (int)d["n"];
                if (n <= 0) compteurs.Remove(cle); else compteurs[cle] = n;
            }
        }

        void ConfirmerEnvoi(Dictionary<string, object> corps)
        {
            var a = Json.Objet(corps, "apprentissage");
            lock (refus) Deduire(refus, (List<Dictionary<string, object>>)corps["blocages"]);
            obs.Confirmer((List<Dictionary<string, object>>)a["entrants"], (List<Dictionary<string, object>>)corps["prises_en_main"]);
            lock (etat.Verrou)
                foreach (object o in (List<object>)a["asr_audit"])
                {
                    var e = (Dictionary<string, object>)o;
                    etat.ListeObj("asr_props").RemoveAll(x => {
                        var d = x as Dictionary<string, object>;
                        return d != null && Json.Texte(d, "regle", "") == (string)e["regle"] && Json.Texte(d, "exe", "") == (string)e["exe"];
                    });
                }
        }

        public Dictionary<string, object> Corps()
        {
            var d = defender ?? Defender.Lire();
            var pf = pareFeu ?? PareFeu.Lire();
            var inc = IncidentsOuverts();
            var blocs = new List<Dictionary<string, object>>();
            lock (refus)
            {
                foreach (var kv in refus) { if (blocs.Count == 50) break; string[] p = kv.Key.Split('|'); blocs.Add(new Dictionary<string, object> { { "ip", p[0] }, { "service", p[1] }, { "n", kv.Value } }); }
            }
            // Règles ASR en audit : règle et nom du programme seulement. L'empreinte de chemin (« h ») reste sur le poste
            // (dédoublonnage local, programmes suspects) : la box n'en a aucun usage et ne la reçoit plus.
            var asr = new List<object>();
            lock (etat.Verrou)
                foreach (object o in etat.ListeObj("asr_props"))
                {
                    var p = o as Dictionary<string, object>;
                    if (p != null) asr.Add(new Dictionary<string, object> { { "regle", Json.Texte(p, "regle", "") }, { "exe", Json.Texte(p, "exe", "") } });
                }
            return new Dictionary<string, object> {
                { "v", 1 }, { "poste", poste }, { "seq", etat.Suivant("seq") },
                { "etat", inc.Count > 0 ? "compromis" : "sain" }, { "agent", Programme.VERSION },
                { "systeme", Environment.OSVersion.Version.Major + "." + Environment.OSVersion.Version.Minor + "." + Environment.OSVersion.Version.Build },
                { "defender", new Dictionary<string, object> {
                    { "temps_reel", d.TempsReel }, { "cloud", d.Cloud }, { "cfa", d.Cfa },
                    { "asr", new Dictionary<string, object> { { "bloque", d.AsrBloque }, { "audit", d.AsrAudit }, { "arret", d.AsrArret } } },
                    { "falsification", d.Falsification }, { "mode", d.Mode }, { "signatures_jours", d.SignaturesJours }, { "strategie", d.Strategie } } },
                { "pare_feu", new Dictionary<string, object> {
                    { "regles", !posteClient ? "serveur" : Apprentissage ? "apprentissage" : pfOk && pf.Actives == PareFeu.SERVICES.Length ? "appliquees" : "erreur" },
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
                    Borner(corps);
                    var rep = Reseau.Poster(box, port, "/v1/battement", corps, jeton, empreinte, out vue);
                    ConfirmerEnvoi(corps);
                    bool etaitCompromis = IncidentsOuverts().Count > 0;
                    bool avant = Apprentissage;
                    string permisesAvant = string.Join(",", reg.Permises());
                    reg = Reglages.Depuis(rep, reg);
                    reg.Reponse = Outils.Maintenant();
                    etat.Mettre("reglages_recus", reg.Reponse);
                    Rafale.Regler(reg.RafaleSeuil, reg.RafaleFenetreS);
                    // fin d'apprentissage ou liste d'adresses changée dans la box : appliqué dans la seconde,
                    // pas au prochain entretien (jusqu'à 10 min ; essai VM : « appliquées » annoncé sans aucune règle)
                    if (avant != Apprentissage || permisesAvant != string.Join(",", reg.Permises())) entretienDemande = true;
                    etat.Mettre("reglages", rep);
                    bool ouvert = IncidentsOuverts().Count > 0;
                    if (!ouvert) Interlocked.Exchange(ref relances, 0);
                    ActualiserIsolement();
                    if (etaitCompromis && !ouvert)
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
