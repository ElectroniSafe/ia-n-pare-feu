// IA-N Agent — appâts locaux et surveillance des renommages. Aucun contenu de document lu.
// Les alertes ne transmettent ni les noms de documents ni les chemins.
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;

namespace IAN.Agent
{
    public class Appats : IDisposable
    {
        static readonly string[] NOMS = { "0000-Comptabilite.xlsx", "0000-Contrats.docx", "0000-Scan.pdf" };
        readonly string prefixe;
        readonly Dictionary<string, FileSystemWatcher> veilleurs = new Dictionary<string, FileSystemWatcher>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, string> lieux = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly object verrou = new object();
        readonly Dictionary<string, string> aReprendre = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, long> marques = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, long> autoCrees = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        readonly Stopwatch horloge = Stopwatch.StartNew();
        long dernierAppat = -30000, derniereRafale = -30000;
        bool ferme;
        public bool Amovibles = true;
        public int Poses;
        public int Surveilles { get { lock (verrou) return veilleurs.Count; } }
        /// <summary>Appelé sur un incident : (type, lieu, chemin touché).</summary>
        public Action<string, string, string> SurIncident;

        public Appats(string prefixe) { this.prefixe = prefixe; }

        public static string NouveauPrefixe()
        {
            const string a = "abcdefghijkmnopqrstuvwxyz23456789";
            var b = new byte[8];
            using (var g = System.Security.Cryptography.RandomNumberGenerator.Create()) g.GetBytes(b);
            // « ! » : trié en tête par NTFS, donc parmi les premiers fichiers qu'un rançongiciel parcourt
            var sb = new StringBuilder("!");
            foreach (byte x in b) sb.Append(a[x % a.Length]);
            return sb.ToString();
        }

        bool EstAppat(string nom)
        {
            if (string.IsNullOrEmpty(nom)) return false;
            // Les appâts sont à la racine uniquement, même si les notifications sont récursives.
            // nom EXACT d'un appât : les restes d'une attaque (« !xxxx0000-Scan.pdf.locked ») que l'informaticien
            // supprime en nettoyant ne doivent pas déclencher un nouvel incident (essai VM : poste ré-isolé)
            foreach (string n in NOMS) if (string.Equals(nom, prefixe + n, StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }

        /// <summary>Dossiers à protéger : Documents et Bureau de chaque profil (OneDrive compris) + Public.</summary>
        static IEnumerable<KeyValuePair<string, string>> DossiersProfils()
        {
            string profils = Path.GetDirectoryName(Environment.GetEnvironmentVariable("PUBLIC") ?? @"C:\Users\Public") ?? @"C:\Users";
            string[] ignores = { "Default", "Default User", "All Users", "defaultuser0", "WDAGUtilityAccount" };
            foreach (string d in Directory.GetDirectories(profils))
            {
                if (Array.IndexOf(ignores, Path.GetFileName(d)) >= 0) continue;
                var cand = new List<KeyValuePair<string, string>> {
                    new KeyValuePair<string, string>(Path.Combine(d, "Documents"), "documents"),
                    new KeyValuePair<string, string>(Path.Combine(d, "Desktop"), "bureau") };
                try
                {
                    foreach (string od in Directory.GetDirectories(d, "OneDrive*"))
                    {
                        cand.Add(new KeyValuePair<string, string>(Path.Combine(od, "Documents"), "documents"));
                        cand.Add(new KeyValuePair<string, string>(Path.Combine(od, "Desktop"), "bureau"));
                    }
                }
                catch { }
                foreach (var c in cand) if (Directory.Exists(c.Key)) yield return c;
            }
        }

        /// <summary>Pose les appâts manquants et (re)met la surveillance. Appelé au démarrage puis toutes les 10 min.</summary>
        public void Entretenir()
        {
            int n = 0;
            foreach (var d in DossiersProfils()) n += Proteger(d.Key, d.Value);
            if (Amovibles)
                foreach (var dr in DriveInfo.GetDrives())
                    try { if (dr.DriveType == DriveType.Removable && dr.IsReady) n += Proteger(dr.RootDirectory.FullName, "amovible"); } catch { }
            Poses = n;
        }

        /// <summary>Lecteurs amovibles : contrôle léger toutes les 5 s (clé branchée -> appâts posés et surveillés).</summary>
        public void ControlerAmovibles()
        {
            List<KeyValuePair<string, string>> reprise;
            lock (verrou)
            {
                if (ferme) return;
                reprise = new List<KeyValuePair<string, string>>(aReprendre);
                foreach (string d in new List<string>(veilleurs.Keys))
                    if (!Directory.Exists(d)) Oublier(d);
            }
            foreach (var kv in reprise)
                if (Directory.Exists(kv.Key)) Proteger(kv.Key, kv.Value);
                else lock (verrou) Oublier(kv.Key);
            if (!Amovibles) return;
            foreach (var dr in DriveInfo.GetDrives())
                try
                {
                    if (dr.DriveType != DriveType.Removable || !dr.IsReady) continue;
                    string d = dr.RootDirectory.FullName;
                    lock (verrou) if (veilleurs.ContainsKey(d)) continue;
                    Proteger(d, "amovible");
                }
                catch (IOException) { }   // retrait de la clé
        }

        void Oublier(string dossier)
        {
            aReprendre.Remove(dossier);
            if (veilleurs.ContainsKey(dossier)) veilleurs[dossier].Dispose();
            veilleurs.Remove(dossier);
            lieux.Remove(dossier);
            foreach (string n in NOMS)
            {
                string chemin = Path.Combine(dossier, prefixe + n);
                marques.Remove(chemin);
                autoCrees.Remove(chemin);
            }
        }

        // Pas de lecture du contenu, y compris si un utilisateur remplace l'appât par un lien.
        static long Marque(string chemin)
        {
            try
            {
                var f = new FileInfo(chemin);
                if (!f.Exists || (f.Attributes & FileAttributes.ReparsePoint) != 0 || f.Length != 4096) return 0;
                return f.LastWriteTimeUtc.Ticks;
            }
            catch (IOException) { return 0; }
            catch (UnauthorizedAccessException) { return 0; }
        }

        internal int Proteger(string dossier, string lieu)
        {
            if (!Outils.SansLien(dossier))
            {
                lock (verrou) Oublier(dossier);
                Journal.Ecrire("appâts " + lieu + " : dossier lié ou absent");
                return 0;
            }
            int n = 0;
            lock (verrou)
            {
                if (ferme) return 0;
                foreach (string nom in NOMS)
                {
                    string f = Path.Combine(dossier, prefixe + nom);
                    try
                    {
                        long ancienne, actuelle = Marque(f);
                        // Rattrapage après perte de notifications : contrôler avant toute recréation.
                        if (marques.TryGetValue(f, out ancienne) && ancienne != actuelle)
                            Signaler(File.Exists(f) ? "appat_modifie" : "appat_supprime", lieu, f);
                        if (!File.Exists(f))
                        {
                            var octets = new byte[4096];
                            using (var g = System.Security.Cryptography.RandomNumberGenerator.Create()) g.GetBytes(octets);
                            using (var fs = new FileStream(f, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                                fs.Write(octets, 0, octets.Length);
                            File.SetAttributes(f, FileAttributes.Hidden);
                            actuelle = Marque(f);
                            if (veilleurs.ContainsKey(dossier)) autoCrees[f] = horloge.ElapsedMilliseconds;
                        }
                        if (actuelle != 0) { marques[f] = actuelle; n++; }
                        else marques.Remove(f);
                    }
                    catch (Exception e) { Journal.Ecrire("appât " + lieu + " : " + e.GetType().Name); }
                }
                if (!veilleurs.ContainsKey(dossier))
                {
                    FileSystemWatcher w = null;
                    try
                    {
                        var rafale = new Rafale();
                        w = new FileSystemWatcher(dossier) { IncludeSubdirectories = lieu != "amovible", InternalBufferSize = 16384,
                            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size };
                        // Fichier ordinaire écrit ou renommé : chemin noté en mémoire pour l'identification du fautif.
                        w.Changed += (s, e) => {
                            if (EstAppat(e.Name)) Evenement(w, "appat_modifie", dossier, e.Name);
                            else Processus.NoterEcriture(e.FullPath);
                        };
                        w.Deleted += (s, e) => { if (EstAppat(e.Name)) Evenement(w, "appat_supprime", dossier, e.Name); };
                        w.Renamed += (s, e) => {
                            if (EstAppat(e.OldName)) Evenement(w, "appat_renomme", dossier, e.OldName);
                            else if (EstAppat(e.Name)) Evenement(w, "appat_renomme", dossier, e.Name);
                            else
                            {
                                Processus.NoterEcriture(e.FullPath);
                                if (rafale.Renommage(e.OldName, e.Name, horloge.ElapsedMilliseconds))
                                    Evenement(w, Rafale.Type, dossier, "");
                            }
                        };
                        w.Error += (s, e) => Perte(dossier, w);
                        veilleurs[dossier] = w;
                        lieux[dossier] = lieu;
                        w.EnableRaisingEvents = true;
                        aReprendre.Remove(dossier);
                    }
                    catch (Exception e)
                    {
                        if (w != null) w.Dispose();
                        veilleurs.Remove(dossier);
                        lieux.Remove(dossier);
                        aReprendre[dossier] = lieu;
                        Journal.Ecrire("surveillance " + lieu + " : " + e.GetType().Name);
                    }
                }
            }
            return n;
        }

        internal void Perte(string dossier, FileSystemWatcher source = null)
        {
            lock (verrou)
            {
                FileSystemWatcher courant;
                if (ferme || !veilleurs.TryGetValue(dossier, out courant) || (source != null && courant != source)) return;
                aReprendre[dossier] = lieux[dossier];
                veilleurs.Remove(dossier);
                lieux.Remove(dossier);
                courant.Dispose();
            }
            Journal.Evenement("IA-N FileSystemWatcher : notifications perdues, reprise demandée.", EventLogEntryType.Warning, 102);
        }

        void Evenement(FileSystemWatcher source, string type, string dossier, string nom)
        {
            lock (verrou)
            {
                FileSystemWatcher courant;
                if (ferme || !veilleurs.TryGetValue(dossier, out courant) || courant != source || !Directory.Exists(dossier)) return;
                string chemin = nom.Length == 0 ? "" : Path.Combine(dossier, nom);
                long marque, creation;
                // Seule la brève notification de notre propre recréation, pour ce chemin précis, est attendue.
                if (type == "appat_modifie" && autoCrees.TryGetValue(chemin, out creation) &&
                    horloge.ElapsedMilliseconds - creation < 2000 &&
                    marques.TryGetValue(chemin, out marque) && Marque(chemin) == marque) return;
                if (chemin.Length > 0) { marques.Remove(chemin); autoCrees.Remove(chemin); }
                Signaler(type, lieux[dossier], chemin);
            }
        }

        void Signaler(string type, string lieu, string chemin)
        {
            // Le délai ne glisse pas à chaque notification. Une rafale ne masque jamais l'atteinte d'un appât.
            long t = horloge.ElapsedMilliseconds;
            if (t - (type == Rafale.Type ? derniereRafale : dernierAppat) < 30000) return;
            if (type == Rafale.Type) derniereRafale = t; else dernierAppat = t;
            var a = SurIncident;
            if (a != null) ThreadPool.QueueUserWorkItem(_ => {
                try { a(type, lieu, chemin); }
                catch (Exception e) { Journal.Evenement("IA-N incident : " + e.GetType().Name, EventLogEntryType.Error, 103); }
            });
        }

        public void Dispose()
        {
            lock (verrou)
            {
                ferme = true;
                foreach (var w in veilleurs.Values) w.Dispose();
                veilleurs.Clear();
                lieux.Clear();
                marques.Clear();
                autoCrees.Clear();
                aReprendre.Clear();
            }
        }

        /// <summary>Uniquement nos trois noms, sans balayage, lien ni suppression d'une copie renommée.</summary>
        internal static int RetirerDans(string dossier, string prefixe)
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(prefixe ?? "", @"\A![a-z2-9]{8}\z") ||
                !Outils.SansLien(dossier)) return 0;
            int n = 0;
            foreach (string nom in NOMS)
            {
                string chemin = Path.Combine(dossier, prefixe + nom);
                var fi = new FileInfo(chemin);
                if (!fi.Exists || fi.Length != 4096 ||
                    (fi.Attributes & (FileAttributes.Hidden | FileAttributes.ReparsePoint)) != FileAttributes.Hidden) continue;
                // Ne jamais changer les attributs du fichier d'un utilisateur, même s'il est lié physiquement.
                fi.Delete();
                n++;
            }
            return n;
        }

        public static int RetirerTous(string prefixe)
        {
            if (string.IsNullOrEmpty(prefixe)) return 0;
            int n = 0;
            foreach (var d in DossiersProfils()) n += RetirerDans(d.Key, prefixe);
            foreach (var dr in DriveInfo.GetDrives())
                if (dr.DriveType == DriveType.Removable && dr.IsReady) n += RetirerDans(dr.RootDirectory.FullName, prefixe);
            return n;
        }
    }
}
