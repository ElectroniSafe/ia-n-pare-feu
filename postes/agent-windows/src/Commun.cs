// IA-N Agent pour postes Windows — fonctions communes : dossiers, journal, langues, JSON, état persistant.
// Licence : GPL-3.0-or-later. C# 5 (compilable par le csc.exe livré avec .NET Framework 4.8, sans SDK).
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Web.Script.Serialization;

namespace IAN.Agent
{
    public static class Dossiers
    {
        // IANPF_AGENT_DOSSIER : essais seulement (jamais en service)
        public static readonly string Racine = Environment.GetEnvironmentVariable("IANPF_AGENT_DOSSIER") ??
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "IA-N", "Agent");
        public static string Config { get { return Path.Combine(Racine, "config.json"); } }
        public static string Etat { get { return Path.Combine(Racine, "etat.json"); } }
        public static string Jeton { get { return Path.Combine(Racine, "jeton.bin"); } }
        public static string FichierJournal { get { return Path.Combine(Racine, "agent.log"); } }
        public static string Programme { get { return AppDomain.CurrentDomain.BaseDirectory; } }

        /// <summary>Vrai quand le dossier de données a été VÉRIFIÉ : avant, le journal n'y écrit rien.</summary>
        public static volatile bool Sur;

        /// <summary>Dossier de données : SYSTEM et Administrateurs seulement (jeton, état, journal).
        /// Un utilisateur standard peut créer C:\ProgramData\IA-N\Agent AVANT l'installation (il en reste
        /// propriétaire et garde la main sur config.json, jeton.bin, etat.json). Le dossier absent est créé FERMÉ d'emblée
        /// (propriétaire Administrateurs, héritage coupé, SYSTEM + Administrateurs) ; un dossier qui existe déjà n'est
        /// JAMAIS réutilisé sans contrôle : propriétaire, liste d'accès, liens et fichiers. Refus = DossierNonSur
        /// (le service ne démarre pas, l'appairage est refusé, journal d'événements Windows).
        /// Le dossier d'essai (IANPF_AGENT_DOSSIER) suit EXACTEMENT les mêmes règles.</summary>
        public static void Preparer()
        {
            string raison = ControleDossier.PreparerEtVerifier(Racine);
            if (raison.Length > 0)
            {
                Sur = false;
                Journal.Evenement(Langues.T("dossier.refuse", Racine, raison), EventLogEntryType.Error, 20);
                throw new DossierNonSur(Racine, raison);
            }
            Sur = true;
        }
    }

    public class DossierNonSur : Exception
    {
        public DossierNonSur(string chemin, string raison) : base(chemin + " : " + raison) { }
    }

    /// <summary>Création et contrôle du dossier de données (et de son parent IA-N).</summary>
    public static class ControleDossier
    {
        static readonly SecurityIdentifier Systeme = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        static readonly SecurityIdentifier Admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);

        static bool Permis(IdentityReference r)
        {
            var s = r as SecurityIdentifier;
            return s != null && (s.Equals(Systeme) || s.Equals(Admins));
        }

        /// <summary>Descripteur fermé : propriétaire Administrateurs, héritage coupé, SYSTEM et Administrateurs seuls.</summary>
        public static DirectorySecurity Fermee(bool avecProprietaire)
        {
            var ds = new DirectorySecurity();
            ds.SetAccessRuleProtection(true, false);
            if (avecProprietaire) ds.SetOwner(Admins);
            foreach (var sid in new[] { Systeme, Admins })
                ds.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            return ds;
        }

        static void Creer(string d)
        {
            try { Directory.CreateDirectory(d, Fermee(true)); }
            catch (InvalidOperationException) { Directory.CreateDirectory(d, Fermee(false)); }   // propriétaire non attribuable
            catch (UnauthorizedAccessException) { Directory.CreateDirectory(d, Fermee(false)); }
        }

        /// <summary>Fichier écrit par l'agent : propriétaire « Administrateurs » (un appairage lancé par un administrateur
        /// laisserait sinon son compte personnel propriétaire, et le contrôle du dossier refuserait le fichier).</summary>
        public static void ProprietaireAdmins(string fichier)
        {
            try
            {
                if (Permis(File.GetAccessControl(fichier, AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)))) return;
                var s = new FileSecurity();
                s.SetOwner(Admins);
                File.SetAccessControl(fichier, s);   // section « propriétaire » seule : la liste d'accès héritée est gardée
            }
            catch { }   // le contrôle suivant refusera le fichier : jamais d'écriture silencieuse hors règle
        }

        /// <summary>Crée le dossier (et son parent) s'il n'existe pas, puis le vérifie. "" = sûr, sinon la raison.</summary>
        public static string PreparerEtVerifier(string racine)
        {
            try
            {
                racine = Path.GetFullPath(racine);
                string parent = Path.GetDirectoryName(racine);
                foreach (string d in new[] { parent, racine })
                    if (!Directory.Exists(d) && !File.Exists(d)) Creer(d);
                Migrer(parent, racine);
                return Verifier(racine);
            }
            catch (Exception e) { return "création impossible (" + e.GetType().Name + " : " + e.Message + ")"; }
        }

        // ---- reprise d'un dossier laissé par la version 0.4.0 (appelée par PreparerEtVerifier : à l'installation ET au démarrage du service ;
        // elle ne fait que RESTREINDRE et seulement dans les cas sûrs ci-dessous) :
        // l'ancienne version laissait le dossier IA-N ouvert (droits hérités de ProgramData) et, installée par
        // installer-agent.ps1, le compte PERSONNEL de l'administrateur propriétaire du dossier et des fichiers. On ne reprend
        // que ce qui est sûr : propriétaire SYSTEM, Administrateurs ou membre (même indirect) du groupe Administrateurs ;
        // dossier Agent déjà fermé ; fichiers sans droit pour un autre compte. Tout le reste est laissé tel quel et refusé
        // par Verifier (un dossier créé par un utilisateur standard n'est jamais « réparé »).
        [System.Runtime.InteropServices.DllImport("netapi32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern int NetUserGetLocalGroups(string serveur, string utilisateur, int niveau, int options, out IntPtr tampon,
            int max, out int lus, out int total);
        [System.Runtime.InteropServices.DllImport("netapi32.dll")] static extern int NetApiBufferFree(IntPtr p);

        /// <summary>Le compte est-il SYSTEM, Administrateurs, ou membre (direct ou par un groupe du domaine) du groupe local
        /// Administrateurs ? Faux au moindre doute (compte inconnu, domaine injoignable).</summary>
        public static bool Administrateur(SecurityIdentifier sid)
        {
            if (sid == null) return false;
            if (Permis(sid)) return true;
            if (!sid.IsAccountSid()) return false;
            try
            {
                string nom = ((NTAccount)sid.Translate(typeof(NTAccount))).Value;
                string groupe = ((NTAccount)Admins.Translate(typeof(NTAccount))).Value;
                groupe = groupe.Substring(groupe.IndexOf(Path.DirectorySeparatorChar) + 1);
                IntPtr tampon; int lus, total;
                if (NetUserGetLocalGroups(null, nom, 0, 1 /* LG_INCLUDE_INDIRECT */, out tampon, -1, out lus, out total) != 0) return false;
                try
                {
                    for (int i = 0; i < lus; i++)
                    {
                        IntPtr pnom = System.Runtime.InteropServices.Marshal.ReadIntPtr(tampon, i * IntPtr.Size);
                        if (string.Equals(System.Runtime.InteropServices.Marshal.PtrToStringUni(pnom), groupe, StringComparison.OrdinalIgnoreCase))
                            return true;
                    }
                }
                finally { NetApiBufferFree(tampon); }
            }
            catch { }
            return false;
        }

        internal static bool ADesDroits(FileSystemSecurity s)
        {
            var brut = new RawSecurityDescriptor(s.GetSecurityDescriptorBinaryForm(), 0);
            return brut.DiscretionaryAcl != null && brut.DiscretionaryAcl.Count > 0;
        }

        static bool SeulementSysAdmins(FileSystemSecurity s)
        {
            if (!ADesDroits(s)) return false;
            foreach (FileSystemAccessRule r in s.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                if (r.AccessControlType != AccessControlType.Allow || !Permis(r.IdentityReference)) return false;
            return true;
        }

        static void Migrer(string parent, string racine)
        {
            try
            {
                if ((File.GetAttributes(parent) & FileAttributes.ReparsePoint) != 0 || (File.GetAttributes(racine) & FileAttributes.ReparsePoint) != 0) return;
                var sp = Directory.GetAccessControl(parent);
                var sr = Directory.GetAccessControl(racine);
                var op = (SecurityIdentifier)sp.GetOwner(typeof(SecurityIdentifier));
                var or = (SecurityIdentifier)sr.GetOwner(typeof(SecurityIdentifier));
                // dossier Agent : doit déjà être fermé (l'ancienne version le fermait) et appartenir à un administrateur
                if (!sr.AreAccessRulesProtected || !SeulementSysAdmins(sr) || !Administrateur(or) || !Administrateur(op)) return;
                if (!Permis(or)) { var d = new DirectorySecurity(); d.SetOwner(Admins); Directory.SetAccessControl(racine, d); }
                // dossier IA-N ouvert : un utilisateur standard ne peut ni renommer ni remplacer « Agent » (propriétaire
                // administrateur, droits fermés) : le fermer est sans risque
                if (!Permis(op) || !sp.AreAccessRulesProtected || !SeulementSysAdmins(sp)) Directory.SetAccessControl(parent, Fermee(true));
                foreach (string f in Directory.GetFileSystemEntries(racine))
                {
                    if ((File.GetAttributes(f) & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0) continue;
                    var sf = File.GetAccessControl(f);
                    var of = (SecurityIdentifier)sf.GetOwner(typeof(SecurityIdentifier));
                    if (!Permis(of) && SeulementSysAdmins(sf) && Administrateur(of)) ProprietaireAdmins(f);
                }
            }
            catch { }   // Verifier tranche
        }

        static string ControlerUn(string chemin, bool dossier)
        {
            FileAttributes at;
            try { at = File.GetAttributes(chemin); } catch (Exception e) { return "illisible (" + e.Message + ")"; }
            if ((at & FileAttributes.ReparsePoint) != 0) return "lien ou point de jonction";
            if (dossier != ((at & FileAttributes.Directory) != 0)) return dossier ? "n'est pas un dossier" : "sous-dossier inattendu";
            FileSystemSecurity s;
            try { s = dossier ? (FileSystemSecurity)Directory.GetAccessControl(chemin) : File.GetAccessControl(chemin); }
            catch (Exception e) { return "liste d'accès illisible (" + e.Message + ")"; }
            var proprio = s.GetOwner(typeof(SecurityIdentifier));
            if (!Permis(proprio)) return "propriétaire inattendu (" + proprio + ")";
            if (!ADesDroits(s)) return "liste d'accès absente ou vide";
            if (dossier && !s.AreAccessRulesProtected) return "héritage des droits non coupé";
            foreach (FileSystemAccessRule r in s.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (r.AccessControlType != AccessControlType.Allow) return "règle de refus inattendue (" + r.IdentityReference + ")";
                if (!Permis(r.IdentityReference)) return "droit accordé à " + r.IdentityReference;
            }
            return "";
        }

        /// <summary>Contrôle complet, en lecture seule : le dossier IA-N, le dossier de données et chacun de ses fichiers
        /// (propriétaire SYSTEM ou Administrateurs, aucun droit pour un autre compte, aucun lien, aucun sous-dossier).</summary>
        public static string Verifier(string racine)
        {
            racine = Path.GetFullPath(racine);
            string parent = Path.GetDirectoryName(racine);
            if (!Directory.Exists(racine)) return "dossier absent";
            string r = ControlerUn(parent, true);
            if (r.Length > 0) return parent + " : " + r;
            r = ControlerUn(racine, true);
            if (r.Length > 0) return racine + " : " + r;
            int n = 0;
            foreach (string f in Directory.EnumerateFileSystemEntries(racine))
            {
                if (++n > 64) return "trop d'entrées";
                bool estDossier = (File.GetAttributes(f) & FileAttributes.Directory) != 0;
                r = ControlerUn(f, false);
                if (estDossier && r.Length == 0) r = "sous-dossier inattendu";
                if (r.Length > 0) return Path.GetFileName(f) + " : " + r;
            }
            return "";
        }
    }

    public static class Journal
    {
        static readonly object verrou = new object();
        const long TAILLE_MAX = 512 * 1024;
        public static bool Console_;

        public static void Ecrire(string texte)
        {
            string ligne = DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss", CultureInfo.InvariantCulture) + " " + texte;
            if (Console_) Console.WriteLine(ligne);
            if (!Dossiers.Sur) return;   // jamais d'écriture dans un dossier non vérifié
            lock (verrou)
            {
                try
                {
                    var fi = new FileInfo(Dossiers.FichierJournal);
                    if (fi.Exists && fi.Length > TAILLE_MAX)
                    {
                        string ancien = Dossiers.FichierJournal + ".1";
                        if (File.Exists(ancien)) File.Delete(ancien);
                        File.Move(Dossiers.FichierJournal, ancien);
                    }
                    bool nouveau = !File.Exists(Dossiers.FichierJournal);
                    File.AppendAllText(Dossiers.FichierJournal, ligne + Environment.NewLine, new UTF8Encoding(false));
                    if (nouveau) ControleDossier.ProprietaireAdmins(Dossiers.FichierJournal);
                }
                catch { }
            }
        }

        /// <summary>Journal d'événements Windows (Application, source « IA-N Agent »), pour les outils de supervision.</summary>
        public static void Evenement(string texte, EventLogEntryType type, int id)
        {
            Ecrire(texte);
            if (Environment.GetEnvironmentVariable("IANPF_AGENT_DOSSIER") != null) return;   // essai : rien dans le journal Windows
            try
            {
                if (!EventLog.SourceExists("IA-N Agent")) EventLog.CreateEventSource("IA-N Agent", "Application");
                EventLog.WriteEntry("IA-N Agent", texte, type, id);
            }
            catch { }
        }
    }

    /// <summary>Messages dans les 24 langues de l'UE : langues\&lt;code&gt;.txt, lignes « clé=texte » ({0}, {1} : paramètres).</summary>
    public static class Langues
    {
        public static readonly string[] Codes = { "bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "ga", "hr",
            "hu", "it", "lt", "lv", "mt", "nl", "pl", "pt", "ro", "sk", "sl", "sv" };
        static Dictionary<string, string> textes, secours;

        public static void Charger(string code)
        {
            if (Array.IndexOf(Codes, code) < 0) code = CultureInfo.InstalledUICulture.TwoLetterISOLanguageName;
            if (Array.IndexOf(Codes, code) < 0) code = "en";
            textes = Lire(code);
            secours = Lire("en");
            if (secours.Count == 0) secours = Lire("fr");
        }

        static Dictionary<string, string> Lire(string code)
        {
            var d = new Dictionary<string, string>();
            string p = Path.Combine(Dossiers.Programme, "langues", code + ".txt");
            if (!File.Exists(p)) return d;
            foreach (string l in File.ReadAllLines(p, Encoding.UTF8))
            {
                if (l.Length == 0 || l[0] == '#') continue;
                int i = l.IndexOf('=');
                if (i > 0) d[l.Substring(0, i).Trim()] = l.Substring(i + 1).Trim().Replace("\\n", "\n");
            }
            return d;
        }

        public static string T(string cle, params object[] p)
        {
            if (textes == null) Charger("");
            string m;
            if (!textes.TryGetValue(cle, out m) && !secours.TryGetValue(cle, out m)) m = cle;
            try { return string.Format(CultureInfo.InvariantCulture, m, p); } catch (FormatException) { return m; }
        }
    }

    public static class Json
    {
        static readonly JavaScriptSerializer js = new JavaScriptSerializer { MaxJsonLength = 1024 * 1024, RecursionLimit = 16 };
        public static string Ecrire(object o) { lock (js) return js.Serialize(o); }
        public static Dictionary<string, object> Lire(string s)
        {
            Dictionary<string, object> o;
            lock (js) o = js.DeserializeObject(s) as Dictionary<string, object>;
            if (o == null) throw new FormatException("objet JSON attendu");
            return o;
        }
        public static Dictionary<string, object> LireFichier(string chemin)
        {
            try { return File.Exists(chemin) ? Lire(File.ReadAllText(chemin, Encoding.UTF8)) : new Dictionary<string, object>(); }
            catch (Exception e) { Journal.Ecrire("lecture " + chemin + " : " + e.Message); return new Dictionary<string, object>(); }
        }
        public static void EcrireFichier(string chemin, object o)
        {
            string tmp = chemin + ".tmp";
            File.WriteAllText(tmp, Ecrire(o), new UTF8Encoding(false));
            if (File.Exists(chemin)) File.Replace(tmp, chemin, null); else File.Move(tmp, chemin);
            ControleDossier.ProprietaireAdmins(chemin);
        }
        public static string Texte(Dictionary<string, object> d, string cle, string defaut)
        {
            object v; return d != null && d.TryGetValue(cle, out v) && v is string ? (string)v : defaut;
        }
        public static long Entier(Dictionary<string, object> d, string cle, long defaut)
        {
            object v;
            if (d == null || !d.TryGetValue(cle, out v) || v == null) return defaut;
            if (v is int) return (int)v;
            if (v is long) return (long)v;
            if (v is decimal) return (long)(decimal)v;
            if (v is double) return (long)(double)v;
            return defaut;
        }
        public static bool Booleen(Dictionary<string, object> d, string cle, bool defaut)
        {
            object v; return d != null && d.TryGetValue(cle, out v) && v is bool ? (bool)v : defaut;
        }
        public static List<string> Liste(Dictionary<string, object> d, string cle, int maxi)
        {
            var r = new List<string>();
            object v;
            if (d == null || !d.TryGetValue(cle, out v)) return r;
            var a = v as IEnumerable;
            if (a == null || v is string) return r;
            foreach (object x in a) { if (x is string && r.Count < maxi) r.Add((string)x); }
            return r;
        }
        public static Dictionary<string, object> Objet(Dictionary<string, object> d, string cle)
        {
            object v; return d != null && d.TryGetValue(cle, out v) ? v as Dictionary<string, object> : null;
        }
    }

    public static class Outils
    {
        public static string Sha256Hex(string s)
        {
            using (var h = SHA256.Create())
                return Hex(h.ComputeHash(Encoding.UTF8.GetBytes(s)));
        }
        public static string Hex(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            foreach (byte x in b) sb.Append(x.ToString("x2", CultureInfo.InvariantCulture));
            return sb.ToString();
        }
        public static long Maintenant() { return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds; }

        public static bool IpLan(string s)
        {
            System.Net.IPAddress a;
            if (s == null || !System.Net.IPAddress.TryParse(s, out a) || a.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork) return false;
            if (s.Split('.').Length != 4) return false;
            byte[] b = a.GetAddressBytes();
            return b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168);
        }

        /// <summary>Vrai si ni le dossier ni aucun de ses parents (jusqu'à la racine du volume) n'est un lien
        /// ou un point de jonction.</summary>
        public static bool SansLien(string dossier)
        {
            try
            {
                var d = new DirectoryInfo(Path.GetFullPath(dossier));
                while (d != null)
                {
                    if (!d.Exists) return false;
                    if ((d.Attributes & FileAttributes.ReparsePoint) != 0 && d.Parent != null && EstLien(d.FullName)) return false;
                    d = d.Parent;
                }
                return true;
            }
            catch { return false; }
        }

        const uint TAG_JONCTION = 0xA0000003, TAG_LIEN = 0xA000000C;

        [System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential, Pack = 4, CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        struct DonneesRecherche
        {
            public uint Attributs; public long Cree, Accede, Ecrit; public uint TailleHaute, TailleBasse, Reserve0, Reserve1;
            [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 260)] public string Nom;
            [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.ByValTStr, SizeConst = 14)] public string NomCourt;
        }
        [System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstFileW(string nom, out DonneesRecherche d);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")] static extern bool FindClose(IntPtr h);

        /// <summary>Point de jonction ou lien symbolique (ce qui redirige ailleurs). Les autres points d'analyse (fichiers
        /// et dossiers OneDrive « à la demande », déduplication) ne redirigent pas : ils restent permis. Doute = lien.</summary>
        public static bool EstLien(string chemin)
        {
            DonneesRecherche d;
            IntPtr h = FindFirstFileW(chemin.TrimEnd(Path.DirectorySeparatorChar), out d);
            if (h == new IntPtr(-1)) return true;
            FindClose(h);
            return (d.Attributs & 0x400) != 0 && (d.Reserve0 == TAG_JONCTION || d.Reserve0 == TAG_LIEN);
        }

        public static string NomFichierSur(string chemin)
        {
            string n = Path.GetFileName(chemin ?? "") ?? "";
            var sb = new StringBuilder();
            foreach (char c in n) if (char.IsLetterOrDigit(c) && c < 128 || " ._()+-".IndexOf(c) >= 0) sb.Append(c);
            string r = sb.ToString().TrimStart(' ', '.', '_', '(', ')', '+', '-');
            return r.Length > 64 ? r.Substring(r.Length - 64) : r;
        }
    }

    /// <summary>État persistant de l'agent (etat.json) : compteurs, incidents, apprentissage, réglages reçus.</summary>
    public class EtatAgent
    {
        public readonly object Verrou = new object();
        public Dictionary<string, object> D;

        public static EtatAgent Charger()
        {
            var e = new EtatAgent { D = Json.LireFichier(Dossiers.Etat) };
            return e;
        }
        public void Sauver()
        {
            lock (Verrou)
            {
                try { Json.EcrireFichier(Dossiers.Etat, D); } catch (Exception e) { Journal.Ecrire("sauvegarde état : " + e.Message); }
            }
        }
        public Dictionary<string, object> Sous(string cle)
        {
            lock (Verrou)
            {
                var o = Json.Objet(D, cle);
                if (o == null) { o = new Dictionary<string, object>(); D[cle] = o; }
                return o;
            }
        }
        public List<object> ListeObj(string cle)
        {
            lock (Verrou)
            {
                object v;
                var l = D.TryGetValue(cle, out v) ? v as ArrayList : null;
                List<object> r;
                if (l != null) r = new List<object>(l.ToArray());
                else if (v is object[]) r = new List<object>((object[])v);
                else if (v is List<object>) r = (List<object>)v;
                else r = new List<object>();
                D[cle] = r;
                return r;
            }
        }
        public long Entier(string cle, long defaut) { lock (Verrou) return Json.Entier(D, cle, defaut); }
        public void Mettre(string cle, object v) { lock (Verrou) D[cle] = v; }
        public long Suivant(string cle) { lock (Verrou) { long n = Json.Entier(D, cle, 0) + 1; D[cle] = n; return n; } }
    }
}
