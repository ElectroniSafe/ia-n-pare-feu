// IA-N Agent — fichiers appâts locaux et arrêt du processus fautif.
// Appâts cachés dans Documents et Bureau de chaque profil, et à la racine de chaque lecteur amovible
// branché (clé USB). Un rançongiciel chiffre et renomme tout ce qu'il trouve : un appât modifié,
// renommé ou supprimé = indice FORT. L'agent tente alors d'identifier le processus (gestionnaire de
// redémarrage Windows, puis plus gros écrivain disque de la seconde) et de l'ARRÊTER, sauf s'il s'agit
// d'un processus système / critique, d'un produit de sécurité ou d'un outil de prise en main de la
// liste blanche (jamais arrêté : exigence du client). Le poste passe « compromis » : la box l'isole.
// Aucune liste de fichiers n'est envoyée : seulement le lieu (documents / bureau / amovible) et le nom
// de l'exécutable fautif.
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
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
        volatile bool ecritureAgent;
        long dernierIncident;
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
            nom = Path.GetFileName(nom);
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
            if (!Amovibles) return;
            foreach (var dr in DriveInfo.GetDrives())
                try
                {
                    if (dr.DriveType == DriveType.Removable && dr.IsReady && !veilleurs.ContainsKey(dr.RootDirectory.FullName))
                        Proteger(dr.RootDirectory.FullName, "amovible");
                }
                catch { }
            lock (verrou)
                foreach (string d in new List<string>(veilleurs.Keys))
                    if (!Directory.Exists(d)) { veilleurs[d].Dispose(); veilleurs.Remove(d); lieux.Remove(d); }
        }

        int Proteger(string dossier, string lieu)
        {
            int n = 0;
            // audit VPN-16 : le service (SYSTEM) n'écrit jamais au travers d'un lien : un utilisateur qui remplace son
            // dossier Documents par un point de jonction ne fait pas créer de fichier ailleurs
            if (!Outils.SansLien(dossier)) { Journal.Ecrire("appâts " + lieu + " : dossier lié (jonction ou lien), ignoré"); return 0; }
            ecritureAgent = true;
            try
            {
                foreach (string nom in NOMS)
                {
                    string f = Path.Combine(dossier, prefixe + nom);
                    if (File.Exists(f)) { n++; continue; }
                    try
                    {
                        var octets = new byte[4096];
                        using (var g = System.Security.Cryptography.RandomNumberGenerator.Create()) g.GetBytes(octets);
                        // création SEULE (jamais d'écrasement, ni au travers d'un lien déjà posé à ce nom)
                        using (var fs = new FileStream(f, FileMode.CreateNew, FileAccess.Write, FileShare.None)) fs.Write(octets, 0, octets.Length);
                        File.SetAttributes(f, FileAttributes.Hidden);   // caché, PAS en lecture seule
                        n++;
                    }
                    catch (Exception e) { Journal.Ecrire("appât " + lieu + " : " + e.Message); }
                }
            }
            finally { Thread.Sleep(200); ecritureAgent = false; }
            lock (verrou)
            {
                if (!veilleurs.ContainsKey(dossier) && n > 0)
                {
                    try
                    {
                        var w = new FileSystemWatcher(dossier) { IncludeSubdirectories = false, InternalBufferSize = 8192,
                            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size };
                        w.Changed += (s, e) => Evenement("appat_modifie", dossier, e.FullPath, e.Name);
                        w.Deleted += (s, e) => Evenement("appat_supprime", dossier, e.FullPath, e.Name);
                        w.Renamed += (s, e) => Evenement("appat_renomme", dossier, e.FullPath, e.OldName);
                        w.Error += (s, e) => { lock (verrou) { veilleurs.Remove(dossier); lieux.Remove(dossier); } };
                        w.EnableRaisingEvents = true;
                        veilleurs[dossier] = w;
                        lieux[dossier] = lieu;
                    }
                    catch (Exception e) { Journal.Ecrire("surveillance " + lieu + " : " + e.Message); }
                }
            }
            return n;
        }

        void Evenement(string type, string dossier, string cheminNouveau, string nomAppat)
        {
            if (ecritureAgent) return;
            if (type == "appat_modifie") Processus.NoterEcriture(cheminNouveau);   // fichier en cours d'écriture : qui le tient ?
            if (!EstAppat(nomAppat)) return;
            if (!Directory.Exists(dossier)) return;   // profil supprimé, clé retirée : pas un rançongiciel
            if (type == "appat_supprime" && !Directory.Exists(Path.GetPathRoot(dossier) ?? dossier)) return;
            long t = Outils.Maintenant();
            if (Interlocked.Exchange(ref dernierIncident, t) >= t - 30) return;   // une rafale = un incident
            string lieu; lock (verrou) lieux.TryGetValue(dossier, out lieu);
            var a = SurIncident;
            if (a != null) ThreadPool.QueueUserWorkItem(_ => a(type, lieu ?? "autre", cheminNouveau));
        }

        public void Dispose()
        {
            lock (verrou) { foreach (var w in veilleurs.Values) w.Dispose(); veilleurs.Clear(); }
        }

        /// <summary>Désinstallation (service arrêté) : retire les appâts de Documents, Bureau et des lecteurs amovibles
        /// branchés. Seul un fichier qui a TOUTES les marques d'un appât est effacé : nom exact « !xxxxxxxx0000-… »,
        /// caché, 4 096 octets (essai MSI 07/12/2026 : les appâts restaient cachés chez l'utilisateur après désinstallation).</summary>
        public static int RetirerTous()
        {
            var re = new System.Text.RegularExpressions.Regex(@"^![a-z2-9]{8}(0000-Comptabilite\.xlsx|0000-Contrats\.docx|0000-Scan\.pdf)$");
            var dossiers = new List<string>();
            try { foreach (var d in DossiersProfils()) dossiers.Add(d.Key); } catch (Exception e) { Journal.Ecrire("appâts (profils) : " + e.Message); }
            foreach (var dr in DriveInfo.GetDrives())
                try { if (dr.DriveType == DriveType.Removable && dr.IsReady) dossiers.Add(dr.RootDirectory.FullName); } catch { }
            int n = 0;
            foreach (string d in dossiers)
                try
                {
                    if (!Outils.SansLien(d)) continue;   // audit VPN-16 : jamais d'effacement au travers d'un lien
                    foreach (string f in Directory.GetFiles(d, "!*0000-*"))
                    {
                        var fi = new FileInfo(f);
                        if (!re.IsMatch(fi.Name) || fi.Length != 4096 || (fi.Attributes & FileAttributes.Hidden) == 0
                            || (fi.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        try { fi.Attributes = FileAttributes.Normal; fi.Delete(); n++; }
                        catch (Exception e) { Journal.Ecrire("appât non retiré (" + fi.Name + ") : " + e.Message); }
                    }
                }
                catch (Exception e) { Journal.Ecrire("appâts (" + d + ") : " + e.Message); }
            return n;
        }
    }

    /// <summary>Identification et arrêt du processus qui touche un appât.</summary>
    public static class Processus
    {
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)] static extern int RmStartSession(out uint h, int f, StringBuilder cle);
        [DllImport("rstrtmgr.dll")] static extern int RmEndSession(uint h);
        [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
        static extern int RmRegisterResources(uint h, uint nf, string[] fichiers, uint na, IntPtr a, uint ns, string[] s);
        [DllImport("rstrtmgr.dll")]
        static extern int RmGetList(uint h, out uint besoin, ref uint n, [In, Out] RM_PROCESS_INFO[] infos, ref uint raisons);
        [StructLayout(LayoutKind.Sequential)] struct RM_UNIQUE_PROCESS { public int Pid; public System.Runtime.InteropServices.ComTypes.FILETIME Debut; }
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct RM_PROCESS_INFO
        {
            public RM_UNIQUE_PROCESS Process;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string AppName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string ServiceShortName;
            public int ApplicationType; public uint AppStatus; public uint TSSessionId; [MarshalAs(UnmanagedType.Bool)] public bool Restartable;
        }
        [StructLayout(LayoutKind.Sequential)]
        struct IO_COUNTERS { public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes; }
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint acces, bool h, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll")] static extern bool GetProcessIoCounters(IntPtr h, out IO_COUNTERS c);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int f, StringBuilder s, ref int n);
        [DllImport("kernel32.dll")] static extern bool IsProcessCritical(IntPtr h, out bool critique);
        const uint REQUETE_LIMITEE = 0x1000;

        static readonly string[] SECURITE = { "msmpeng.exe", "nissrv.exe", "mssense.exe", "securityhealthservice.exe",
            "mpdefendercoreservice.exe", "ia-n-agent.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe",
            "lsass.exe", "smss.exe", "svchost.exe", "explorer.exe", "dwm.exe" };

        public static string Chemin(int pid)
        {
            IntPtr h = OpenProcess(REQUETE_LIMITEE, false, pid);
            if (h == IntPtr.Zero) return "";
            try { var sb = new StringBuilder(1024); int n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString(0, n) : ""; }
            finally { CloseHandle(h); }
        }

        static bool Critique(int pid)
        {
            IntPtr h = OpenProcess(REQUETE_LIMITEE, false, pid);
            if (h == IntPtr.Zero) return true;   // inaccessible : on ne touche pas
            try { bool c; return IsProcessCritical(h, out c) && c; } finally { CloseHandle(h); }
        }

        static ulong Ecrits(int pid)
        {
            IntPtr h = OpenProcess(REQUETE_LIMITEE, false, pid);
            if (h == IntPtr.Zero) return 0;
            try { IO_COUNTERS c; return GetProcessIoCounters(h, out c) ? c.WriteBytes : 0; } finally { CloseHandle(h); }
        }

        /// <summary>Qui tient le fichier ? (gestionnaire de redémarrage) puis : qui écrit le plus en ce moment ?
        /// Seuls les processus que l'agent a le droit d'arrêter sont candidats : un processus système ou un
        /// produit de sécurité qui écrit beaucoup (Defender analyse justement les fichiers chiffrés) ne doit
        /// pas masquer le rançongiciel. lsass.exe n'est jamais ouvert (sinon : règle ASR « vol d'identifiants
        /// dans LSASS » déclenchée par l'agent lui-même, puis proposée comme exception dans la box).
        /// Essai sur VM 07/12/2026 : avec une seule fenêtre d'une seconde et un seuil de 256 Ko, le simulateur
        /// (ralenti par l'analyse de Defender) n'était jamais identifié.</summary>
        public static int Identifier(string fichier)
        {
            int moi = Process.GetCurrentProcess().Id;
            int pid = Detenteur(new[] { fichier }, moi);
            if (pid > 0) return pid;
            // un rançongiciel continue d'écrire : plus gros écrivain parmi les candidats, cumulé sur 1 à 3 s
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            var depart = new Dictionary<int, ulong>();
            foreach (var p in Process.GetProcesses())
                using (p)
                {
                    if (p.Id <= 4 || p.Id == moi) continue;
                    string nom;
                    try { nom = p.ProcessName.ToLowerInvariant() + ".exe"; } catch { continue; }
                    if (Array.IndexOf(SECURITE, nom) >= 0 || Array.IndexOf(JAMAIS_OUVERTS, nom) >= 0) continue;
                    string chemin = Chemin(p.Id);
                    if (chemin.Length == 0 || chemin.StartsWith(windows, StringComparison.OrdinalIgnoreCase) || Critique(p.Id)) continue;
                    depart[p.Id] = Ecrits(p.Id);
                }
            // jusqu'à 5 fenêtres d'une seconde : sous la charge de l'analyse de Defender, le simulateur de l'essai VM
            // n'écrivait que 20 à 60 Ko/s (seuil d'origine : 256 Ko en 1 s, jamais atteint). Un exécutable AUTHENTIQUE (signé : OneDrive, sauvegarde, outil de prise en
            // main) n'est jamais désigné : mieux vaut « non identifié » (la box isole quand même) qu'un innocent arrêté.
            var signes = new HashSet<int>();
            for (int fenetre = 1; fenetre <= 5; fenetre++)
            {
                // qui TIENT les fichiers que l'on voit s'écrire en ce moment dans Documents / Bureau / la clé ?
                // (un rançongiciel ralenti par l'analyse de Defender garde chaque fichier ouvert longtemps)
                for (int k = 0; k < 4; k++)
                {
                    Thread.Sleep(250);
                    pid = Detenteur(Recents(), moi);
                    if (pid > 0) return pid;
                }
                var ecarts = new List<KeyValuePair<int, ulong>>();
                foreach (var kv in depart)
                {
                    ulong apres = Ecrits(kv.Key);
                    if (apres > kv.Value && apres - kv.Value > (ulong)SEUIL_ECRIT * (ulong)fenetre)
                        ecarts.Add(new KeyValuePair<int, ulong>(kv.Key, apres - kv.Value));
                }
                ecarts.Sort((x, y) => y.Value.CompareTo(x.Value));
                foreach (var e in ecarts)
                {
                    if (signes.Contains(e.Key)) continue;
                    if (Authentique(Chemin(e.Key))) { signes.Add(e.Key); continue; }
                    return e.Key;
                }
            }
            return 0;
        }
        // ------------------------------------------------------------ fichiers récemment écrits + gestionnaire de redémarrage
        static readonly LinkedList<KeyValuePair<long, string>> recents = new LinkedList<KeyValuePair<long, string>>();

        public static void NoterEcriture(string chemin)
        {
            if (string.IsNullOrEmpty(chemin)) return;
            lock (recents)
            {
                recents.AddLast(new KeyValuePair<long, string>(DateTime.UtcNow.Ticks, chemin));
                while (recents.Count > 32) recents.RemoveFirst();
            }
        }

        static string[] Recents()
        {
            long limite = DateTime.UtcNow.AddSeconds(-10).Ticks;
            var l = new List<string>();
            lock (recents)
                foreach (var kv in recents)
                    if (kv.Key >= limite && !l.Contains(kv.Value)) l.Add(kv.Value);
            return l.FindAll(File.Exists).ToArray();
        }

        /// <summary>Processus (arrêtable) qui tient l'un des fichiers. Defender, Windows, l'agent et les programmes
        /// SIGNÉS (Word qui enregistre, OneDrive qui synchronise) ne sont jamais désignés.</summary>
        static int Detenteur(string[] fichiers, int moi)
        {
            fichiers = Array.FindAll(fichiers ?? new string[0], f => !string.IsNullOrEmpty(f) && File.Exists(f));
            if (fichiers.Length == 0) return 0;
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            uint s; var cle = new StringBuilder(64);
            try
            {
                if (RmStartSession(out s, 0, cle) != 0) return 0;
                try
                {
                    if (RmRegisterResources(s, (uint)fichiers.Length, fichiers, 0, IntPtr.Zero, 0, null) != 0) return 0;
                    uint besoin, n = 32, raisons = 0;
                    var infos = new RM_PROCESS_INFO[32];
                    if (RmGetList(s, out besoin, ref n, infos, ref raisons) != 0) return 0;
                    for (int i = 0; i < n && i < infos.Length; i++)
                    {
                        int pid = infos[i].Process.Pid;
                        if (pid <= 4 || pid == moi) continue;
                        string c = Chemin(pid), nom = Outils.NomFichierSur(c).ToLowerInvariant();
                        if (c.Length == 0 || Array.IndexOf(SECURITE, nom) >= 0 || c.StartsWith(windows, StringComparison.OrdinalIgnoreCase) || Authentique(c)) continue;
                        return pid;
                    }
                }
                finally { RmEndSession(s); }
            }
            catch (Exception e) { Journal.Ecrire("gestionnaire de redémarrage : " + e.Message); }
            return 0;
        }

        // ------------------------------------------------------------ signature Authenticode (WinVerifyTrust)
        [StructLayout(LayoutKind.Sequential)]
        struct WINTRUST_FILE_INFO { public uint cbStruct; [MarshalAs(UnmanagedType.LPWStr)] public string Chemin; public IntPtr hFile; public IntPtr pgKnownSubject; }
        [StructLayout(LayoutKind.Sequential)]
        struct WINTRUST_DATA
        {
            public uint cbStruct; public IntPtr pPolicyCallbackData, pSIPClientData; public uint dwUIChoice, fdwRevocationChecks, dwUnionChoice;
            public IntPtr pFile; public uint dwStateAction; public IntPtr hWVTStateData, pwszURLReference; public uint dwProvFlags, dwUIContext; public IntPtr pSignatureSettings;
        }
        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        static extern int WinVerifyTrust(IntPtr hwnd, [MarshalAs(UnmanagedType.LPStruct)] Guid action, ref WINTRUST_DATA donnees);
        static readonly Guid VERIFIER_V2 = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

        /// <summary>Exécutable signé (signature intégrée valide, sans accès réseau : révocation non vérifiée) ou
        /// situé sous Windows (composants signés par catalogue, ex. Assistance rapide).</summary>
        public static bool Authentique(string chemin)
        {
            if (string.IsNullOrEmpty(chemin) || !File.Exists(chemin)) return false;
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            if (chemin.StartsWith(windows, StringComparison.OrdinalIgnoreCase)) return true;
            IntPtr pf = IntPtr.Zero;
            try
            {
                var fi = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)), Chemin = chemin };
                pf = Marshal.AllocHGlobal(Marshal.SizeOf(fi));
                Marshal.StructureToPtr(fi, pf, false);
                var d = new WINTRUST_DATA { cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)), dwUIChoice = 2 /* aucune fenêtre */,
                    fdwRevocationChecks = 0, dwUnionChoice = 1 /* fichier */, pFile = pf, dwStateAction = 0,
                    dwProvFlags = 0x10 /* pas de révocation */ | 0x1000 /* cache seulement : jamais de réseau */ };
                return WinVerifyTrust(new IntPtr(-1), VERIFIER_V2, ref d) == 0;
            }
            catch (Exception e) { Journal.Ecrire("signature : " + e.Message); return false; }
            finally { if (pf != IntPtr.Zero) { Marshal.DestroyStructure(pf, typeof(WINTRUST_FILE_INFO)); Marshal.FreeHGlobal(pf); } }
        }

        const int SEUIL_ECRIT = 8 * 1024;    // octets écrits par seconde (cumulés sur la fenêtre) au-delà desquels un candidat est retenu
        static readonly string[] JAMAIS_OUVERTS = { "lsass.exe", "lsaiso.exe", "system.exe", "registry.exe", "memory compression.exe", "secure system.exe" };

        /// <summary>Arrêt du processus si permis. Renvoie (résultat, nom de l'exécutable).</summary>
        public static string Arreter(int pid, ICollection<string> listeBlanche, out string nom)
        {
            nom = "";
            if (pid <= 4) return "inconnu";
            string chemin = Chemin(pid);
            nom = Outils.NomFichierSur(chemin);
            string n = nom.ToLowerInvariant();
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            // un outil de prise en main n'est épargné que s'il est AUTHENTIQUE (signature Authenticode valide, ou
            // composant de Windows) : sinon n'importe quel rançongiciel nommé « anydesk.exe » serait intouchable
            if (listeBlanche.Contains(n) && Authentique(chemin)) return "liste_blanche";
            if (Array.IndexOf(SECURITE, n) >= 0 || Critique(pid) || chemin.Length == 0 ||
                chemin.StartsWith(windows, StringComparison.OrdinalIgnoreCase)) return "systeme";
            try
            {
                // l'arrêt est demandé par TerminateProcess ; un processus en pleine écriture (analysée par Defender)
                // peut mettre plusieurs secondes à disparaître (essai VM : « échec » annoncé à 3 s, arrêté ensuite)
                using (var p = Process.GetProcessById(pid)) { p.Kill(); return p.WaitForExit(8000) ? "fait" : "echec"; }
            }
            catch (ArgumentException) { return "fait"; }   // déjà terminé
            catch (Win32Exception) { return "echec"; }
            catch (InvalidOperationException) { return "fait"; }
        }
    }
}
