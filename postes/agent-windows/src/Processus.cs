// IA-N Agent — identification et arrêt du programme qui touche un appât.
// Voie par défaut (celle de la 0.4.1) : mesure des écritures, sans aucun réglage de Windows.
// Complément facultatif, éteint par défaut : preuve d'écriture lue dans l'audit Windows (événement 4663).
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Xml;

namespace IAN.Agent
{
    public static class Processus
    {
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint acces, bool h, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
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

        internal sealed class Ecriture
        {
            public int Pid;
            public DateTime Instant;
            public string Image;
            /// <summary>Vrai : désigné par la mesure des écritures. Faux : preuve lue dans l'audit Windows.</summary>
            public bool Mesure;
        }

        /// <summary>Identification : preuve d'audit d'abord si l'administrateur l'a activée (config.json,
        /// « arret_audit »), puis TOUJOURS la mesure des écritures si l'audit n'a désigné personne.</summary>
        internal static Ecriture Identifier(string appat, DateTime incident, bool audit)
        {
            Ecriture e = audit ? Identifier4663(appat, incident) : null;
            if (e != null) return e;
            int pid = Mesurer(appat);
            if (pid <= 0) return null;
            string image = Chemin(pid);
            return image.Length == 0 ? null : new Ecriture { Pid = pid, Image = image, Instant = DateTime.UtcNow, Mesure = true };
        }

        // ------------------------------------------------------------ mesure des écritures (comportement de la 0.4.1)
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
        [DllImport("kernel32.dll")] static extern bool GetProcessIoCounters(IntPtr h, out IO_COUNTERS c);

        const int SEUIL_ECRIT = 8 * 1024;    // octets écrits par seconde (cumulés sur la fenêtre) au-delà desquels un candidat est retenu
        static readonly string[] JAMAIS_OUVERTS = { "lsass.exe", "lsaiso.exe", "system.exe", "registry.exe", "memory compression.exe", "secure system.exe" };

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
        /// dans LSASS » déclenchée par l'agent lui-même). Un exécutable signé (OneDrive, sauvegarde, outil de
        /// prise en main) n'est jamais désigné : mieux vaut « non identifié » (le pare-feu isole quand même)
        /// qu'un innocent arrêté. Jusqu'à 5 fenêtres d'une seconde : sous l'analyse de Defender, un rançongiciel
        /// ralenti peut n'écrire que quelques dizaines de Ko par seconde.</summary>
        internal static int Mesurer(string fichier)
        {
            int moi = Process.GetCurrentProcess().Id;
            int pid = Detenteur(new[] { fichier }, moi);
            if (pid > 0) return pid;
            string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            var depart = new Dictionary<int, ulong>();
            foreach (var p in Process.GetProcesses())
                using (p)
                {
                    if (p.Id <= 4 || p.Id == moi) continue;
                    string nom;
                    try { nom = p.ProcessName.ToLowerInvariant() + ".exe"; } catch (InvalidOperationException) { continue; }
                    if (Array.IndexOf(SECURITE, nom) >= 0 || Array.IndexOf(JAMAIS_OUVERTS, nom) >= 0) continue;
                    string chemin = Chemin(p.Id);
                    if (chemin.Length == 0 || chemin.StartsWith(windows, StringComparison.OrdinalIgnoreCase) || Critique(p.Id)) continue;
                    depart[p.Id] = Ecrits(p.Id);
                }
            var signes = new HashSet<int>();
            for (int fenetre = 1; fenetre <= 5; fenetre++)
            {
                // qui TIENT les fichiers que l'on voit s'écrire en ce moment dans Documents / Bureau / la clé ?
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

        static readonly LinkedList<KeyValuePair<long, string>> recents = new LinkedList<KeyValuePair<long, string>>();

        /// <summary>Fichier en cours d'écriture ou renommé sous un dossier surveillé (chemin en mémoire seulement,
        /// 32 au plus, 10 s) : sert à demander au gestionnaire de redémarrage qui le tient.</summary>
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
            catch (Exception e) { Journal.Ecrire("gestionnaire de redémarrage : " + e.GetType().Name); }
            return 0;
        }

        // ------------------------------------------------------------ complément facultatif : audit Windows (4663)
        static bool Hexadecimal(string s, out int valeur)
        {
            valeur = 0;
            return s != null && s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(s.Substring(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out valeur);
        }

        // L'événement 4663 prouve l'utilisation d'un droit d'écriture. Il n'existe que si l'administrateur a lui-même
        // activé l'audit du système de fichiers et posé une liste d'audit sur les appâts : l'agent ne règle ni l'un ni l'autre.
        internal static Ecriture LirePreuve(string xml, DateTime heure, string appat, DateTime incident)
        {
            if (string.IsNullOrEmpty(appat) || heure < incident.AddSeconds(-3) || heure > incident.AddSeconds(1)) return null;
            var doc = new XmlDocument { XmlResolver = null };
            doc.LoadXml(xml);
            var champs = new Dictionary<string, string>();
            foreach (XmlElement d in doc.GetElementsByTagName("Data"))
                champs[d.GetAttribute("Name")] = d.InnerText;
            string fichier, masque, pid, image, type;
            int acces, id;
            if (!champs.TryGetValue("ObjectType", out type) || type != "File" ||
                !champs.TryGetValue("ObjectName", out fichier) || !string.Equals(fichier, appat, StringComparison.OrdinalIgnoreCase) ||
                !champs.TryGetValue("AccessMask", out masque) || !Hexadecimal(masque, out acces) || (acces & 6) == 0 ||
                !champs.TryGetValue("ProcessId", out pid) || !Hexadecimal(pid, out id) || id <= 4 ||
                !champs.TryGetValue("ProcessName", out image) || image.Length < 4 || image[1] != ':' || image[2] != '\\') return null;
            return new Ecriture { Pid = id, Image = image, Instant = heure };
        }

        /// <summary>Preuves lues dans l'ordre, la plus récente d'abord. Rend la preuve trouvée quel que soit le nombre
        /// d'événements lus (le plafond ne fait que limiter la lecture) ; deux programmes différents : aucune attribution.</summary>
        internal static Ecriture Choisir(IEnumerable<Ecriture> preuves)
        {
            Ecriture preuve = null;
            foreach (var e in preuves)
            {
                if (e == null) continue;
                if (preuve != null && (preuve.Pid != e.Pid || !string.Equals(preuve.Image, e.Image, StringComparison.OrdinalIgnoreCase)))
                    return null;
                preuve = e;
            }
            return preuve;
        }

        const int EVENEMENTS_MAX = 1024;

        static IEnumerable<Ecriture> Lire4663(string appat, DateTime incident)
        {
            var q = new EventLogQuery("Security", PathType.LogName,
                "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4663 and TimeCreated[timediff(@SystemTime) <= 15000]]]")
                { ReverseDirection = true };
            using (var lecteur = new EventLogReader(q))
                for (int i = 0; i < EVENEMENTS_MAX; i++)
                    using (EventRecord ev = lecteur.ReadEvent())
                    {
                        if (ev == null) yield break;
                        if (!ev.TimeCreated.HasValue) continue;
                        yield return LirePreuve(ev.ToXml(), ev.TimeCreated.Value.ToUniversalTime(), appat, incident);
                    }
        }

        // Le journal peut être écrit avec un léger retard : trois lectures sur une seconde au plus.
        static Ecriture Identifier4663(string appat, DateTime incident)
        {
            if (string.IsNullOrEmpty(appat)) return null;
            for (int essai = 0; essai < 3; essai++)
            {
                try
                {
                    var e = Choisir(Lire4663(appat, incident));
                    if (e != null) return e;
                }
                catch (Exception x) { Journal.Ecrire("audit 4663 : " + x.GetType().Name); return null; }
                Thread.Sleep(500);
            }
            return null;
        }

        internal static bool Correspond(Ecriture e, int pid, DateTime debut, string chemin, int session, bool critique)
        {
            // Preuve d'audit : programme de session utilisateur seulement. Mesure : même règle que la 0.4.1 (un rançongiciel
            // lancé en tâche planifiée ou en service reste arrêtable s'il n'est ni système, ni critique, ni signé).
            return e != null && pid > 4 && pid == e.Pid && (e.Mesure || session > 0) && !critique && debut <= e.Instant &&
                !string.IsNullOrEmpty(chemin) && string.Equals(chemin, e.Image, StringComparison.OrdinalIgnoreCase);
        }

        internal static string Arreter(Ecriture e, out string nom)
        {
            nom = "";
            if (e == null || e.Pid == Process.GetCurrentProcess().Id) return "inconnu";
            try
            {
                // Conserver le même objet et handle durant toute la validation, y compris si le PID est recyclé.
                using (var p = Process.GetProcessById(e.Pid))
                {
                    IntPtr h = p.Handle;
                    var sb = new StringBuilder(1024);
                    int n = sb.Capacity;
                    bool critique;
                    if (!QueryFullProcessImageName(h, 0, sb, ref n) || !IsProcessCritical(h, out critique) ||
                        !Correspond(e, p.Id, p.StartTime.ToUniversalTime(), sb.ToString(), p.SessionId, critique)) return "inconnu";
                    nom = Outils.NomFichierSur(e.Image);
                    if (Array.IndexOf(SECURITE, nom.ToLowerInvariant()) >= 0 ||
                        e.Image.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows) + "\\", StringComparison.OrdinalIgnoreCase))
                        return "systeme";
                    if (!File.Exists(e.Image) || !Outils.SansLien(Path.GetDirectoryName(e.Image)) || Outils.EstLien(e.Image)) return "non_tente";
                    // Dans le protocole 0.4.1 « liste_blanche » désigne un outil de téléassistance.
                    // Une signature valide ne renseigne pas sur la fonction du programme.
                    if (Authentique(e.Image))
                    {
                        Journal.Ecrire("IA-N : arrêt non tenté, signature du programme reconnue.");
                        return "non_tente";
                    }
                    if (p.HasExited) return "non_tente";
                    p.Kill();
                    return p.WaitForExit(8000) ? "fait" : "echec";
                }
            }
            catch (ArgumentException) { return "non_tente"; }
            catch (InvalidOperationException) { return "non_tente"; }
            catch (Win32Exception) { return "echec"; }
        }
    }
}
