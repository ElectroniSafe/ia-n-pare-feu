// IA-N Agent — attribution locale à partir du journal de sécurité Windows. GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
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
        }

        static bool Hexadecimal(string s, out int valeur)
        {
            valeur = 0;
            return s != null && s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                int.TryParse(s.Substring(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out valeur);
        }

        // L'événement 4663 prouve l'utilisation d'un droit d'écriture. Un fichier simplement ouvert,
        // le nom d'un programme ou son débit d'E/S ne sont pas des preuves d'attribution.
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

        // Aucune modification de la stratégie d'audit ou des SACL. Sans trace exploitable, aucun arrêt.
        internal static Ecriture Identifier(string appat, DateTime incident)
        {
            if (string.IsNullOrEmpty(appat)) return null;
            try
            {
                var q = new EventLogQuery("Security", PathType.LogName,
                    "*[System[Provider[@Name='Microsoft-Windows-Security-Auditing'] and EventID=4663 and TimeCreated[timediff(@SystemTime) <= 5000]]]")
                    { ReverseDirection = true };
                Ecriture preuve = null;
                using (var lecteur = new EventLogReader(q))
                {
                    for (int i = 0; i < 256; i++)
                    using (EventRecord ev = lecteur.ReadEvent())
                    {
                        if (ev == null) return preuve;
                        if (!ev.TimeCreated.HasValue) continue;
                        var e = LirePreuve(ev.ToXml(), ev.TimeCreated.Value.ToUniversalTime(), appat, incident);
                        if (e == null) continue;
                        if (preuve != null && (preuve.Pid != e.Pid || !string.Equals(preuve.Image, e.Image, StringComparison.OrdinalIgnoreCase)))
                            return null;
                        preuve = e;
                    }
                }
            }
            catch (Exception e) { Journal.Ecrire("audit 4663 : " + e.GetType().Name); }
            return null;
        }

        internal static bool Correspond(Ecriture e, int pid, DateTime debut, string chemin, int session, bool critique)
        {
            return e != null && pid > 4 && pid == e.Pid && session > 0 && !critique && debut <= e.Instant &&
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
