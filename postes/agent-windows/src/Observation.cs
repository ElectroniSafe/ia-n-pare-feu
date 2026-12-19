// IA-N Agent — observation : outils de prise en main à distance et connexions entrantes.
// Liste blanche par défaut (modifiable dans la box) : ces logiciels ne sont JAMAIS bloqués ni arrêtés.
// L'agent alerte seulement (sans couper) quand l'un d'eux apparaît pour la 1re fois sur le poste
// (après l'apprentissage) ou démarre hors des heures habituelles.
// Connexions entrantes : pendant l'apprentissage, l'agent note qui se connecte en SMB/RDP/RPC/WinRM
// (adresse du réseau local + service + nombre) pour proposer des exceptions ; rien n'est bloqué.
// Seuls l'identifiant de l'outil (catalogue fixe) et l'adresse locale du poste qui se connecte partent.
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net.NetworkInformation;

namespace IAN.Agent
{
    public static class Catalogue
    {
        // identifiant -> exécutables reconnus (minuscules) ; même catalogue que agent/ianpf_postes.py (OUTILS)
        public static readonly Dictionary<string, string[]> OUTILS = new Dictionary<string, string[]> {
            { "teamviewer", new[] { "teamviewer.exe", "teamviewer_service.exe", "tv_w32.exe", "tv_x64.exe" } },
            { "anydesk", new[] { "anydesk.exe" } },
            { "rustdesk", new[] { "rustdesk.exe" } },
            { "splashtop", new[] { "srservice.exe", "srmanager.exe", "srapp.exe", "strwinclt.exe" } },
            { "screenconnect", new[] { "screenconnect.clientservice.exe", "screenconnect.windowsclient.exe", "connectwisecontrol.client.exe" } },
            { "logmein", new[] { "logmein.exe", "lmiguardiansvc.exe", "logmeinsystray.exe", "lmi_rescue.exe" } },
            { "chrome_remote", new[] { "remoting_host.exe", "remoting_desktop.exe" } },
            { "quickassist", new[] { "quickassist.exe", "remotehelp.exe" } },
            { "ninjaone", new[] { "ninjarmmagent.exe", "ninjarmmagentpatcher.exe", "ncstreamer.exe" } },
            { "datto", new[] { "aemagent.exe", "cagservice.exe" } },
            { "kaseya", new[] { "agentmon.exe", "kaseyaremotecontrolhost.exe" } },
            { "atera", new[] { "ateraagent.exe" } },
            { "nable", new[] { "basupsrvc.exe", "basuptshelper.exe", "winagent.exe" } },
            { "manageengine", new[] { "dcagentservice.exe", "dcagenttrayicon.exe" } },
            { "realvnc", new[] { "vncserver.exe", "vncserverui.exe" } },
            { "tightvnc", new[] { "tvnserver.exe" } },
            { "ultravnc", new[] { "winvnc.exe" } },
            { "supremo", new[] { "supremo.exe", "supremoservice.exe", "supremohelper.exe" } },
            { "dwservice", new[] { "dwagent.exe", "dwagsvc.exe" } },
        };
        static Dictionary<string, string> parExe;

        public static string OutilDe(string exe)
        {
            if (parExe == null)
            {
                var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var kv in OUTILS) foreach (string e in kv.Value) d[e] = kv.Key;
                parExe = d;
            }
            string o; return parExe.TryGetValue(exe ?? "", out o) ? o : null;
        }

        /// <summary>Tous les exécutables du catalogue (jamais arrêtés par l'agent, quelle que soit la liste blanche).</summary>
        public static HashSet<string> TousLesExe()
        {
            var h = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kv in OUTILS) foreach (string e in kv.Value) h.Add(e);
            return h;
        }
    }

    public class Evt { public string Outil, Type; public int Heure; }

    public class Observation
    {
        readonly EtatAgent etat;
        // processus déjà signalés, identifiés par (pid, heure de création) : persistants (état de l'agent) et bornés,
        // pour qu'un redémarrage de l'agent ne ré-alerte pas sur un outil déjà lancé (essai VM 07/12/2026)
        HashSet<string> dejaVus;
        const int DEJA_VUS_MAX = 64;
        public readonly HashSet<string> CheminsOutils = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly Dictionary<string, int> entrants = new Dictionary<string, int>();
        public readonly List<Evt> Evenements = new List<Evt>();
        readonly object verrou = new object();

        public Observation(EtatAgent e)
        {
            etat = e;
            dejaVus = new HashSet<string>(StringComparer.Ordinal);
            lock (etat.Verrou) foreach (object o in etat.ListeObj("pem_vus")) { var s = o as string; if (s != null && s.Length < 40) dejaVus.Add(s); }
        }

        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        static extern IntPtr OpenProcess(uint acces, bool h, int pid);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr h);
        [System.Runtime.InteropServices.DllImport("kernel32.dll")]
        static extern bool GetProcessTimes(IntPtr h, out long creation, out long fin, out long noyau, out long utilisateur);

        /// <summary>« pid:création » : un pid réutilisé par un autre processus après redémarrage n'est pas confondu.</summary>
        static string Cle(int pid)
        {
            long c = 0, f, n, u;
            IntPtr h = OpenProcess(0x1000 /* requête limitée */, false, pid);
            if (h != IntPtr.Zero) { try { GetProcessTimes(h, out c, out f, out n, out u); } finally { CloseHandle(h); } }
            return pid.ToString(System.Globalization.CultureInfo.InvariantCulture) + ":" + c.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        /// <summary>Toutes les 30 s : processus des outils de prise en main (noms seulement, catalogue fermé).</summary>
        public void Processus(bool apprentissage, ICollection<string> autorises, int[] heures, int[] jours)
        {
            var vus = etat.Sous("outils_vus");
            var nouveaux = new HashSet<string>(StringComparer.Ordinal);
            DateTime h = DateTime.Now;
            int jour = h.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)h.DayOfWeek;
            bool horsHeures = h.Hour < heures[0] || h.Hour >= heures[1] || Array.IndexOf(jours, jour) < 0;
            foreach (var p in System.Diagnostics.Process.GetProcesses())
                using (p)
                {
                    string outil = Catalogue.OutilDe(p.ProcessName + ".exe");
                    if (outil == null) continue;
                    string cle = Cle(p.Id);
                    nouveaux.Add(cle);
                    if (dejaVus.Contains(cle)) continue;   // déjà vu lancé (y compris avant un redémarrage de l'agent)
                    string chemin = Processus_.Chemin(p.Id);
                    // seulement un exécutable AUTHENTIQUE (signé, ou composant de Windows) : un programme quelconque
                    // nommé « anydesk.exe » ne doit pas obtenir l'accès aux dossiers protégés
                    if (chemin.Length > 0 && IAN.Agent.Processus.Authentique(chemin)) lock (verrou) CheminsOutils.Add(chemin);
                    var info = Json.Objet(vus, outil);
                    bool premiere = info == null;
                    if (premiere) { info = new Dictionary<string, object> { { "premiere", Outils.Maintenant() }, { "heures", new List<object>() } }; vus[outil] = info; }
                    var hs = Json.Liste(info, "heures", 24);
                    var heuresApprises = new List<object>();
                    foreach (string x in hs) heuresApprises.Add(x);
                    string hh = h.Hour.ToString(System.Globalization.CultureInfo.InvariantCulture);
                    if (apprentissage)
                    {
                        if (!hs.Contains(hh)) { heuresApprises.Add(hh); info["heures"] = heuresApprises; }
                        continue;   // apprentissage : on observe, aucune alerte
                    }
                    lock (verrou)
                    {
                        if (premiere) Evenements.Add(new Evt { Outil = outil, Type = "premiere_fois", Heure = h.Hour });
                        else if (horsHeures && !hs.Contains(hh)) Evenements.Add(new Evt { Outil = outil, Type = "hors_heures", Heure = h.Hour });
                        if (!autorises.Contains(outil)) Evenements.Add(new Evt { Outil = outil, Type = "hors_liste", Heure = h.Hour });
                        if (Evenements.Count > 20) Evenements.RemoveRange(0, Evenements.Count - 20);
                    }
                }
            // seuls les processus encore en cours sont gardés (borné) ; écrit sur disque seulement s'il y a un changement
            if (!nouveaux.SetEquals(dejaVus))
            {
                var l = new List<object>();
                foreach (string c in nouveaux) { if (l.Count >= DEJA_VUS_MAX) break; l.Add(c); }
                etat.Mettre("pem_vus", l);
                etat.Sauver();
            }
            dejaVus = nouveaux;
        }

        /// <summary>Toutes les 20 s pendant l'apprentissage : connexions entrantes établies vers SMB/RDP/RPC/WinRM/VNC.</summary>
        public void Entrants()
        {
            try
            {
                var props = IPGlobalProperties.GetIPGlobalProperties();
                foreach (var c in props.GetActiveTcpConnections())
                {
                    if (c.State != TcpState.Established) continue;
                    string ip = c.RemoteEndPoint.Address.ToString();
                    if (ip.StartsWith("::ffff:", StringComparison.Ordinal)) ip = ip.Substring(7);
                    string svc = PareFeu.ServiceDuPort(c.LocalEndPoint.Port, true);
                    if (svc == null || !Outils.IpLan(ip)) continue;
                    string k = ip + "|" + svc;
                    lock (verrou) { int n; entrants.TryGetValue(k, out n); entrants[k] = n + 1; }
                }
            }
            catch (Exception e) { Journal.Ecrire("observation des connexions : " + e.Message); }
        }

        /// <summary>Observations à envoyer (vidées après un battement réussi).</summary>
        public List<Dictionary<string, object>> PrendreEntrants(bool vider)
        {
            var r = new List<Dictionary<string, object>>();
            lock (verrou)
            {
                foreach (var kv in entrants)
                {
                    string[] p = kv.Key.Split('|');
                    if (r.Count < 50) r.Add(new Dictionary<string, object> { { "ip", p[0] }, { "service", p[1] }, { "n", kv.Value } });
                }
                if (vider) entrants.Clear();
            }
            return r;
        }

        public List<Dictionary<string, object>> PrendreEvenements(bool vider)
        {
            var r = new List<Dictionary<string, object>>();
            lock (verrou)
            {
                foreach (var e in Evenements) r.Add(new Dictionary<string, object> { { "outil", e.Outil }, { "evt", e.Type }, { "heure", e.Heure } });
                if (vider) Evenements.Clear();
            }
            return r;
        }

        public List<string> OutilsVus()
        {
            return new List<string>(etat.Sous("outils_vus").Keys);
        }
    }

    /// <summary>Accès au chemin d'un processus (alias, évite le conflit de nom avec la méthode Observation.Processus).</summary>
    static class Processus_
    {
        public static string Chemin(int pid) { return IAN.Agent.Processus.Chemin(pid); }
    }
}
