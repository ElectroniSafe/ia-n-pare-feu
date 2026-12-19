// IA-N Agent — isolement des postes voisins par le Pare-feu Windows (API COM HNetCfg.FwPolicy2).
// Règles ENTRANTES « IA-N Agent » (groupe « IA-N Agent », noms « IANagent-… ») qui REFUSENT SMB, NetBIOS,
// RPC (135 + ports dynamiques RPC), WinRM et le Bureau à distance natif (RDP) venant de toute adresse
// SAUF : la box, les postes administrateurs, les serveurs et les exceptions (complément calculé, car
// une règle de blocage prime toujours sur une règle d'autorisation dans le Pare-feu Windows).
// L'agent ne crée AUCUNE règle d'autorisation : il ne rouvre jamais ce qui était fermé.
// Rien ne touche aux connexions SORTANTES : TeamViewer, AnyDesk, RustDesk, etc. passent par Internet
// et ne sont jamais concernés. VNC (5900) n'est pas visé.
// Cohérence avec outils/isolement-postes.ps1 (groupe « IA-N isolement ») : mêmes services ; ce script
// crée en plus des règles d'autorisation et vise la plage 49152-65535 ; l'agent vise le mot-clé « RPC »
// (seuls les ports réellement ouverts par le service RPC). Les deux peuvent coexister : un blocage de
// l'un l'emporte. L'agent signale le doublon à la box (« doublon_script »).
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;

namespace IAN.Agent
{
    public static class PareFeu
    {
        public const string GROUPE = "IA-N Agent";
        const string PREFIXE = "IANagent-";
        const int TCP = 6, UDP = 17, ENTRANT = 1, BLOQUER = 0, TOUS_PROFILS = 0x7FFFFFFF;

        public class Service { public string Cle, Ports; public int Protocole; public string Nom; }
        public static readonly Service[] SERVICES = {
            new Service { Cle = "SMB",     Protocole = TCP, Ports = "445,139",   Nom = "smb" },
            new Service { Cle = "NetBIOS", Protocole = UDP, Ports = "137,138",   Nom = "netbios" },
            new Service { Cle = "RDP-TCP", Protocole = TCP, Ports = "3389",      Nom = "rdp" },
            new Service { Cle = "RDP-UDP", Protocole = UDP, Ports = "3389",      Nom = "rdp" },
            new Service { Cle = "WinRM",   Protocole = TCP, Ports = "5985,5986", Nom = "winrm" },
            new Service { Cle = "RPC-EPMap", Protocole = TCP, Ports = "135",     Nom = "rpc" },
            new Service { Cle = "RPC-Dyn", Protocole = TCP, Ports = "RPC",       Nom = "rpc" },
        };

        /// <summary>Service visé par un port local (observation et journal des refus).</summary>
        public static string ServiceDuPort(int port, bool tcp)
        {
            if (tcp && (port == 445 || port == 139)) return "smb";
            if (!tcp && (port == 137 || port == 138)) return "netbios";
            if (port == 3389) return "rdp";
            if (tcp && (port == 5985 || port == 5986)) return "winrm";
            if (tcp && port == 135) return "rpc";
            if (tcp && (port == 5900 || port == 5800)) return "vnc";
            return null;
        }

        static dynamic Politique() { return Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2")); }

        public class Lecture { public int ProfilsActifs, Regles; public bool Doublon; }

        public static Lecture Lire()
        {
            var l = new Lecture();
            try
            {
                dynamic p = Politique();
                foreach (int prof in new[] { 1, 2, 4 }) if ((bool)p.FirewallEnabled[prof]) l.ProfilsActifs++;
                foreach (dynamic r in p.Rules)
                {
                    string g = r.Grouping as string;
                    if (g == GROUPE) l.Regles++;
                    else if (g == "IA-N isolement") l.Doublon = true;
                }
            }
            catch (Exception e) { Journal.Ecrire("lecture pare-feu : " + e.Message); }
            return l;
        }

        // ------------------------------------------------------------ adresses : complément de la liste permise
        static uint V4(IPAddress a) { byte[] b = a.GetAddressBytes(); return (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]); }
        static string Txt(uint n) { return string.Format(CultureInfo.InvariantCulture, "{0}.{1}.{2}.{3}", n >> 24, (n >> 16) & 255, (n >> 8) & 255, n & 255); }

        /// <summary>Plages IPv4 et IPv6 à BLOQUER = tout sauf les adresses permises (et la boucle locale).</summary>
        public static string Complement(IEnumerable<string> permises)
        {
            var l = new List<KeyValuePair<uint, uint>> { new KeyValuePair<uint, uint>(0x7F000000u, 0x7FFFFFFFu) };
            foreach (string s in permises)
            {
                IPAddress a;
                if (Outils.IpLan(s) && IPAddress.TryParse(s, out a)) { uint n = V4(a); l.Add(new KeyValuePair<uint, uint>(n, n)); }
            }
            l.Sort((x, y) => x.Key.CompareTo(y.Key));
            var sortie = new List<string>();
            ulong cur = 0;
            foreach (var kv in l)
            {
                if (kv.Key > cur) sortie.Add(kv.Key - 1 == cur ? Txt((uint)cur) : Txt((uint)cur) + "-" + Txt(kv.Key - 1));
                cur = Math.Max(cur, (ulong)kv.Value + 1);
            }
            if (cur <= 0xFFFFFFFFul) sortie.Add(Txt((uint)cur) + "-255.255.255.255");
            // IPv6 : tout sauf ::1 (les postes d'un petit réseau se joignent en IPv4 ; l'administrateur reste en IPv4)
            sortie.Add("::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
            return string.Join(",", sortie);
        }

        public static string Signature(string adresses) { return Outils.Sha256Hex("v1|" + adresses).Substring(0, 16); }

        /// <summary>Pose (ou remplace) les règles. Ne touche qu'aux règles du groupe « IA-N Agent ».</summary>
        public static bool Appliquer(IEnumerable<string> permises, out string signature)
        {
            string adresses = Complement(permises);
            signature = Signature(adresses);
            try
            {
                Retirer();
                dynamic p = Politique();
                foreach (var s in SERVICES)
                {
                    dynamic r = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule"));
                    r.Name = PREFIXE + s.Cle + "-Bloquer";
                    r.Description = "IA-N Agent : refuse " + s.Cle + " venant des autres postes (sig=" + signature + "). Retrait : desinstallation de l'agent.";
                    r.Grouping = GROUPE;
                    r.Protocol = s.Protocole;
                    r.LocalPorts = s.Ports;
                    r.RemoteAddresses = adresses;
                    r.Direction = ENTRANT;
                    r.Action = BLOQUER;
                    r.Profiles = TOUS_PROFILS;
                    r.InterfaceTypes = "All";
                    r.Enabled = true;
                    p.Rules.Add(r);
                }
                return true;
            }
            catch (Exception e) { Journal.Ecrire(Langues.T("parefeu.echec", e.Message)); return false; }
        }

        public static int Retirer()
        {
            int n = 0;
            try
            {
                dynamic p = Politique();
                var noms = new List<string>();
                foreach (dynamic r in p.Rules) if ((r.Grouping as string) == GROUPE) noms.Add((string)r.Name);
                foreach (string nom in noms) { p.Rules.Remove(nom); n++; }
            }
            catch (Exception e) { Journal.Ecrire("retrait des règles : " + e.Message); }
            return n;
        }

        /// <summary>Active le journal des paquets refusés (pfirewall.log) : sert à expliquer chaque blocage à la box.</summary>
        public static void ActiverJournalRefus()
        {
            try
            {
                string netsh = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "netsh.exe");
                var psi = new System.Diagnostics.ProcessStartInfo(netsh, "advfirewall set allprofiles logging droppedconnections enable")
                    { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true };
                using (var pr = System.Diagnostics.Process.Start(psi)) { pr.StandardOutput.ReadToEnd(); pr.WaitForExit(15000); }
            }
            catch (Exception e) { Journal.Ecrire("journal des refus : " + e.Message); }
        }

        /// <summary>Lit les nouveaux refus (DROP … RECEIVE) visant les services isolés, venant du réseau local.</summary>
        public static Dictionary<string, int> LireRefus(ref long position)
        {
            var r = new Dictionary<string, int>();
            string chemin = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"LogFiles\Firewall\pfirewall.log");
            try
            {
                if (!File.Exists(chemin)) return r;
                using (var f = new FileStream(chemin, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                {
                    if (position > f.Length || position < 0) position = 0;   // journal tourné
                    if (f.Length - position > 4 * 1024 * 1024) position = f.Length - 4 * 1024 * 1024;
                    f.Seek(position, SeekOrigin.Begin);
                    using (var lec = new StreamReader(f, Encoding.ASCII))
                    {
                        string l;
                        while ((l = lec.ReadLine()) != null)
                        {
                            // date heure action protocole src-ip dst-ip src-port dst-port taille … chemin
                            string[] c = l.Split(' ');
                            if (c.Length < 8 || c[2] != "DROP" || l.IndexOf("RECEIVE", StringComparison.Ordinal) < 0) continue;
                            int port;
                            if (!int.TryParse(c[7], out port) || !Outils.IpLan(c[4])) continue;
                            string svc = ServiceDuPort(port, c[3] == "TCP");
                            if (svc == null || svc == "vnc") continue;
                            string k = c[4] + "|" + svc;
                            int n; r.TryGetValue(k, out n); r[k] = n + 1;
                        }
                        position = f.Length;
                    }
                }
            }
            catch (Exception e) { Journal.Ecrire("pfirewall.log : " + e.Message); }
            return r;
        }
    }
}
