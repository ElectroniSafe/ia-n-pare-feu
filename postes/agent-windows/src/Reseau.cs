// IA-N Agent — dialogue HTTPS avec la box (port 8444) : appairage, battement de cœur, arrêt propre.
// Sécurité :
//  - TLS 1.2+ ; le certificat de la box est ÉPINGLÉ (empreinte SHA-256) à l'appairage, puis exigé à
//    chaque connexion (aucune autorité de certification n'entre en jeu) ;
//  - appairage sans empreinte fournie : DÉFI. L'agent envoie un nombre au hasard ; la box répond
//    HMAC(code, nombre | empreinte de SON certificat). L'agent vérifie avec le code AVANT de l'envoyer :
//    un intermédiaire qui ne connaît pas le code ne peut ni répondre, ni le recevoir ;
//  - jeton propre au poste, chiffré par DPAPI (portée machine) dans un dossier réservé à SYSTEM/Administrateurs ;
//  - aucun mandataire (proxy) pris dans la configuration de Windows, aucune redirection suivie ;
//  - la réponse de la box ne contient que des réglages (listes d'adresses, d'outils, d'empreintes),
//    tous revalidés ; AUCUNE commande n'est exécutée.
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace IAN.Agent
{
    public class ErreurBox : Exception
    {
        public int Code;
        public ErreurBox(int code, string m) : base(m) { Code = code; }
    }

    public static class Reseau
    {
        public const int TAILLE_MAX = 16 * 1024;
        static Reseau()
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288;   // TLS 1.2 + 1.3 (4.8)
            ServicePointManager.Expect100Continue = false;
        }

        public static string EmpreinteDe(X509Certificate c)
        {
            using (var h = SHA256.Create()) return Outils.Hex(h.ComputeHash(c.GetRawCertData()));
        }

        public static string Normaliser(string empreinte)
        {
            var sb = new StringBuilder();
            foreach (char c in (empreinte ?? "").ToLowerInvariant())
            {
                if ("0123456789abcdef".IndexOf(c) >= 0) sb.Append(c);
                else if (c != ':' && c != ' ' && c != '-') return "";
            }
            return sb.Length == 64 ? sb.ToString() : "";
        }

        /// <summary>POST JSON. empreinte = "" : n'importe quel certificat accepté, et l'empreinte vue est rendue (défi seulement).</summary>
        public static Dictionary<string, object> Poster(string box, int port, string chemin, object corps, string jeton,
                                                         string empreinte, out string empreinteVue, int delaiMs = 10000)
        {
            string vue = "";
            byte[] octets = Encoding.UTF8.GetBytes(Json.Ecrire(corps));
            if (octets.Length > TAILLE_MAX) throw new ErreurBox(413, "message trop gros");
            var req = (HttpWebRequest)WebRequest.Create("https://" + box + ":" + port + chemin);
            req.Method = "POST";
            req.ContentType = "application/json";
            req.Timeout = delaiMs; req.ReadWriteTimeout = delaiMs;
            req.Proxy = null;
            req.AllowAutoRedirect = false;
            req.KeepAlive = false;
            req.UserAgent = "IA-N-Agent";
            req.ServerCertificateValidationCallback = (s, cert, chaine, err) =>
            {
                if (cert == null) return false;
                vue = EmpreinteDe(cert);
                return empreinte == "" || string.Equals(vue, empreinte, StringComparison.Ordinal);
            };
            if (!string.IsNullOrEmpty(jeton)) req.Headers["Authorization"] = "Bearer " + jeton;
            req.ContentLength = octets.Length;
            try
            {
                using (var s = req.GetRequestStream()) s.Write(octets, 0, octets.Length);
                using (var rep = (HttpWebResponse)req.GetResponse()) { empreinteVue = vue; return Lire(rep); }
            }
            catch (WebException e)
            {
                empreinteVue = vue;
                var rep = e.Response as HttpWebResponse;
                if (rep != null)
                    using (rep)
                    {
                        Dictionary<string, object> d;
                        try { d = Lire(rep); } catch { d = new Dictionary<string, object>(); }
                        var err = new ErreurBox((int)rep.StatusCode, Json.Texte(d, "erreur", "?"));
                        if (d.ContainsKey("seq")) err.Data["seq"] = Json.Entier(d, "seq", 0);
                        throw err;
                    }
                // « certificat différent » seulement si un certificat a VRAIMENT été vu et ne correspond pas ; sinon
                // c'est une panne TLS (essai VM : à l'extinction de Windows, échec TLS annoncé à tort comme une
                // usurpation de la box)
                if ((e.Status == WebExceptionStatus.TrustFailure || e.Status == WebExceptionStatus.SecureChannelFailure) &&
                    vue.Length > 0 && empreinte != "" && !string.Equals(vue, empreinte, StringComparison.Ordinal))
                    throw new ErreurBox(-2, Langues.T("empreinte.refusee"));
                throw new ErreurBox(-1, e.Message);
            }
        }

        static Dictionary<string, object> Lire(HttpWebResponse rep)
        {
            using (var s = rep.GetResponseStream())
            {
                var ms = new MemoryStream();
                var tampon = new byte[4096];
                int n;
                while ((n = s.Read(tampon, 0, tampon.Length)) > 0)
                {
                    ms.Write(tampon, 0, n);
                    if (ms.Length > 256 * 1024) throw new ErreurBox(-3, "réponse trop grosse");
                }
                return Json.Lire(Encoding.UTF8.GetString(ms.ToArray()));
            }
        }

        /// <summary>Appairage par code ; empreinteAttendue facultative (sinon défi HMAC avec le code).</summary>
        public static void Appairer(string box, int port, string code, string empreinteAttendue, string nom, string langue)
        {
            code = (code ?? "").Replace("-", "").Replace(" ", "").ToUpperInvariant();
            if (code.Length != 16) throw new ErreurBox(0, "code d'appairage : 16 caractères attendus");
            Dossiers.Preparer();   // dossier contrôlé AVANT tout échange (jamais de jeton dans un dossier douteux)
            string empreinte = Normaliser(empreinteAttendue);
            if (!string.IsNullOrEmpty(empreinteAttendue) && empreinte.Length == 0) throw new ErreurBox(-2, "empreinte invalide");
            var nonceB = new byte[32];
            using (var g = RandomNumberGenerator.Create()) g.GetBytes(nonceB);
            string nonce = Convert.ToBase64String(nonceB).TrimEnd('=').Replace('+', '-').Replace('/', '_');
            string vue;
            var d = Poster(box, port, "/v1/defi", new Dictionary<string, object> { { "v", 1 }, { "code_id", code.Substring(0, 4) }, { "nonce", nonce } },
                           null, empreinte, out vue);
            byte[] cle;
            using (var h = SHA256.Create()) cle = h.ComputeHash(Encoding.UTF8.GetBytes("ianpf-postes-v1|" + code));
            string attendu;
            using (var hm = new HMACSHA256(cle)) attendu = Outils.Hex(hm.ComputeHash(Encoding.UTF8.GetBytes("defi|" + nonce + "|" + vue)));
            if (!Egal(attendu, Json.Texte(d, "preuve", ""))) throw new ErreurBox(-2, Langues.T("appairage.preuve_fausse"));
            string vue2;
            var corps = new Dictionary<string, object> { { "v", 1 }, { "code", code }, { "agent", Programme.VERSION } };
            if (!string.IsNullOrEmpty(nom)) corps["nom"] = nom;
            d = Poster(box, port, "/v1/appairer", corps, null, vue, out vue2);
            string poste = Json.Texte(d, "poste", ""), jeton = Json.Texte(d, "jeton", "");
            if (poste.Length != 11 || jeton.Length < 40) throw new ErreurBox(0, "réponse d'appairage invalide");
            Dossiers.Preparer();
            Json.EcrireFichier(Dossiers.Config, new Dictionary<string, object> {
                { "box", box }, { "port", port }, { "poste", poste }, { "empreinte", vue }, { "langue", langue ?? "" } });
            File.WriteAllBytes(Dossiers.Jeton, ProtectedData.Protect(Encoding.UTF8.GetBytes(jeton), Encoding.UTF8.GetBytes("IA-N"), DataProtectionScope.LocalMachine));
            ControleDossier.ProprietaireAdmins(Dossiers.Jeton);
        }

        public static string LireJeton()
        {
            try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(Dossiers.Jeton), Encoding.UTF8.GetBytes("IA-N"), DataProtectionScope.LocalMachine)); }
            catch { return ""; }
        }

        static bool Egal(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int d = 0;
            for (int i = 0; i < a.Length; i++) d |= a[i] ^ b[i];
            return d == 0;
        }
    }

    /// <summary>Réglages reçus de la box, revalidés (listes bornées, adresses privées, outils du catalogue).</summary>
    public class Reglages
    {
        public long ApprentissageFin;
        public List<string> Outils = new List<string>(Catalogue.OUTILS.Keys), Admins = new List<string>(), Serveurs = new List<string>(),
            Exceptions = new List<string>();
        public string Box = "";
        public int[] Heures = { 7, 20 }, Jours = { 1, 2, 3, 4, 5 };
        public long Acquitte, Isolement;
        /// <summary>Heure (poste) de la dernière réponse valide de la box : la règle SMB d'isolement en dépend.</summary>
        public long Reponse;
        public int Intervalle = 60;
        public long RafaleSeuil = Rafale.SeuilDefaut, RafaleFenetreS = Rafale.FenetreDefautS;

        public static Reglages Depuis(Dictionary<string, object> d, Reglages ancien)
        {
            // Construire une nouvelle vue avant publication aux autres fils.
            var r = ancien == null ? new Reglages() : (Reglages)ancien.MemberwiseClone();
            if (d == null) return r;
            r.ApprentissageFin = Json.Entier(d, "apprentissage_fin", r.ApprentissageFin);
            var o = Json.Liste(d, "outils_autorises", 64);
            if (d.ContainsKey("outils_autorises")) r.Outils = o.FindAll(x => Catalogue.OUTILS.ContainsKey(x));
            r.Admins = Json.Liste(d, "admins", 256).FindAll(IAN.Agent.Outils.IpLan);
            r.Serveurs = Json.Liste(d, "serveurs", 256).FindAll(IAN.Agent.Outils.IpLan);
            r.Exceptions = Json.Liste(d, "exceptions", 256).FindAll(IAN.Agent.Outils.IpLan);
            string b = Json.Texte(d, "box", "");
            r.Box = IAN.Agent.Outils.IpLan(b) ? b : r.Box;
            object hv; d.TryGetValue("heures", out hv);
            // JavaScriptSerializer rend un tableau JSON en object[] (pas en ArrayList) : avec « as ArrayList », les
            // heures et jours réglés dans la box n'étaient JAMAIS appliqués (essai VM : aucune alerte « hors heures »)
            var ha = hv as System.Collections.IList;
            if (ha != null && ha.Count == 2 && ha[0] is int && ha[1] is int && (int)ha[0] >= 0 && (int)ha[0] < (int)ha[1] && (int)ha[1] <= 24)
                r.Heures = new[] { (int)ha[0], (int)ha[1] };
            object jv; d.TryGetValue("jours", out jv);
            var ja = jv as System.Collections.IList;
            if (ja != null && ja.Count <= 7)
            {
                var l = new List<int>();
                foreach (object x in ja) if (x is int && (int)x >= 1 && (int)x <= 7) l.Add((int)x);
                r.Jours = l.ToArray();
            }
            r.Acquitte = Math.Max(0, Json.Entier(d, "acquitte", 0));
            r.Isolement = Json.Entier(d, "incident_isole", 0);
            var rf = Json.Objet(d, "rafale");
            long rs = Json.Entier(rf, "seuil", Rafale.SeuilDefaut), rw = Json.Entier(rf, "fenetre_s", Rafale.FenetreDefautS);
            r.RafaleSeuil = rs >= Rafale.SeuilMin && rs <= Rafale.SeuilMax ? rs : Rafale.SeuilDefaut;
            r.RafaleFenetreS = rw >= Rafale.FenetreMinS && rw <= Rafale.FenetreMaxS ? rw : Rafale.FenetreDefautS;
            long iv = Json.Entier(d, "intervalle", 60);
            r.Intervalle = iv >= 30 && iv <= 600 ? (int)iv : 60;
            return r;
        }

        /// <summary>Adresses qui gardent l'accès aux services isolés : box + administrateurs + serveurs + exceptions.</summary>
        public List<string> Permises()
        {
            var l = new List<string>();
            if (Box.Length > 0) l.Add(Box);
            l.AddRange(Admins); l.AddRange(Serveurs); l.AddRange(Exceptions);
            return l;
        }
    }
}
