// IA-N Agent — copie locale préalable, sur demande d'un administrateur uniquement.
// GPL-3.0-or-later. Ne fait partie ni du service ni des battements. N'envoie rien.
// Un fichier DPAPI sur le même poste ne remplace jamais une sauvegarde déconnectée.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace IAN.Agent
{
    public static class CopieLocale
    {
        static string Chemin()
        {
            using (var id = WindowsIdentity.GetCurrent())
                if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new UnauthorizedAccessException("Administrateur requis.");
            // DPAPI machine permet la reprise par un autre administrateur. Les ACL protègent l'accès au fichier.
            string d = ArchiveLocale.DossierLocal(Dossiers.Racine);
            string raison = ControleDossier.Verifier(d);
            if (raison.Length > 0) throw new DossierNonSur(d, raison);
            return Path.Combine(d, "copie-locale.bin");
        }

        /// <summary>Une seule copie, jamais remplacée. Renvoie le nombre de documents copiés.</summary>
        public static int Creer(string dossier)
        {
            string copie = Chemin();
            string racine = Path.GetDirectoryName(copie);
            if (Directory.EnumerateFileSystemEntries(racine).Take(64).Count() >= 64)
                throw new IOException("Dossier de données plein.");
            var acl = new FileSecurity();
            acl.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            acl.SetAccessRuleProtection(true, false);
            foreach (var sid in new[] { WellKnownSidType.BuiltinAdministratorsSid, WellKnownSidType.LocalSystemSid })
                acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                                                         AccessControlType.Allow));
            return ArchiveLocale.Creer(dossier, copie, acl);
        }

        /// <summary>Sortie neuve à côté du dossier Agent, sous le même parent protégé. Jamais sur les originaux.</summary>
        public static int Restaurer(string destination)
        {
            string copie = Chemin();
            string parent = Path.GetDirectoryName(Path.GetDirectoryName(copie));
            string nom = Path.GetFileName(destination);
            if (!ArchiveLocale.NomSimple(nom) ||
                !string.Equals(Path.Combine(parent, nom), destination, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Indiquer un nouveau dossier directement sous " + parent + ".");
            return ArchiveLocale.Restaurer(copie, destination, ControleDossier.Fermee(true));
        }

        /// <summary>Supprime uniquement la copie. Ne touche jamais aux documents récupérés.</summary>
        public static void Supprimer()
        {
            string copie = Chemin();
            using (ArchiveLocale.Ouvrir(copie)) { }   // refuse aussi les liens physiques
            File.Delete(copie);
        }
    }

    // Moteur sans privilège. Les essais lui fournissent uniquement leurs propres dossiers et droits.
    internal static class ArchiveLocale
    {
        const int MAX_FICHIERS = 256, MAX_DOC = 4 * 1024 * 1024, MAX_TOTAL = 64 * 1024 * 1024;
        const int MAX_BLOC = MAX_DOC + 4096;
        static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
        static readonly byte[] Document = Utf8.GetBytes("IA-N/CopieLocale/1/document");
        static readonly byte[] Empreinte = Utf8.GetBytes("IA-N/CopieLocale/1/empreinte");
        static readonly HashSet<string> Extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".txt", ".csv", ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".rtf", ".jpg", ".jpeg", ".png" };
        const FileAttributes Interdits = FileAttributes.Encrypted | FileAttributes.ReparsePoint | FileAttributes.Offline;

        internal static bool NomSimple(string nom)
        {
            return !string.IsNullOrEmpty(nom) && nom.Length <= 255 && nom == nom.Trim() && !nom.EndsWith(".")
                && nom.IndexOfAny(Path.GetInvalidFileNameChars()) < 0
                && !Regex.IsMatch(nom, @"^(CON|NUL|PRN|AUX|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]) *(?:\.|$)",
                                  RegexOptions.CultureInvariant | RegexOptions.IgnoreCase);
        }

        // Les chemins UNC, espaces de noms Win32, lecteurs réseau et lecteurs substitués sont refusés
        // avant toute énumération. Refus des points d'analyse, y compris les espaces réservés cloud.
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern uint QueryDosDevice(string nom, StringBuilder cible, int taille);

        internal static string DossierLocal(string chemin)
        {
            if (string.IsNullOrEmpty(chemin) || !Regex.IsMatch(chemin, @"^[A-Za-z]:\\") || chemin.IndexOf(':', 2) >= 0)
                throw new IOException("Chemin local absolu requis.");
            string d = chemin.TrimEnd('\\');
            if (d.Length < 4) throw new IOException("Racine du volume refusée.");
            var cible = new StringBuilder(1024);
            var volume = new DriveInfo(d.Substring(0, 3));
            if (QueryDosDevice(d.Substring(0, 2), cible, cible.Capacity) == 0 ||
                !cible.ToString().StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase) ||
                volume.DriveType != DriveType.Fixed || volume.DriveFormat != "NTFS")
                throw new IOException("Seul un disque local fixe NTFS est admis.");
            if (!string.Equals(d, Path.GetFullPath(d), StringComparison.OrdinalIgnoreCase))
                throw new IOException("Chemin non canonique.");
            string courant = d.Substring(0, 3);
            foreach (string nom in d.Substring(3).Split('\\'))
            {
                if (!NomSimple(nom)) throw new IOException("Composant de chemin refusé.");
                courant = Path.Combine(courant, nom);
                if ((File.GetAttributes(courant) & (Interdits | FileAttributes.Directory)) != FileAttributes.Directory)
                    throw new IOException("Dossier lié, chiffré EFS, hors connexion ou non valide.");
            }
            return d;
        }

        [StructLayout(LayoutKind.Sequential)]
        struct Informations
        {
            public FileAttributes Attributs;
            public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Acces, Ecriture;
            public uint Volume, TailleHaute, TailleBasse, Liens, IndexHaut, IndexBas;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern SafeFileHandle CreateFile(string nom, uint acces, FileShare partage, IntPtr securite,
                                               FileMode mode, uint options, IntPtr modele);
        [DllImport("kernel32.dll", SetLastError = true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle h, out Informations info);

        // Garde les composants ouverts sans partage de suppression pendant l'énumération.
        static void Verrouiller(string dossier, List<SafeFileHandle> verrous)
        {
            string courant = dossier.Substring(0, 3);
            foreach (string nom in dossier.Substring(3).Split('\\'))
            {
                courant = Path.Combine(courant, nom);
                var h = CreateFile(courant, 0, FileShare.Read | FileShare.Write, IntPtr.Zero,
                                   FileMode.Open, 0x02200000 /* BACKUP_SEMANTICS | OPEN_REPARSE_POINT */, IntPtr.Zero);
                verrous.Add(h);
                Informations i;
                if (h.IsInvalid || !GetFileInformationByHandle(h, out i) ||
                    (i.Attributs & (Interdits | FileAttributes.Directory)) != FileAttributes.Directory)
                    throw new IOException("Le dossier ne peut pas être sécurisé.");
            }
        }

        internal static FileStream Ouvrir(string chemin)
        {
            var h = CreateFile(chemin, 0x80000000 /* GENERIC_READ */, FileShare.Read, IntPtr.Zero,
                               FileMode.Open, 0x00200000 /* OPEN_REPARSE_POINT */, IntPtr.Zero);
            try
            {
                Informations i;
                if (h.IsInvalid || !GetFileInformationByHandle(h, out i) || i.Liens != 1 ||
                    (i.Attributs & (Interdits | FileAttributes.Directory)) != 0)
                    throw new IOException("Fichier indisponible, lié, chiffré EFS ou hors connexion.");
                return new FileStream(h, FileAccess.Read);
            }
            catch { h.Dispose(); throw; }
        }

        // Ne pas faire disparaître silencieusement le marquage de provenance Windows (Zone.Identifier).
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        struct Flux
        {
            public long Taille;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)] public string Nom;
        }
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern IntPtr FindFirstStreamW(string chemin, int niveau, out Flux f, int options);
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool FindNextStreamW(IntPtr h, out Flux f);
        [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr h);

        static void VerifierFlux(string chemin)
        {
            Flux f;
            IntPtr h = FindFirstStreamW(chemin, 0, out f, 0);
            if (h == new IntPtr(-1)) throw new IOException("Flux NTFS non vérifiables.");
            try
            {
                if (f.Nom != "::$DATA" || FindNextStreamW(h, out f) || Marshal.GetLastWin32Error() != 38 /* ERROR_HANDLE_EOF */)
                    throw new IOException("Document à flux NTFS additionnels, copie annulée.");
            }
            finally { FindClose(h); }
        }

        internal static long Compter(long total, long taille)
        {
            if (taille < 0 || taille > MAX_DOC || total < 0 || total > MAX_TOTAL - taille)
                throw new IOException("Limite de 4 Mio par document ou 64 Mio par copie dépassée.");
            return total + taille;
        }

        static byte[] Capturer(string chemin, ref long total)
        {
            byte[] nom = Utf8.GetBytes(Path.GetFileName(chemin));
            using (var f = Ouvrir(chemin))
            {
                VerifierFlux(chemin);
                long n = f.Length;
                total = Compter(total, n);
                // Un seul document en clair en mémoire. Aucun chemin source dans la copie.
                byte[] clair = new byte[2 + nom.Length + (int)n];
                try
                {
                    Buffer.BlockCopy(BitConverter.GetBytes((ushort)nom.Length), 0, clair, 0, 2);
                    Buffer.BlockCopy(nom, 0, clair, 2, nom.Length);
                    for (int p = 2 + nom.Length; p < clair.Length; )
                    {
                        int lu = f.Read(clair, p, clair.Length - p);
                        if (lu == 0) throw new EndOfStreamException();
                        p += lu;
                    }
                    if (f.Length != n) throw new IOException("Fichier modifié pendant la copie.");
                    return ProtectedData.Protect(clair, Document, DataProtectionScope.LocalMachine);
                }
                finally { Array.Clear(clair, 0, clair.Length); }
            }
        }

        // Suite de [longueur Int32, bloc DPAPI] puis 0 et empreinte DPAPI de toute la suite ordonnée.
        // Le pied de fichier détecte aussi la perte, la duplication ou le déplacement d'un bloc complet.
        static void Completer(HashAlgorithm h, byte[] bloc)
        {
            h.TransformBlock(BitConverter.GetBytes(bloc.Length), 0, 4, null, 0);
            h.TransformBlock(bloc, 0, bloc.Length, null, 0);
        }

        static int Ecrire(string dossier, BinaryWriter w)
        {
            int n = 0, examines = 0;
            long total = 0;
            var noms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var h = SHA256.Create())
            {
                foreach (var f in new DirectoryInfo(dossier).EnumerateFileSystemInfos())
                {
                    if (++examines > 4096) throw new IOException("Trop d'entrées dans ce dossier.");
                    if (!Extensions.Contains(f.Extension) ||
                        (f.Attributes & (FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System)) != 0) continue;
                    if (++n > MAX_FICHIERS || !NomSimple(f.Name) || !noms.Add(f.Name))
                        throw new IOException("Plus de 256 documents, nom en double ou non valide.");
                    if ((f.Attributes & Interdits) != 0) throw new IOException("Document lié, chiffré EFS ou hors connexion.");
                    var bloc = Capturer(f.FullName, ref total);
                    if (bloc.Length > MAX_BLOC) throw new IOException("Bloc trop grand.");
                    Completer(h, bloc);
                    w.Write(bloc.Length);
                    w.Write(bloc);
                }
                if (n == 0) throw new IOException("Aucun document admissible.");
                h.TransformFinalBlock(new byte[0], 0, 0);
                w.Write(0);
                byte[] sceau = ProtectedData.Protect(h.Hash, Empreinte, DataProtectionScope.LocalMachine);
                w.Write(sceau.Length);
                w.Write(sceau);
                return n;
            }
        }

        internal static int Creer(string dossier, string copie, FileSecurity acl)
        {
            if (File.Exists(copie)) throw new IOException("Une copie existe déjà. Aucune modification.");
            dossier = DossierLocal(dossier);
            string tmp = copie + "." + Guid.NewGuid().ToString("N") + ".tmp";
            bool cree = false;
            var verrous = new List<SafeFileHandle>();
            try
            {
                Verrouiller(dossier, verrous);
                int n;
                using (var f = new FileStream(tmp, FileMode.CreateNew, FileSystemRights.Write, FileShare.None, 4096,
                                              FileOptions.None, acl))
                using (var w = new BinaryWriter(f))
                {
                    cree = true;
                    n = Ecrire(dossier, w);
                    w.Flush();
                    f.Flush(true);
                }
                File.Move(tmp, copie);   // même dossier, publication atomique sans remplacement
                cree = false;
                return n;
            }
            finally
            {
                foreach (var h in verrous) h.Dispose();
                if (cree) File.Delete(tmp);
            }
        }

        static void Extraire(byte[] bloc, string dossier, List<string> fichiers, ref long total)
        {
            byte[] clair = ProtectedData.Unprotect(bloc, Document, DataProtectionScope.LocalMachine);
            try
            {
                if (clair.Length < 3) throw new InvalidDataException();
                int lg = BitConverter.ToUInt16(clair, 0);
                int debut = 2 + lg, n = clair.Length - debut;
                total = Compter(total, n);
                string nom = Utf8.GetString(clair, 2, lg);
                if (!NomSimple(nom) || !Extensions.Contains(Path.GetExtension(nom))) throw new InvalidDataException();
                string chemin = Path.Combine(dossier, nom);
                using (var f = new FileStream(chemin, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    fichiers.Add(chemin);
                    f.Write(clair, debut, n);
                    f.Flush(true);
                }
            }
            finally { Array.Clear(clair, 0, clair.Length); }
        }

        // Valider l'intégralité de la copie avant la première écriture en clair, sur le même fichier
        // ouvert sans partage d'écriture. Ne garder que les positions des blocs pour la deuxième passe.
        static List<long> Verifier(BinaryReader r)
        {
            var positions = new List<long>();
            using (var h = SHA256.Create())
            {
                for (int n = r.ReadInt32(); n != 0; n = r.ReadInt32())
                {
                    if (n < 0 || n > MAX_BLOC || positions.Count >= MAX_FICHIERS) throw new InvalidDataException();
                    positions.Add(r.BaseStream.Position - 4);
                    var bloc = r.ReadBytes(n);
                    if (bloc.Length != n) throw new EndOfStreamException();
                    Completer(h, bloc);
                }
                h.TransformFinalBlock(new byte[0], 0, 0);
                int taille = r.ReadInt32();
                if (positions.Count == 0 || taille < 1 || taille > 4096 ||
                    taille != r.BaseStream.Length - r.BaseStream.Position ||
                    !h.Hash.SequenceEqual(ProtectedData.Unprotect(r.ReadBytes(taille), Empreinte, DataProtectionScope.LocalMachine)))
                    throw new InvalidDataException("Empreinte de la copie incorrecte.");
                return positions;
            }
        }

        internal static int Restaurer(string copie, string destination, DirectorySecurity acl)
        {
            if (File.Exists(destination) || Directory.Exists(destination)) throw new IOException("La destination existe déjà.");
            string parent = DossierLocal(Path.GetDirectoryName(destination));
            string tmp = Path.Combine(parent, "reprise-" + Guid.NewGuid().ToString("N"));
            var fichiers = new List<string>();
            using (var f = Ouvrir(copie))
            using (var r = new BinaryReader(f))
            {
                if (f.Length > MAX_TOTAL + MAX_FICHIERS * 4100 + 4104) throw new InvalidDataException();
                var positions = Verifier(r);
                Directory.CreateDirectory(tmp, acl);
                try
                {
                    long total = 0;
                    foreach (var position in positions)
                    {
                        f.Position = position;
                        int taille = r.ReadInt32();
                        if (taille < 1 || taille > MAX_BLOC) throw new InvalidDataException();
                        Extraire(r.ReadBytes(taille), tmp, fichiers, ref total);
                    }
                    Directory.Move(tmp, destination);   // visible sous le nom demandé seulement après vérification complète
                    return fichiers.Count;
                }
                catch
                {
                    foreach (var fichier in fichiers) File.Delete(fichier);
                    Directory.Delete(tmp, false);
                    throw;
                }
            }
        }
    }
}
