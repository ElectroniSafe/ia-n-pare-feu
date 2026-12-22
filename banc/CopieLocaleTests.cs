// IA-N Agent — essai local sans élévation de la copie manuelle. GPL-3.0-or-later.
// Le moteur de production est exercé avec le SID du lanceur sur des documents synthétiques.
// Aucun recours au service, aux profils des utilisateurs, au réseau ou au dossier réel de l'agent.
using System;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace IAN.Agent
{
    internal static class CopieLocaleTests
    {
        static int controles;
        static void Exiger(bool ok, string nom)
        {
            if (!ok) throw new Exception("Échec copie locale : " + nom);
            controles++;
        }

        static void Refus(Action essai, string nom)
        {
            try { essai(); }
            catch (IOException) { controles++; return; }
            catch (InvalidDataException) { controles++; return; }
            catch (CryptographicException) { controles++; return; }
            throw new Exception("Refus attendu : " + nom);
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern bool CreateHardLink(string lien, string cible, IntPtr attributs);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFile(string nom, uint acces, FileShare partage, IntPtr securite,
                                               FileMode mode, uint options, IntPtr modele);

        public static int Executer(string racine)
        {
            controles = 0;
            string baseTest = ArchiveLocale.DossierLocal(Path.GetFullPath(racine));
            var dossierAcl = new DirectorySecurity();
            var fichierAcl = new FileSecurity();
            using (var id = WindowsIdentity.GetCurrent())
            {
                dossierAcl.SetAccessRuleProtection(true, false);
                dossierAcl.AddAccessRule(new FileSystemAccessRule(id.User, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
                fichierAcl.SetOwner(id.User);
                fichierAcl.SetAccessRuleProtection(true, false);
                fichierAcl.AddAccessRule(new FileSystemAccessRule(id.User, FileSystemRights.FullControl, AccessControlType.Allow));
            }
            string essai = Path.Combine(baseTest, "copie-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(essai, dossierAcl);
            try
            {
                string source = Directory.CreateDirectory(Path.Combine(essai, "originaux")).FullName;
                string archive = Path.Combine(essai, "copie.bin");
                string sortie = Path.Combine(essai, "reprise");
                string nom = "Trésorerie-été.txt", original = Path.Combine(source, nom);
                var document = Encoding.UTF8.GetBytes("Contenu synthétique confidentiel 246813579");
                File.WriteAllBytes(original, document);
                File.WriteAllBytes(Path.Combine(source, "Vide.csv"), new byte[0]);
                File.WriteAllBytes(Path.Combine(source, "Tableau.xlsx"), new byte[] { 0, 1, 255, 254 });
                File.WriteAllText(Path.Combine(source, "hors-liste.bin"), "ignoré");
                string cache = Path.Combine(source, "appat.pdf");
                File.WriteAllText(cache, "invisible");
                File.SetAttributes(cache, FileAttributes.Hidden);
                File.WriteAllText(Path.Combine(Directory.CreateDirectory(Path.Combine(source, "sous")).FullName, nom), "ignoré");

                Exiger(ArchiveLocale.Creer(source, archive, fichierAcl) == 3, "sélection au premier niveau");
                byte[] intacte = File.ReadAllBytes(archive);
                string brut = Encoding.UTF8.GetString(intacte);
                Exiger(!brut.Contains(nom) && !brut.Contains(Encoding.UTF8.GetString(document)), "pas de nom ni de texte en clair");
                Refus(() => ArchiveLocale.Creer(source, archive, fichierAcl), "remplacement interdit");
                Exiger(intacte.SequenceEqual(File.ReadAllBytes(archive)), "copie conservée");

                // Simulation bénigne : seul le document créé plus haut est remplacé par un marqueur puis renommé.
                File.WriteAllText(original, "SIMULATION");
                File.Move(original, original + ".simule");
                Exiger(ArchiveLocale.Restaurer(archive, sortie, dossierAcl) == 3, "nombre de documents récupérés");
                Exiger(Directory.GetFiles(sortie).Length == 3 && Directory.GetDirectories(sortie).Length == 0,
                       "pas de récupération hors périmètre");
                Exiger(File.ReadAllBytes(Path.Combine(sortie, nom)).SequenceEqual(document), "octets et nom Unicode retrouvés");
                Exiger(File.ReadAllBytes(Path.Combine(sortie, "Tableau.xlsx")).SequenceEqual(new byte[] { 0, 1, 255, 254 })
                       && new FileInfo(Path.Combine(sortie, "Vide.csv")).Length == 0, "binaire et fichier vide");
                Exiger(!File.Exists(original) && File.ReadAllText(original + ".simule") == "SIMULATION", "originaux intacts");
                Exiger(Directory.GetAccessControl(sortie).AreAccessRulesProtected, "dossier de reprise à héritage coupé");
                Refus(() => ArchiveLocale.Restaurer(archive, sortie, dossierAcl), "destination déjà présente");
                Exiger(File.ReadAllBytes(Path.Combine(sortie, nom)).SequenceEqual(document), "récupération existante conservée");

                string refusee = Path.Combine(essai, "refusee");
                Action relire = () => ArchiveLocale.Restaurer(archive, refusee, dossierAcl);
                var modifiee = (byte[])intacte.Clone();
                modifiee[modifiee.Length / 2] ^= 1;
                File.WriteAllBytes(archive, modifiee);
                Refus(relire, "bloc corrompu");
                File.WriteAllBytes(archive, intacte.Skip(4 + BitConverter.ToInt32(intacte, 0)).ToArray());
                Refus(relire, "document manquant");
                File.WriteAllBytes(archive, intacte.Take(intacte.Length - 1).ToArray());
                Refus(relire, "pied tronqué");
                File.WriteAllBytes(archive, intacte.Concat(new byte[] { 42 }).ToArray());
                Refus(relire, "données supplémentaires");
                File.WriteAllBytes(archive, BitConverter.GetBytes(int.MaxValue));
                Refus(relire, "longueur hors borne");
                Exiger(!Directory.Exists(refusee) && !Directory.EnumerateDirectories(essai, "reprise-*").Any(),
                       "aucune reprise partielle");
                File.Delete(archive);

                Action capturer = () => ArchiveLocale.Creer(source, archive, fichierAcl);
                Exiger(ArchiveLocale.Compter(60L << 20, 4L << 20) == 64L << 20, "limites exactes");
                Refus(() => ArchiveLocale.Compter(64L << 20, 1), "dépassement du total de 64 Mio");
                using (var f = File.Create(original)) f.SetLength(4 * 1024 * 1024 + 1);
                Refus(capturer, "document de plus de 4 Mio");
                File.Delete(original);
                Exiger(CreateHardLink(original, original + ".simule", IntPtr.Zero), "préparation du lien physique local");
                Refus(capturer, "lien physique");
                File.Delete(original);
                File.WriteAllBytes(original, document);
                using (var verrou = File.Open(original, FileMode.Open, FileAccess.Read, FileShare.None))
                    Refus(capturer, "document inaccessible");
                using (var flux = CreateFile(original + ":essai", 0x40000000, FileShare.None, IntPtr.Zero,
                                             FileMode.CreateNew, 0, IntPtr.Zero))
                    Exiger(!flux.IsInvalid, "préparation du flux NTFS synthétique");
                Refus(capturer, "flux NTFS additionnel");
                File.Delete(original);
                File.WriteAllBytes(original, document);
                for (int i = 0; i < 254; i++) File.WriteAllText(Path.Combine(source, i + ".txt"), "");
                Refus(capturer, "plus de 256 documents");
                Exiger(!File.Exists(archive) && !Directory.EnumerateFiles(essai, "*.tmp").Any(), "pas de copie partielle");
                Refus(() => ArchiveLocale.DossierLocal(@"\\exemple.invalid\partage"), "UNC refusé avant tout accès");
                Refus(() => ArchiveLocale.DossierLocal(@"C:relatif"), "chemin relatif au lecteur");
                foreach (string s in new[] { "..", ".", @"..\secret.txt", @"C:\d.txt", "a.txt:flux", "CON.txt", "LPT1.pdf", "a.txt." })
                    Exiger(!ArchiveLocale.NomSimple(s), "nom non valide " + s);
                return controles;
            }
            finally
            {
                if (Path.GetDirectoryName(Path.GetFullPath(essai)) == baseTest && Outils.SansLien(essai))
                    Directory.Delete(essai, true);
            }
        }
    }
}
