// IA-N Agent — désinstallation : effacement des copies de documents laissées par une version d'essai.
// Licence : GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace IAN.Agent
{
    /// <summary>Une version d'essai de l'agent, jamais publiée, savait copier des documents du poste dans le dossier
    /// de données (copie-locale.bin) et les rendre en clair dans un dossier neuf, directement sous le dossier IA-N des
    /// données. Cette version ne copie plus aucun document. La désinstallation efface ce qui pourrait en rester :
    /// la copie, ses fichiers temporaires et les dossiers rendus, reconnus à leur forme exacte. Rien d'autre.</summary>
    internal static class Restes
    {
        static readonly Regex Copie = new Regex(@"\Acopie-locale\.bin(\.[0-9a-f]{32}\.tmp)?\z", RegexOptions.CultureInvariant);
        static readonly Regex Reprise = new Regex(@"\Areprise-[0-9a-f]{32}\z", RegexOptions.CultureInvariant);
        // Les seuls types que la version d'essai savait copier.
        static readonly HashSet<string> Extensions = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { ".txt", ".csv", ".pdf", ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".rtf", ".jpg", ".jpeg", ".png" };

        internal static bool EstCopie(string nom) { return nom != null && Copie.IsMatch(nom); }

        /// <summary>Dossier rendu par la version d'essai : pas un lien, aucun sous-dossier, au moins un fichier,
        /// uniquement des fichiers ordinaires des types qu'elle copiait. Tout autre dossier est laissé en place.</summary>
        internal static bool EstRendu(string dossier)
        {
            if (Reprise.IsMatch(Path.GetFileName(dossier))) return SansSousDossier(dossier);
            if ((File.GetAttributes(dossier) & FileAttributes.ReparsePoint) != 0 || !SansSousDossier(dossier)) return false;
            string[] fichiers = Directory.GetFiles(dossier);
            if (fichiers.Length == 0) return false;
            foreach (string f in fichiers)
                if ((File.GetAttributes(f) & FileAttributes.ReparsePoint) != 0 || !Extensions.Contains(Path.GetExtension(f))) return false;
            return true;
        }

        static bool SansSousDossier(string dossier)
        {
            return (File.GetAttributes(dossier) & FileAttributes.ReparsePoint) == 0 && Directory.GetDirectories(dossier).Length == 0;
        }

        /// <summary>Renvoie le nombre de copies et de dossiers rendus effacés. racine = dossier de données de l'agent.</summary>
        internal static int Effacer(string racine)
        {
            int n = 0;
            racine = racine.TrimEnd('\\');
            if (!Directory.Exists(racine) || !Outils.SansLien(racine)) return 0;
            foreach (string f in Directory.GetFiles(racine))
                if (EstCopie(Path.GetFileName(f)) && (File.GetAttributes(f) & FileAttributes.ReparsePoint) == 0)
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                    File.Delete(f);
                    n++;
                }
            // Les dossiers rendus n'existaient que sous « …\IA-N », à côté de « Agent » : jamais ailleurs.
            string parent = Path.GetDirectoryName(racine);
            if (string.IsNullOrEmpty(parent) || !string.Equals(Path.GetFileName(racine), "Agent", StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(Path.GetFileName(parent), "IA-N", StringComparison.OrdinalIgnoreCase) || !Outils.SansLien(parent)) return n;
            foreach (string d in Directory.GetDirectories(parent))
            {
                if (string.Equals(d.TrimEnd('\\'), racine, StringComparison.OrdinalIgnoreCase) || !EstRendu(d)) continue;
                foreach (string f in Directory.GetFiles(d))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                    File.Delete(f);
                }
                Directory.Delete(d, false);
                n++;
            }
            return n;
        }
    }
}
