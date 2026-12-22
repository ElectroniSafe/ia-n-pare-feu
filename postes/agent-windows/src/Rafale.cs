// IA-N Agent — renommages en série, sans lecture des documents. GPL-3.0-or-later
using System;
using System.Collections.Generic;
using System.IO;

namespace IAN.Agent
{
    /// <summary>Une fenêtre par racine surveillée. Seuls des noms relatifs sont conservés en mémoire.
    /// Signal spécifique : ajout d'un même suffixe à plusieurs types de documents distincts.</summary>
    internal sealed class Rafale
    {
        internal const int Maximum = 128;
        internal const string Type = "renommages_masse";
        // Réglables depuis la box (« rafale » : seuil, fenetre_s), mêmes bornes que la box ; hors bornes : défaut.
        internal const int SeuilDefaut = 8, SeuilMin = 4, SeuilMax = 64, FenetreDefautS = 5, FenetreMinS = 2, FenetreMaxS = 60;
        static volatile int seuil = SeuilDefaut, fenetreMs = FenetreDefautS * 1000;
        internal static int Seuil { get { return seuil; } }
        internal static long FenetreMs { get { return fenetreMs; } }

        internal static void Regler(long nombre, long secondes)
        {
            seuil = nombre >= SeuilMin && nombre <= SeuilMax ? (int)nombre : SeuilDefaut;
            fenetreMs = (secondes >= FenetreMinS && secondes <= FenetreMaxS ? (int)secondes : FenetreDefautS) * 1000;
        }
        static readonly HashSet<string> Documents = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf", ".odt", ".ods",
            ".odp", ".rtf", ".csv", ".txt", ".jpg", ".jpeg", ".png", ".dwg", ".dxf", ".mdb", ".accdb" };
        static readonly HashSet<string> Usuels = new HashSet<string>(StringComparer.OrdinalIgnoreCase) {
            ".tmp", ".temp", ".old", ".bak", ".backup", ".save", ".part", ".zip", ".gz", ".7z", ".rar",
            ".partial", ".orig", ".bkp", ".copy", ".lnk" };

        sealed class Trace
        {
            public long Temps;
            public string Nom, Extension, Suffixe;
        }

        readonly Queue<Trace> traces = new Queue<Trace>();
        internal int Nombre { get { lock (traces) return traces.Count; } }

        internal bool Renommage(string avant, string apres, long ms)
        {
            if (string.IsNullOrEmpty(avant) || string.IsNullOrEmpty(apres) || avant.Length > 1024 ||
                apres.Length <= avant.Length + 1 || apres.Length > avant.Length + 33 ||
                apres[avant.Length] != '.' || !apres.StartsWith(avant, StringComparison.OrdinalIgnoreCase)) return false;
            string suffixe = apres.Substring(avant.Length);
            for (int j = 1; j < suffixe.Length; j++)
                if (!char.IsLetterOrDigit(suffixe[j]) && suffixe[j] != '-' && suffixe[j] != '_') return false;
            if (Usuels.Contains(suffixe) || Documents.Contains(suffixe)) return false;
            string ext = Path.GetExtension(avant);
            if (!Documents.Contains(ext) || Path.GetFileName(avant).StartsWith("~$", StringComparison.Ordinal)) return false;
            long fenetre = FenetreMs;
            lock (traces)
            {
                while (traces.Count > 0 && (ms - traces.Peek().Temps > fenetre || ms < traces.Peek().Temps))
                    traces.Dequeue();
                int n = 1;
                bool mixte = false;
                foreach (Trace t in traces)
                {
                    if (!suffixe.Equals(t.Suffixe, StringComparison.OrdinalIgnoreCase)) continue;
                    if (avant.Equals(t.Nom, StringComparison.OrdinalIgnoreCase)) return false;
                    n++;
                    if (!ext.Equals(t.Extension, StringComparison.OrdinalIgnoreCase)) mixte = true;
                }
                if (n >= Seuil && mixte) { traces.Clear(); return true; }
                if (traces.Count == Maximum) traces.Dequeue();
                traces.Enqueue(new Trace { Nom = avant, Extension = ext, Suffixe = suffixe, Temps = ms });
                return false;
            }
        }
    }
}
