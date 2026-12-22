// GPL-3.0-or-later. Même programme témoin pour le tag v0.4.1 et la révision de travail.
// Seul Appats est exercé. Pas de service, d'appairage, d'arrêt de programme ou de modification de Windows.
// Le témoin « .bak » est ignoré par construction (Rafale.cs) : il ne mesure aucun taux de fausses alertes.
using System;
using System.IO;
using System.Diagnostics;
using System.Reflection;
using System.Threading;

namespace IAN.Agent
{
    internal static class AvantApresWindows
    {
        static int Main(string[] args)
        {
            if (args.Length != 1 || (args[0] != "ancien" && args[0] != "actuel")) return 2;
            string d = Path.Combine(Path.GetTempPath(), "IAN-comparatif-" + Guid.NewGuid().ToString("N"));
            Environment.SetEnvironmentVariable("IANPF_AGENT_DOSSIER", d);
            Directory.CreateDirectory(d);
            try
            {
                var proteger = typeof(Appats).GetMethod("Proteger", BindingFlags.Instance | BindingFlags.NonPublic);
                if (proteger == null) throw new Exception("Point d'entrée de la surveillance absent.");
                int positifs = 0, temoins = 0, appats = 0;
                for (int i = 1; i <= 10; i++)
                {
                    string racine = Directory.CreateDirectory(Path.Combine(d, "lot" + i)).FullName;
                    string sous = Directory.CreateDirectory(Path.Combine(racine, "sous")).FullName;
                    string prefixe = Appats.NouveauPrefixe();
                    using (var a = new Appats(prefixe) { Amovibles = false })
                    using (var alerte = new ManualResetEvent(false))
                    using (var piege = new ManualResetEvent(false))
                    {
                        a.SurIncident = (type, lieu, chemin) => {
                            if (type == "appat_renomme") piege.Set();
                            else if (type == "renommages_masse") alerte.Set();
                        };
                        if ((int)proteger.Invoke(a, new object[] { racine, "documents" }) != 3 || a.Surveilles != 1)
                            throw new Exception("Précondition de l'essai non satisfaite.");
                        var chemins = new string[12];
                        for (int j = 0; j < chemins.Length; j++)
                        {
                            chemins[j] = Path.Combine(sous, "test" + j + (j % 2 == 0 ? ".csv" : ".txt"));
                            File.WriteAllText(chemins[j], "IA-N,simulation," + j);
                        }
                        foreach (string f in chemins) File.Move(f, f + ".bak");
                        foreach (string f in chemins) File.Move(f + ".bak", f);
                        if (alerte.WaitOne(250)) temoins++;
                        alerte.Reset();
                        var chrono = Stopwatch.StartNew();
                        foreach (string f in chemins) File.Move(f, f + ".simule");
                        bool vu = alerte.WaitOne(1000);
                        long ms = vu ? chrono.ElapsedMilliseconds : -1;
                        if (vu) positifs++;
                        string pdf = Path.Combine(racine, prefixe + "0000-Scan.pdf");
                        File.Move(pdf, pdf + ".simule");
                        if (piege.WaitOne(1000)) appats++;
                        Console.WriteLine("Lot {0} : rappel en ms (-1 si absent en 1 s) = {1}", i, ms);
                    }
                }
                Console.WriteLine("Sur 10 lots : .bak={0}, .simule={1}, témoin appât={2}", temoins, positifs, appats);
                // L'absence de signal de base invalide la comparaison. L'ancien agent ne teste pas les rafales.
                int attendus = args[0] == "actuel" ? 10 : 0;
                return temoins == 0 && appats == 10 && positifs == attendus ? 0 : 1;
            }
            finally { Directory.Delete(d, true); }
        }
    }
}
