using System;
using System.Windows.Forms;

namespace WebVulnerabilityScanner
{
    static class Program
    {
        public static ScannerEngine ScannerEngine { get; private set; }
        public static string LastTorConfig { get; set; }

        [STAThread]
        static void Main()
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            
            ScannerEngine = new ScannerEngine();
            
            Application.Run(new MainForm());
        }
    }
}