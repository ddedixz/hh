using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

namespace WebVulnerabilityScanner
{
    public class ScanResult
    {
        public int Id { get; set; }
        public string TargetUrl { get; set; }
        public DateTime ScanTime { get; set; }
        public List<Vulnerability> Vulnerabilities { get; set; } = new List<Vulnerability>();
        public List<PortInfo> OpenPorts { get; set; } = new List<PortInfo>();
    }

    public class Vulnerability
    {
        public string Type { get; set; }
        public string Url { get; set; }
        public string Parameter { get; set; }
        public string Severity { get; set; } // Critical, High, Medium, Low, Info
        public string Description { get; set; }
        public string Payload { get; set; }
        public bool Exploited { get; set; }
        public DateTime DiscoveredAt { get; set; } = DateTime.Now;
        public string Remediation { get; set; }
    }

    public class PortInfo
    {
        public int Port { get; set; }
        public string Service { get; set; }
        public string Status { get; set; }
        public string Vulnerability { get; set; }
    }

    public class Payload
    {
        public string Name { get; set; }
        public string Type { get; set; }
        public string Content { get; set; }
        public string Description { get; set; }
        public DateTime CreatedAt { get; set; } = DateTime.Now;
    }

    public static class Database
    {
        private static readonly string AppFolder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WebVulnScannerPro");
        
        private static readonly string DbFile = Path.Combine(AppFolder, "scans.json");
        private static readonly string PayloadsFolder = Path.Combine(AppFolder, "payloads");
        private static readonly string ReportsFolder = Path.Combine(AppFolder, "reports");
        private static readonly string LogsFolder = Path.Combine(AppFolder, "logs");

        static Database()
        {
            Directory.CreateDirectory(AppFolder);
            Directory.CreateDirectory(PayloadsFolder);
            Directory.CreateDirectory(ReportsFolder);
            Directory.CreateDirectory(LogsFolder);
        }

        public static async Task SaveScanAsync(ScanResult scan)
        {
            try
            {
                var scans = await LoadAllScansAsync();
                scan.Id = scans.Count > 0 ? scans.Max(s => s.Id) + 1 : 1;
                scans.Add(scan);
                
                var json = JsonSerializer.Serialize(scans, new JsonSerializerOptions { WriteIndented = true });
                await File.WriteAllTextAsync(DbFile, json);
                
                // Сохраняем отдельную копию для бэкапа
                var backupFile = Path.Combine(ReportsFolder, $"scan_{scan.Id}_{DateTime.Now:yyyyMMddHHmmss}.json");
                await File.WriteAllTextAsync(backupFile, json);
            }
            catch (Exception ex)
            {
                LogError($"Ошибка сохранения скана: {ex.Message}");
            }
        }

        public static async Task<List<ScanResult>> LoadAllScansAsync()
        {
            try
            {
                if (!File.Exists(DbFile))
                    return new List<ScanResult>();
                
                var json = await File.ReadAllTextAsync(DbFile);
                return JsonSerializer.Deserialize<List<ScanResult>>(json) ?? new List<ScanResult>();
            }
            catch
            {
                return new List<ScanResult>();
            }
        }

        public static async Task<ScanResult> LoadScanAsync(int id)
        {
            var scans = await LoadAllScansAsync();
            return scans.FirstOrDefault(s => s.Id == id);
        }

        public static async Task DeleteScanAsync(int id)
        {
            var scans = await LoadAllScansAsync();
            var scan = scans.FirstOrDefault(s => s.Id == id);
            if (scan != null)
            {
                scans.Remove(scan);
                var json = JsonSerializer.Serialize(scans, new JsonSerializerOptions { WriteIndented = true });
                await File.WriteAllTextAsync(DbFile, json);
            }
        }

        public static async Task<string> ExportToCsvAsync(ScanResult scan)
        {
            var sb = new StringBuilder();
            sb.AppendLine("Type,URL,Parameter,Severity,Description,Payload,DiscoveredAt,Remediation");
            
            foreach (var v in scan.Vulnerabilities)
            {
                sb.AppendLine($"\"{v.Type}\",\"{v.Url}\",\"{v.Parameter}\",\"{v.Severity}\",\"{v.Description}\",\"{v.Payload}\",\"{v.DiscoveredAt:yyyy-MM-dd HH:mm:ss}\",\"{v.Remediation}\"");
            }
            
            if (scan.OpenPorts.Any())
            {
                sb.AppendLine("\n\nOpen Ports:");
                sb.AppendLine("Port,Service,Status,Vulnerability");
                foreach (var p in scan.OpenPorts)
                {
                    sb.AppendLine($"{p.Port},{p.Service},{p.Status},{p.Vulnerability}");
                }
            }
            
            var path = Path.Combine(ReportsFolder, $"scan_{scan.Id}_{DateTime.Now:yyyyMMdd_HHmmss}.csv");
            await File.WriteAllTextAsync(path, sb.ToString(), Encoding.UTF8);
            return path;
        }

        public static async Task<string> ExportToHtmlAsync(ScanResult scan)
        {
            var severityColors = new Dictionary<string, string>
            {
                ["Critical"] = "#ff0000",
                ["High"] = "#ff4444",
                ["Medium"] = "#ffbb33",
                ["Low"] = "#00C851",
                ["Info"] = "#33b5e5"
            };

            var html = new StringBuilder();
            html.AppendLine("<!DOCTYPE html>");
            html.AppendLine("<html>");
            html.AppendLine("<head>");
            html.AppendLine("    <meta charset='UTF-8'>");
            html.AppendLine("    <title>Scan Report #" + scan.Id + "</title>");
            html.AppendLine("    <style>");
            html.AppendLine("        body { font-family: Arial, sans-serif; margin: 20px; background: #f5f5f5; }");
            html.AppendLine("        .container { max-width: 1200px; margin: 0 auto; background: white; padding: 20px; border-radius: 10px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }");
            html.AppendLine("        h1 { color: #333; border-bottom: 3px solid #333; padding-bottom: 10px; }");
            html.AppendLine("        .summary { background: #f9f9f9; padding: 15px; border-radius: 5px; margin: 20px 0; border-left: 4px solid #333; }");
            html.AppendLine("        .stats { display: flex; gap: 20px; margin: 20px 0; }");
            html.AppendLine("        .stat-box { flex: 1; padding: 15px; border-radius: 5px; color: white; text-align: center; font-weight: bold; }");
            html.AppendLine("        .critical { background: #ff0000; }");
            html.AppendLine("        .high { background: #ff4444; }");
            html.AppendLine("        .medium { background: #ffbb33; color: black; }");
            html.AppendLine("        .low { background: #00C851; }");
            html.AppendLine("        .info { background: #33b5e5; }");
            html.AppendLine("        table { border-collapse: collapse; width: 100%; margin-top: 20px; }");
            html.AppendLine("        th { background: #333; color: white; padding: 12px; text-align: left; }");
            html.AppendLine("        td { border: 1px solid #ddd; padding: 8px; }");
            html.AppendLine("        tr:nth-child(even) { background: #f2f2f2; }");
            html.AppendLine("        tr:hover { background: #e9e9e9; }");
            html.AppendLine("        .severity-badge { padding: 3px 8px; border-radius: 3px; color: white; font-weight: bold; display: inline-block; }");
            html.AppendLine("        .footer { margin-top: 30px; text-align: center; color: #666; font-size: 0.9em; }");
            html.AppendLine("        .payload { font-family: monospace; background: #f4f4f4; padding: 2px 5px; border-radius: 3px; }");
            html.AppendLine("    </style>");
            html.AppendLine("</head>");
            html.AppendLine("<body>");
            html.AppendLine("    <div class='container'>");
            
            // Заголовок
            html.AppendLine($"        <h1>🔍 Scan Report #{scan.Id}</h1>");
            
            // Информация о сканировании
            html.AppendLine("        <div class='summary'>");
            html.AppendLine($"            <p><strong>Target:</strong> {scan.TargetUrl}</p>");
            html.AppendLine($"            <p><strong>Time:</strong> {scan.ScanTime:yyyy-MM-dd HH:mm:ss}</p>");
            html.AppendLine($"            <p><strong>Duration:</strong> {(DateTime.Now - scan.ScanTime).ToString(@"hh\:mm\:ss")}</p>");
            html.AppendLine("        </div>");
            
            // Статистика
            var stats = new Dictionary<string, int>
            {
                ["Critical"] = scan.Vulnerabilities.Count(v => v.Severity == "Critical"),
                ["High"] = scan.Vulnerabilities.Count(v => v.Severity == "High"),
                ["Medium"] = scan.Vulnerabilities.Count(v => v.Severity == "Medium"),
                ["Low"] = scan.Vulnerabilities.Count(v => v.Severity == "Low"),
                ["Info"] = scan.Vulnerabilities.Count(v => v.Severity == "Info")
            };
            
            html.AppendLine("        <div class='stats'>");
            foreach (var stat in stats)
            {
                html.AppendLine($"            <div class='stat-box {stat.Key.ToLower()}'>{stat.Key}: {stat.Value}</div>");
            }
            html.AppendLine("        </div>");
            
            // Таблица уязвимостей
            if (scan.Vulnerabilities.Any())
            {
                html.AppendLine("        <h2>🔴 Vulnerabilities Found</h2>");
                html.AppendLine("        <table>");
                html.AppendLine("            <tr><th>Type</th><th>URL</th><th>Parameter</th><th>Severity</th><th>Description</th><th>Payload</th></tr>");
                
                foreach (var v in scan.Vulnerabilities.OrderByDescending(v => v.Severity == "Critical").ThenByDescending(v => v.Severity == "High"))
                {
                    html.AppendLine("            <tr>");
                    html.AppendLine($"                <td>{v.Type}</td>");
                    html.AppendLine($"                <td>{v.Url}</td>");
                    html.AppendLine($"                <td>{v.Parameter}</td>");
                    html.AppendLine($"                <td><span class='severity-badge' style='background: {severityColors[v.Severity]}'>{v.Severity}</span></td>");
                    html.AppendLine($"                <td>{v.Description}</td>");
                    html.AppendLine($"                <td><span class='payload'>{v.Payload}</span></td>");
                    html.AppendLine("            </tr>");
                }
                
                html.AppendLine("        </table>");
            }
            
            // Открытые порты
            if (scan.OpenPorts.Any())
            {
                html.AppendLine("        <h2>🌐 Open Ports</h2>");
                html.AppendLine("        <table>");
                html.AppendLine("            <tr><th>Port</th><th>Service</th><th>Status</th><th>Vulnerability</th></tr>");
                
                foreach (var p in scan.OpenPorts)
                {
                    html.AppendLine("            <tr>");
                    html.AppendLine($"                <td>{p.Port}</td>");
                    html.AppendLine($"                <td>{p.Service}</td>");
                    html.AppendLine($"                <td>{p.Status}</td>");
                    html.AppendLine($"                <td>{p.Vulnerability}</td>");
                    html.AppendLine("            </tr>");
                }
                
                html.AppendLine("        </table>");
            }
            
            html.AppendLine($"        <div class='footer'>Generated by Web Vulnerability Scanner Pro on {DateTime.Now:yyyy-MM-dd HH:mm:ss}</div>");
            html.AppendLine("    </div>");
            html.AppendLine("</body>");
            html.AppendLine("</html>");

            var path = Path.Combine(ReportsFolder, $"report_{scan.Id}_{DateTime.Now:yyyyMMdd_HHmmss}.html");
            await File.WriteAllTextAsync(path, html.ToString(), Encoding.UTF8);
            return path;
        }

        public static void SavePayload(Payload payload)
        {
            try
            {
                var path = Path.Combine(PayloadsFolder, $"{payload.Name}_{DateTime.Now:yyyyMMddHHmmss}.json");
                var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(path, json);
            }
            catch (Exception ex)
            {
                LogError($"Ошибка сохранения payload: {ex.Message}");
            }
        }

        public static List<Payload> LoadPayloads()
        {
            var payloads = new List<Payload>();
            try
            {
                if (!Directory.Exists(PayloadsFolder)) return payloads;
                
                foreach (var file in Directory.GetFiles(PayloadsFolder, "*.json"))
                {
                    try
                    {
                        var json = File.ReadAllText(file);
                        var payload = JsonSerializer.Deserialize<Payload>(json);
                        if (payload != null)
                            payloads.Add(payload);
                    }
                    catch { }
                }
            }
            catch (Exception ex)
            {
                LogError($"Ошибка загрузки payloads: {ex.Message}");
            }
            return payloads;
        }

        public static void DeletePayload(string payloadName)
        {
            try
            {
                foreach (var file in Directory.GetFiles(PayloadsFolder, $"{payloadName}_*.json"))
                {
                    File.Delete(file);
                }
            }
            catch (Exception ex)
            {
                LogError($"Ошибка удаления payload: {ex.Message}");
            }
        }

        public static List<string> GetReportFiles()
        {
            try
            {
                return Directory.GetFiles(ReportsFolder, "*.*")
                    .OrderByDescending(f => File.GetCreationTime(f))
                    .Select(f => Path.GetFileName(f))
                    .ToList();
            }
            catch
            {
                return new List<string>();
            }
        }

        private static void LogError(string message)
        {
            try
            {
                var logFile = Path.Combine(LogsFolder, $"error_{DateTime.Now:yyyyMMdd}.log");
                File.AppendAllText(logFile, $"[{DateTime.Now:yyyy-MM-dd HH:mm:ss}] {message}\n");
            }
            catch { }
        }
    }
}