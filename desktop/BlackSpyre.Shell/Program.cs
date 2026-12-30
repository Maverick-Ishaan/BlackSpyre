using System.Diagnostics;
using System.Drawing;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace BlackSpyre.Shell;

/// <summary>
/// Thin, strictly unprivileged Windows desktop host for the existing React
/// Protection Center / SOC Console (ui/dist served on loopback 127.0.0.1).
/// Preserves Core/Sensor/API process isolation: never absorbs Sensor ACLs,
/// DPAPI secrets, detection logic, or future response-executor privileges.
/// </summary>
internal static class Program
{
    internal const string DefaultApiUrl = "http://127.0.0.1:8443";

    [STAThread]
    private static void Main(string[] args)
    {
        var userKey = ComputePerUserInstanceKey();
        var mutexName = $@"Local\BlackSpyre.DesktopShell.{userKey}";
        var activateEventName = $@"Local\BlackSpyre.DesktopShell.Activate.{userKey}";

        using var singleMutex = new Mutex(true, mutexName, out var isFirstInstance);
        using var activateEvent = new EventWaitHandle(
            false,
            EventResetMode.AutoReset,
            activateEventName);

        if (!isFirstInstance)
        {
            // Second launch: focus existing BlackSpyre window; never spawn duplicate stacks.
            try
            {
                activateEvent.Set();
            }
            catch (Exception)
            {
                // Best-effort signal; exit cleanly either way.
            }
            return;
        }

        ApplicationConfiguration.Initialize();
        var targetUri = ParseLoopbackUri(args) ?? new Uri(DefaultApiUrl);
        var (cliExe, workDir) = RuntimeLocator.FindBlackSpyreRuntime();
        using var form = new BlackSpyreShellForm(targetUri, cliExe, workDir, activateEvent);
        Application.Run(form);
    }

    private static string ComputePerUserInstanceKey()
    {
        var sid = WindowsIdentity.GetCurrent().User?.Value ?? Environment.UserName;
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(sid));
        return Convert.ToHexString(hash)[..16];
    }

    internal static Uri? ParseLoopbackUri(string[] args)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i] == "--url" &&
                Uri.TryCreate(args[i + 1], UriKind.Absolute, out var uri) &&
                IsAllowedLoopbackUri(uri))
            {
                return uri;
            }
        }
        return null;
    }

    internal static bool IsAllowedLoopbackUri(Uri uri)
    {
        if (!uri.IsAbsoluteUri || uri.Scheme != Uri.UriSchemeHttp)
        {
            return false;
        }
        return uri.Host.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase)
            || uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase);
    }
}

internal static class RuntimeLocator
{
    public static (string? CliExe, string? WorkDir) FindBlackSpyreRuntime()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (var depth = 0; depth < 8 && dir is not null; depth++, dir = dir.Parent)
        {
            // 1. Dev repository layout: <repo>\.venv\Scripts\blackspyre.exe
            var venvCli = Path.Combine(dir.FullName, ".venv", "Scripts", "blackspyre.exe");
            if (File.Exists(venvCli))
            {
                return (venvCli, dir.FullName);
            }

            // 2. Future bundled/portable layout: <root>\python\Scripts\blackspyre.exe
            var bundledCli = Path.Combine(dir.FullName, "python", "Scripts", "blackspyre.exe");
            if (File.Exists(bundledCli))
            {
                return (bundledCli, dir.FullName);
            }

            // 3. Side-by-side layout: <root>\blackspyre.exe (distinct from this shell EXE)
            var sideCli = Path.Combine(dir.FullName, "blackspyre.exe");
            var selfExe = Environment.ProcessPath;
            if (File.Exists(sideCli) &&
                (selfExe is null ||
                 !Path.GetFullPath(sideCli).Equals(Path.GetFullPath(selfExe), StringComparison.OrdinalIgnoreCase)))
            {
                return (sideCli, dir.FullName);
            }
        }
        return (null, null);
    }

    public static string GetWebViewUserDataFolder()
    {
        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var folder = Path.Combine(localAppData, "BlackSpyre", "WebView2");
        Directory.CreateDirectory(folder);
        return folder;
    }
}

internal sealed class BlackSpyreShellForm : Form
{
    private const string BootstrapPrefix = "BLACKSPYRE_BOOTSTRAP_URL=";

    private readonly Uri _baseUri;
    private readonly string? _cliExe;
    private readonly string? _workDir;
    private readonly EventWaitHandle _activateEvent;
    private readonly HttpClient _http;

    private readonly Panel _splashPanel;
    private readonly Label _splashTitle;
    private readonly Label _splashStatus;
    private readonly Label _splashDetail;
    private readonly FlowLayoutPanel _splashActions;
    private readonly WebView2 _webView;
    private readonly NotifyIcon _trayIcon;
    private readonly ToolStripMenuItem _statusItem;
    private readonly System.Windows.Forms.Timer _statusTimer;
    private readonly CancellationTokenSource _shutdownCts = new();

    private Process? _supervisorProc;
    private bool _ownsSupervisor;
    private bool _webViewReady;
    private bool _exiting;
    private bool _starting;

    public BlackSpyreShellForm(
        Uri baseUri,
        string? cliExe,
        string? workDir,
        EventWaitHandle activateEvent)
    {
        _baseUri = new Uri($"{baseUri.Scheme}://{baseUri.Host}:{baseUri.Port}/");
        _cliExe = cliExe;
        _workDir = workDir;
        _activateEvent = activateEvent;
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(1.5) };
        var appIcon = LoadBlackSpyreIcon();

        Text = "BlackSpyre — Protection Center";
        Width = 1280;
        Height = 820;
        MinimumSize = new Size(920, 620);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(11, 14, 20);
        ForeColor = Color.FromArgb(230, 237, 243);
        Icon = appIcon;

        _webView = new WebView2
        {
            Dock = DockStyle.Fill,
            Visible = false,
            DefaultBackgroundColor = Color.FromArgb(11, 14, 20)
        };
        Controls.Add(_webView);

        _splashPanel = new Panel
        {
            Dock = DockStyle.Fill,
            BackColor = Color.FromArgb(11, 14, 20),
            Padding = new Padding(48)
        };
        var splashCenter = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 5
        };
        splashCenter.RowStyles.Add(new RowStyle(SizeType.Percent, 42));
        splashCenter.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        splashCenter.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        splashCenter.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        splashCenter.RowStyles.Add(new RowStyle(SizeType.Percent, 58));

        _splashTitle = new Label
        {
            Text = "BLACKSPYRE",
            AutoSize = true,
            Anchor = AnchorStyles.None,
            Font = new Font("Segoe UI", 22, FontStyle.Bold),
            ForeColor = Color.FromArgb(230, 237, 243)
        };
        _splashStatus = new Label
        {
            Text = "Starting BlackSpyre...",
            AutoSize = true,
            Anchor = AnchorStyles.None,
            Margin = new Padding(0, 12, 0, 4),
            Font = new Font("Segoe UI", 12, FontStyle.Regular),
            ForeColor = Color.FromArgb(154, 167, 184)
        };
        _splashDetail = new Label
        {
            Text = "Preparing local security monitoring on this device.",
            AutoSize = true,
            MaximumSize = new Size(560, 0),
            Anchor = AnchorStyles.None,
            TextAlign = ContentAlignment.MiddleCenter,
            Margin = new Padding(0, 4, 0, 16),
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular),
            ForeColor = Color.FromArgb(109, 124, 146)
        };
        _splashActions = new FlowLayoutPanel
        {
            AutoSize = true,
            Anchor = AnchorStyles.None,
            FlowDirection = FlowDirection.LeftToRight,
            Visible = false
        };
        var diagBtn = new Button
        {
            Text = "View diagnostics",
            AutoSize = true,
            FlatStyle = FlatStyle.Flat,
            ForeColor = Color.FromArgb(230, 237, 243),
            BackColor = Color.FromArgb(21, 28, 40),
            Margin = new Padding(6)
        };
        diagBtn.Click += async (_, _) => await ShowDiagnosticsDialogAsync();
        var retryBtn = new Button
        {
            Text = "Retry",
            AutoSize = true,
            FlatStyle = FlatStyle.Flat,
            ForeColor = Color.FromArgb(230, 237, 243),
            BackColor = Color.FromArgb(21, 28, 40),
            Margin = new Padding(6)
        };
        retryBtn.Click += async (_, _) => await EnsureStartedAndLoadAsync();
        var exitBtn = new Button
        {
            Text = "Exit",
            AutoSize = true,
            FlatStyle = FlatStyle.Flat,
            ForeColor = Color.FromArgb(230, 237, 243),
            BackColor = Color.FromArgb(21, 28, 40),
            Margin = new Padding(6)
        };
        exitBtn.Click += (_, _) => ExitShell();
        _splashActions.Controls.Add(diagBtn);
        _splashActions.Controls.Add(retryBtn);
        _splashActions.Controls.Add(exitBtn);

        splashCenter.Controls.Add(_splashTitle, 0, 1);
        splashCenter.Controls.Add(_splashStatus, 0, 2);
        splashCenter.Controls.Add(_splashDetail, 0, 3);
        splashCenter.Controls.Add(_splashActions, 0, 4);
        _splashPanel.Controls.Add(splashCenter);
        Controls.Add(_splashPanel);

        _statusItem = new ToolStripMenuItem("BlackSpyre — Starting")
        {
            Enabled = false
        };
        var menu = new ContextMenuStrip();
        menu.Items.Add(_statusItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Open BlackSpyre", null, (_, _) => ShowWindow());
        menu.Items.Add("Run Diagnostics", null, async (_, _) => await ShowDiagnosticsDialogAsync());
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit BlackSpyre", null, (_, _) => ExitShell());

        _trayIcon = new NotifyIcon
        {
            Icon = appIcon,
            Text = "BlackSpyre — Starting",
            ContextMenuStrip = menu,
            Visible = true
        };
        _trayIcon.DoubleClick += (_, _) => ShowWindow();

        _statusTimer = new System.Windows.Forms.Timer { Interval = 15000 };
        _statusTimer.Tick += async (_, _) => await RefreshTrayStatusAsync();

        StartActivationListener();
        Load += async (_, _) => await EnsureStartedAndLoadAsync();
        FormClosing += OnFormClosing;
    }

    private static Icon LoadBlackSpyreIcon()
    {
        try
        {
            var iconPath = Path.Combine(AppContext.BaseDirectory, "assets", "blackspyre.ico");
            if (File.Exists(iconPath))
            {
                return new Icon(iconPath);
            }
            if (Environment.ProcessPath is { } exePath && File.Exists(exePath))
            {
                var extracted = Icon.ExtractAssociatedIcon(exePath);
                if (extracted is not null)
                {
                    return extracted;
                }
            }
        }
        catch (Exception)
        {
            // Fall through safely to system icon if custom icon cannot be loaded.
        }
        return SystemIcons.Shield;
    }

    private void StartActivationListener()
    {
        _ = Task.Run(() =>
        {
            var handles = new WaitHandle[] { _activateEvent, _shutdownCts.Token.WaitHandle };
            while (!_shutdownCts.IsCancellationRequested)
            {
                var idx = WaitHandle.WaitAny(handles);
                if (idx != 0)
                {
                    break;
                }
                if (!IsDisposed && IsHandleCreated)
                {
                    try
                    {
                        BeginInvoke(ShowWindow);
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }
                }
            }
        });
    }

    private async Task EnsureStartedAndLoadAsync()
    {
        if (_starting)
        {
            return;
        }
        _starting = true;
        _splashActions.Visible = false;
        _webView.Visible = false;
        _splashPanel.Visible = true;
        UpdateSplash("Starting BlackSpyre...", "Checking whether local monitoring is already running.");

        try
        {
            if (await IsApiHealthyAsync())
            {
                _ownsSupervisor = false;
                UpdateSplash("Connecting to BlackSpyre...", "Opening Protection Center.");
                await LoadWebViewAsync(_baseUri.ToString());
                _statusTimer.Start();
                await RefreshTrayStatusAsync();
                return;
            }

            if (_cliExe is null || _workDir is null)
            {
                ShowStartupError(
                    "BlackSpyre runtime not found.",
                    "Expected local BlackSpyre executable next to this app or in .venv\\Scripts\\blackspyre.exe.");
                return;
            }

            var bootstrapUrl = await StartOwnedSupervisorAsync(_cliExe, _workDir);
            if (bootstrapUrl is null)
            {
                return;
            }

            await LoadWebViewAsync(bootstrapUrl);
            _statusTimer.Start();
            await RefreshTrayStatusAsync();
        }
        catch (Exception ex)
        {
            ShowStartupError(
                "BlackSpyre couldn't open the desktop console.",
                ex.Message);
        }
        finally
        {
            _starting = false;
        }
    }

    private async Task<bool> IsApiHealthyAsync()
    {
        try
        {
            var healthUri = new Uri(_baseUri, "api/v1/health");
            using var resp = await _http.GetAsync(healthUri, _shutdownCts.Token);
            return resp.IsSuccessStatusCode;
        }
        catch (Exception)
        {
            return false;
        }
    }

    private async Task<string?> StartOwnedSupervisorAsync(string cliExe, string workDir)
    {
        var readyTcs = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        string? lastComponentError = null;

        // Explicit executable + allowlisted arguments; never UseShellExecute / cmd / PowerShell.
        var psi = new ProcessStartInfo(cliExe)
        {
            WorkingDirectory = workDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("start");
        psi.ArgumentList.Add("--no-browser");
        psi.ArgumentList.Add("--bootstrap-stdout");

        var proc = new Process
        {
            StartInfo = psi,
            EnableRaisingEvents = true
        };

        proc.OutputDataReceived += (_, e) =>
        {
            var line = e.Data;
            if (string.IsNullOrWhiteSpace(line))
            {
                return;
            }
            if (line.StartsWith(BootstrapPrefix, StringComparison.Ordinal))
            {
                var rawUrl = line[BootstrapPrefix.Length..].Trim();
                if (IsValidBootstrapUrl(rawUrl))
                {
                    readyTcs.TrySetResult(rawUrl);
                }
                else
                {
                    readyTcs.TrySetResult(null);
                }
                return;
            }

            if (line.Contains("Preflight", StringComparison.OrdinalIgnoreCase))
            {
                UpdateSplash("Starting BlackSpyre...", "Checking system readiness...");
            }
            else if (line.Contains("Core", StringComparison.OrdinalIgnoreCase))
            {
                UpdateSplash("Starting BlackSpyre...", "Core ready.");
            }
            else if (line.Contains("Sensor", StringComparison.OrdinalIgnoreCase))
            {
                UpdateSplash("Starting BlackSpyre...", "Sensor ready.");
            }
            else if (line.Contains("API", StringComparison.OrdinalIgnoreCase))
            {
                UpdateSplash("Starting BlackSpyre...", "Protection Center ready.");
            }
        };

        proc.ErrorDataReceived += (_, e) =>
        {
            if (string.IsNullOrWhiteSpace(e.Data))
            {
                return;
            }
            // Never log/display bootstrap material; capture concise component failures only.
            if (!e.Data.Contains("#bootstrap=", StringComparison.OrdinalIgnoreCase))
            {
                lastComponentError = e.Data.Trim();
            }
        };

        proc.Exited += (_, _) =>
        {
            readyTcs.TrySetResult(null);
            if (!_exiting && _webViewReady)
            {
                UpdateTrayStatus("BlackSpyre — Offline");
            }
        };

        _supervisorProc = proc;
        _ownsSupervisor = true;
        proc.Start();
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();

        using var timeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(
            timeoutCts.Token,
            _shutdownCts.Token);
        await using var reg = linked.Token.Register(() => readyTcs.TrySetResult(null));

        var bootstrapUrl = await readyTcs.Task;
        if (bootstrapUrl is null)
        {
            _ownsSupervisor = !proc.HasExited;
            var msg = lastComponentError ?? "Local services did not report ready within 45 seconds.";
            ShowStartupError("BlackSpyre couldn't start local monitoring.", msg);
            return null;
        }
        return bootstrapUrl;
    }

    private bool IsValidBootstrapUrl(string rawUrl)
    {
        if (!Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri))
        {
            return false;
        }
        if (!Program.IsAllowedLoopbackUri(uri) || uri.Port != _baseUri.Port)
        {
            return false;
        }
        if (!string.IsNullOrEmpty(uri.Query))
        {
            // Never accept query-string secrets; fragment-only bootstrap required.
            return false;
        }
        return uri.Fragment.StartsWith("#bootstrap=", StringComparison.Ordinal)
            && uri.Fragment.Length >= "#bootstrap=".Length + 16;
    }

    private async Task LoadWebViewAsync(string url)
    {
        if (!_webViewReady)
        {
            var env = await CoreWebView2Environment.CreateAsync(
                browserExecutableFolder: null,
                userDataFolder: RuntimeLocator.GetWebViewUserDataFolder());
            await _webView.EnsureCoreWebView2Async(env);

            var settings = _webView.CoreWebView2.Settings;
            settings.AreDevToolsEnabled = false;
            settings.IsStatusBarEnabled = false;
            settings.IsPasswordAutosaveEnabled = false;
            settings.IsGeneralAutofillEnabled = false;

            // Block all external / non-loopback navigation and popups inside WebView2.
            _webView.CoreWebView2.NavigationStarting += (_, e) =>
            {
                if (!Uri.TryCreate(e.Uri, UriKind.Absolute, out var dest) ||
                    !IsSameLoopbackOrigin(dest))
                {
                    e.Cancel = true;
                }
            };
            _webView.CoreWebView2.NewWindowRequested += (_, e) =>
            {
                e.Handled = true;
            };
            _webViewReady = true;
        }

        _webView.CoreWebView2.Navigate(url);
        _splashPanel.Visible = false;
        _webView.Visible = true;
    }

    private bool IsSameLoopbackOrigin(Uri dest)
    {
        return Program.IsAllowedLoopbackUri(dest)
            && dest.Port == _baseUri.Port
            && dest.Scheme.Equals(_baseUri.Scheme, StringComparison.OrdinalIgnoreCase);
    }

    private void UpdateSplash(string status, string detail)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => UpdateSplash(status, detail));
            return;
        }
        _splashStatus.Text = status;
        _splashDetail.Text = detail;
    }

    private void ShowStartupError(string headline, string detail)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => ShowStartupError(headline, detail));
            return;
        }
        _webView.Visible = false;
        _splashPanel.Visible = true;
        _splashStatus.Text = headline;
        _splashDetail.Text = detail;
        _splashActions.Visible = true;
        UpdateTrayStatus("BlackSpyre — Offline");
    }

    private async Task RefreshTrayStatusAsync()
    {
        if (_cliExe is null || _workDir is null || _exiting)
        {
            return;
        }
        try
        {
            var json = await RunCliCaptureAsync("status", "--json");
            if (string.IsNullOrWhiteSpace(json))
            {
                return;
            }
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            var overall = root.TryGetProperty("overall", out var ov) ? ov.GetString() : "UNKNOWN";
            var sysmon = root.TryGetProperty("sysmon_state", out var sm) ? sm.GetString() : "NOT_INSTALLED";

            var label = overall switch
            {
                "HEALTHY" when sysmon == "HEALTHY" => "BlackSpyre — Protected",
                "HEALTHY" => "BlackSpyre — Limited visibility",
                "DEGRADED" => "BlackSpyre — Attention",
                "STOPPED" => "BlackSpyre — Offline",
                _ => "BlackSpyre — Monitoring"
            };
            UpdateTrayStatus(label);
        }
        catch (Exception)
        {
            // Keep last honest tray label on transient read error.
        }
    }

    private void UpdateTrayStatus(string label)
    {
        if (InvokeRequired)
        {
            BeginInvoke(() => UpdateTrayStatus(label));
            return;
        }
        _statusItem.Text = label;
        _trayIcon.Text = label.Length > 63 ? label[..63] : label;
    }

    private async Task ShowDiagnosticsDialogAsync()
    {
        if (_cliExe is null || _workDir is null)
        {
            MessageBox.Show(
                "BlackSpyre CLI executable was not found.",
                "BlackSpyre Diagnostics",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }
        try
        {
            var output = await RunCliCaptureAsync("doctor");
            var body = string.IsNullOrWhiteSpace(output)
                ? "No diagnostic output returned."
                : output.Trim();
            MessageBox.Show(
                body,
                "BlackSpyre Diagnostics",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                $"Unable to run diagnostics: {ex.Message}",
                "BlackSpyre Diagnostics",
                MessageBoxButtons.OK,
                MessageBoxIcon.Error);
        }
    }

    private async Task<string> RunCliCaptureAsync(params string[] allowedArgs)
    {
        if (_cliExe is null || _workDir is null || allowedArgs.Length == 0)
        {
            return string.Empty;
        }
        var cmd = allowedArgs[0];
        if (cmd is not ("doctor" or "status" or "stop"))
        {
            return string.Empty;
        }
        var psi = new ProcessStartInfo(_cliExe)
        {
            WorkingDirectory = _workDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (var arg in allowedArgs)
        {
            psi.ArgumentList.Add(arg);
        }
        using var proc = Process.Start(psi);
        if (proc is null)
        {
            return string.Empty;
        }
        var stdout = await proc.StandardOutput.ReadToEndAsync();
        await proc.WaitForExitAsync();
        return stdout;
    }

    private void ShowWindow()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private void OnFormClosing(object? sender, FormClosingEventArgs e)
    {
        if (_exiting)
        {
            return;
        }
        e.Cancel = true;
        Hide();
        _trayIcon.ShowBalloonTip(
            3000,
            "BlackSpyre is still running",
            "Monitoring remains active in the system tray. Choose Exit BlackSpyre to stop.",
            ToolTipIcon.Info);
    }

    private void ExitShell()
    {
        var prompt = _ownsSupervisor
            ? "Exiting BlackSpyre will stop local monitoring on this device.\n\nStop Core, Sensor, and API processes now?"
            : "Close the BlackSpyre desktop console?\n\nMonitoring was started outside this window and will keep running.";
        var confirm = MessageBox.Show(
            prompt,
            "Exit BlackSpyre",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);
        if (confirm != DialogResult.Yes)
        {
            return;
        }

        _exiting = true;
        _statusTimer.Stop();
        _shutdownCts.Cancel();
        _trayIcon.Visible = false;

        if (_ownsSupervisor && _cliExe is not null && _workDir is not null)
        {
            try
            {
                var stopPsi = new ProcessStartInfo(_cliExe)
                {
                    WorkingDirectory = _workDir,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                stopPsi.ArgumentList.Add("stop");
                stopPsi.ArgumentList.Add("--timeout");
                stopPsi.ArgumentList.Add("15");
                using var stopProc = Process.Start(stopPsi);
                stopProc?.WaitForExit(18000);
            }
            catch (Exception)
            {
                // Bounded best-effort stop; never kill unrelated processes by name.
            }
        }

        _supervisorProc?.Dispose();
        _http.Dispose();
        _shutdownCts.Dispose();
        Close();
    }
}
