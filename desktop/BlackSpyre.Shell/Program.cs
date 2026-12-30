using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Web.WebView2.WinForms;

namespace BlackSpyre.Shell;

/// <summary>
/// Thin, strictly unprivileged Windows desktop host for the existing React
/// Protection Center / SOC Console (ui/dist served on loopback 127.0.0.1).
/// Never absorbs Sensor ACLs, secrets, or future response-executor privileges.
/// </summary>
internal static class Program
{
    private const string DefaultApiUrl = "http://127.0.0.1:8443";

    [STAThread]
    private static void Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        var targetUrl = ParseLoopbackUrl(args) ?? DefaultApiUrl;
        var cliExe = FindBlackSpyreCli();
        Application.Run(new BlackSpyreShellForm(targetUrl, cliExe));
    }

    private static string? ParseLoopbackUrl(string[] args)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i] == "--url" &&
                Uri.TryCreate(args[i + 1], UriKind.Absolute, out var uri) &&
                uri.Scheme == "http" &&
                (uri.Host == "127.0.0.1" || uri.Host == "localhost"))
            {
                return uri.ToString();
            }
        }
        return null;
    }

    private static string? FindBlackSpyreCli()
    {
        var baseDir = AppContext.BaseDirectory;
        var candidate = Path.GetFullPath(Path.Combine(baseDir, "..", "..", "..", "..", ".venv", "Scripts", "blackspyre.exe"));
        return File.Exists(candidate) ? candidate : null;
    }
}

internal sealed class BlackSpyreShellForm : Form
{
    private readonly WebView2 _webView;
    private readonly NotifyIcon _trayIcon;
    private readonly ToolStripMenuItem _statusItem;
    private readonly string _url;
    private readonly string? _cliExe;
    private bool _exiting;

    public BlackSpyreShellForm(string url, string? cliExe)
    {
        _url = url;
        _cliExe = cliExe;

        Text = "BlackSpyre — Protection Center";
        Width = 1280;
        Height = 820;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(11, 14, 20);

        _webView = new WebView2 { Dock = DockStyle.Fill };
        Controls.Add(_webView);

        _statusItem = new ToolStripMenuItem("Protection status: Monitoring (local)")
        {
            Enabled = false
        };
        var menu = new ContextMenuStrip();
        menu.Items.Add(_statusItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Open BlackSpyre", null, (_, _) => ShowWindow());
        menu.Items.Add("Run diagnostics", null, (_, _) => RunCliSubcommand("doctor"));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit BlackSpyre", null, (_, _) => ExitShell());

        _trayIcon = new NotifyIcon
        {
            Icon = SystemIcons.Shield,
            Text = "BlackSpyre Protection Center",
            ContextMenuStrip = menu,
            Visible = true
        };
        _trayIcon.DoubleClick += (_, _) => ShowWindow();

        Load += async (_, _) => await InitializeWebViewAsync();
        FormClosing += OnFormClosing;
    }

    private async Task InitializeWebViewAsync()
    {
        await _webView.EnsureCoreWebView2Async();
        _webView.CoreWebView2.Settings.AreDevToolsEnabled = false;
        _webView.CoreWebView2.Settings.IsStatusBarEnabled = false;
        _webView.CoreWebView2.Navigate(_url);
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
        // Keep v0.3 tray experience active until the user explicitly chooses Exit BlackSpyre.
        e.Cancel = true;
        Hide();
        _trayIcon.ShowBalloonTip(
            3000,
            "BlackSpyre is still running",
            "Monitoring remains active in the system tray. Choose Exit BlackSpyre to stop.",
            ToolTipIcon.Info);
    }

    private void RunCliSubcommand(string subcommand)
    {
        if (_cliExe is null || subcommand is not ("doctor" or "stop" or "status"))
        {
            return;
        }
        // Explicit executable + allowlisted subcommand; never UseShellExecute.
        var psi = new ProcessStartInfo(_cliExe)
        {
            UseShellExecute = false,
            CreateNoWindow = true
        };
        psi.ArgumentList.Add(subcommand);
        Process.Start(psi);
    }

    private void ExitShell()
    {
        var confirm = MessageBox.Show(
            "Stop BlackSpyre monitoring processes and close the desktop console?\n\n" +
            "In v0.3.0 local mode, exiting stops the local Sensor, Core, and API processes.",
            "Exit BlackSpyre",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question);
        if (confirm != DialogResult.Yes)
        {
            return;
        }
        _exiting = true;
        _trayIcon.Visible = false;
        RunCliSubcommand("stop");
        Close();
    }
}
