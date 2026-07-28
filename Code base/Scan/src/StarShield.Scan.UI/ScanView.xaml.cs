using Microsoft.Win32;
using StarShield.Core;
using StarShield.Core.Scanning;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace StarShield.Scan.UI;

public partial class ScanView : UserControl
{
    private readonly Border[] _cards;
    private int _selectedScan;
    private bool _scanning;
    private CancellationTokenSource? _scanCancellation;

    public ScanView()
    {
        InitializeComponent();
        _cards = [FullScanCard, QuickScanCard, CustomScanCard];
        SelectScanType(0);
        Loaded += (_, _) => LoadLastScan();
    }

    private void ChooseScanType(object sender, MouseButtonEventArgs e)
    {
        if (_scanning || sender is not Border { Tag: string tag } || !int.TryParse(tag, out var index)) return;
        SelectScanType(index);
    }

    private void SelectScanType(int index)
    {
        _selectedScan = index;
        for (var i = 0; i < _cards.Length; i++)
        {
            _cards[i].BorderBrush = Brush(i == index ? "#168DFF" : "#0B4678");
            _cards[i].BorderThickness = new Thickness(i == index ? 2 : 1);
        }
    }

    private async void StartScan(object sender, RoutedEventArgs e)
    {
        if (_scanning)
        {
            _scanCancellation?.Cancel();
            StartScanButton.IsEnabled = false;
            StatusSubtext.Text = "Stopping the active scan...";
            return;
        }

        string? targetPath = null;
        var kind = _selectedScan switch
        {
            0 => ScanKind.Full,
            1 => ScanKind.Quick,
            _ => ScanKind.Custom
        };

        if (kind == ScanKind.Custom)
        {
            var picker = new OpenFileDialog
            {
                Title = "Select a file to scan",
                CheckFileExists = true,
                Multiselect = false,
                Filter = "All files (*.*)|*.*"
            };
            if (picker.ShowDialog(Window.GetWindow(this)) != true)
                return;
            targetPath = picker.FileName;
        }

        _scanning = true;
        _scanCancellation = new CancellationTokenSource();
        StartScanIcon.Text = "\u25A0";
        StartScanLabel.Text = "Cancel Scan";
        StatusHeadline.Text = "Scanning...";
        StatusHeadline.Foreground = (Brush)FindResource("AccentBrush");
        StatusSubtext.Text = targetPath is null
            ? $"{kind} scan is starting"
            : $"Scanning {System.IO.Path.GetFileName(targetPath)}";
        ProtectionStatusValue.Text = "Scanning";
        ProtectionStatusValue.Foreground = (Brush)FindResource("AccentBrush");

        var progressWindow = new ScanProgressWindow(kind, targetPath, () => _scanCancellation?.Cancel())
        {
            Owner = Window.GetWindow(this)
        };
        progressWindow.Show();

        var progress = new Progress<ScanProgress>(update =>
        {
            UpdateProgress(update);
            progressWindow.UpdateProgress(update);
        });
        try
        {
            var result = await BackendHost.Current.Scanner.ScanAsync(
                new ScanRequest(kind, targetPath),
                progress,
                _scanCancellation.Token);
            ShowResult(result);
            progressWindow.Complete(result);
        }
        catch (OperationCanceledException)
        {
            StatusHeadline.Text = "Scan cancelled";
            StatusHeadline.Foreground = (Brush)FindResource("MutedBrush");
            StatusSubtext.Text = "No clean verdict was recorded";
            ProtectionStatusValue.Text = "Unknown";
            ProtectionStatusValue.Foreground = (Brush)FindResource("MutedBrush");
            progressWindow.ShowCancelled();
        }
        catch (Exception ex)
        {
            StatusHeadline.Text = "Scan failed";
            StatusHeadline.Foreground = Brush("#FF5A67");
            StatusSubtext.Text = ex.Message;
            ProtectionStatusValue.Text = "Check required";
            ProtectionStatusValue.Foreground = Brush("#FF5A67");
            progressWindow.ShowFailure(ex.Message);
        }
        finally
        {
            _scanCancellation.Dispose();
            _scanCancellation = null;
            _scanning = false;
            StartScanButton.IsEnabled = true;
            StartScanIcon.Text = "\u25B6";
            StartScanLabel.Text = "Start Scan";
        }
    }

    private void UpdateProgress(ScanProgress update)
    {
        StatusSubtext.Text = update.CurrentPath is null
            ? update.Phase
            : $"{update.Phase}: {System.IO.Path.GetFileName(update.CurrentPath)}";
        ThreatsDetectedValue.Text = update.ThreatsFound.ToString();
        ShowFileCount(update.FilesScanned);
    }

    private void ShowResult(ScanResult result)
    {
        LastScanValue.Text = result.FinishedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        ThreatsDetectedValue.Text = result.Findings.Count.ToString();
        ShowFileCount(result.FilesScanned);

        switch (result.Verdict)
        {
            case ScanVerdict.Clean:
                StatusHeadline.Text = "No threats detected";
                StatusHeadline.Foreground = (Brush)FindResource("GreenBrush");
                StatusSubtext.Text = ProviderSummary(result);
                ProtectionStatusValue.Text = "Protected";
                ProtectionStatusValue.Foreground = (Brush)FindResource("GreenBrush");
                break;
            case ScanVerdict.Malware:
            case ScanVerdict.Suspicious:
                StatusHeadline.Text = $"{result.Findings.Count} threat finding(s)";
                StatusHeadline.Foreground = Brush("#FF5A67");
                StatusSubtext.Text = result.Findings[0].ThreatName;
                ProtectionStatusValue.Text = "Action required";
                ProtectionStatusValue.Foreground = Brush("#FF5A67");
                break;
            default:
                StatusHeadline.Text = "Scan incomplete";
                StatusHeadline.Foreground = Brush("#FFB020");
                StatusSubtext.Text = result.ProviderWarnings.FirstOrDefault() ?? "No antivirus provider completed the scan";
                ProtectionStatusValue.Text = "Unknown";
                ProtectionStatusValue.Foreground = Brush("#FFB020");
                break;
        }
    }

    private void LoadLastScan()
    {
        if (BackendHost.Current is null) return;
        var last = BackendHost.Current.Repo.LastScan();
        if (last is null) return;
        LastScanValue.Text = (last.FinishedUtc ?? last.StartedUtc).ToLocalTime().ToString("yyyy-MM-dd HH:mm");
        ThreatsDetectedValue.Text = last.ThreatsFound.ToString();
        ShowFileCount(last.FilesScanned);
    }

    private void ShowFileCount(long filesScanned)
    {
        var isReported = filesScanned >= 0;
        SystemsScannedValue.Text = isReported ? filesScanned.ToString("N0") : "—";
        SystemsScannedLabel.Text = isReported ? "Files Scanned" : "File Count (Defender managed)";
    }

    private static string ProviderSummary(ScanResult result)
    {
        var summary = result.ProvidersUsed.Count == 0
            ? "No antivirus provider completed the scan"
            : $"Checked by {string.Join(", ", result.ProvidersUsed)}";
        return result.ProviderWarnings.Count == 0 ? summary : $"{summary} ({result.ProviderWarnings.Count} provider warning(s))";
    }

    private static SolidColorBrush Brush(string value) => new((Color)ColorConverter.ConvertFromString(value));
}
