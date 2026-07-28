using StarShield.Core.Scanning;
using System.ComponentModel;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace StarShield.Scan.UI;

public partial class ScanProgressWindow : Window
{
    private readonly Action _cancel;
    private bool _scanFinished;
    private bool _cancelRequested;
    private readonly DispatcherTimer _activityTimer;
    private readonly System.Diagnostics.Stopwatch _activityClock = new();

    public ScanProgressWindow(ScanKind kind, string? targetPath, Action cancel)
    {
        InitializeComponent();
        _cancel = cancel;
        ScanTypeText.Text = $"{kind} scan";
        CurrentFileText.Text = targetPath ?? SystemTarget(kind);
        _activityTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(50) };
        _activityTimer.Tick += (_, _) =>
        {
            var wave = (Math.Sin(_activityClock.Elapsed.TotalMilliseconds / 550d) + 1d) / 2d;
            ScanProgressBar.Value = 8 + wave * 84;
        };
    }

    public void UpdateProgress(ScanProgress progress)
    {
        if (_scanFinished) return;

        PhaseText.Text = progress.Phase;
        CurrentFileText.Text = progress.CurrentPath ?? CurrentFileText.Text;
        ShowFileCount(progress.FilesScanned);
        ThreatsFoundText.Text = progress.ThreatsFound.ToString();

        if (progress.ThreatsFound > 0)
            ThreatsFoundText.Foreground = Brush("#FF5A67");

        if (progress.Percent is int percent)
        {
            percent = Math.Clamp(percent, 0, 100);
            StopActivityAnimation();
            ScanProgressBar.IsIndeterminate = false;
            ScanProgressBar.Value = percent;
            PercentText.Text = $"{percent}%";
        }
        else
        {
            StartActivityAnimation();
            ScanProgressBar.IsIndeterminate = false;
            PercentText.Text = "Active";
        }
    }

    public void Complete(ScanResult result)
    {
        _scanFinished = true;
        StopActivityAnimation();
        ScanProgressBar.IsIndeterminate = false;
        ScanProgressBar.Value = 100;
        PercentText.Text = "100%";
        PhaseText.Text = result.ProvidersUsed.Count == 0
            ? "No detection provider completed the scan"
            : $"Completed using {result.ProvidersUsed.Count} detection provider(s)";
        ShowFileCount(result.FilesScanned);
        ThreatsFoundText.Text = result.Findings.Count.ToString();

        if (result.Verdict == ScanVerdict.Clean)
        {
            HeadlineText.Text = "No threats detected";
            HeadlineText.Foreground = (Brush)FindResource("GreenBrush");
            CurrentFileText.Text = "Scan completed successfully";
            HintText.Text = result.ProviderWarnings.Count == 0
                ? "Your selected scan completed successfully."
                : $"Completed with {result.ProviderWarnings.Count} provider warning(s).";
        }
        else if (result.Verdict is ScanVerdict.Malware or ScanVerdict.Suspicious)
        {
            HeadlineText.Text = $"{result.Findings.Count} threat finding(s)";
            HeadlineText.Foreground = Brush("#FF5A67");
            ThreatsFoundText.Foreground = Brush("#FF5A67");
            CurrentFileText.Text = result.Findings.First().FilePath;
            HintText.Text = result.Findings.First().ThreatName;
        }
        else
        {
            HeadlineText.Text = "Scan incomplete";
            HeadlineText.Foreground = Brush("#FFB020");
            CurrentFileText.Text = result.ProviderWarnings.FirstOrDefault() ?? "No provider completed the scan";
            HintText.Text = "Review provider diagnostics before relying on this result.";
        }

        ShowDoneButton();
    }

    public void ShowCancelled()
    {
        _scanFinished = true;
        StopActivityAnimation();
        HeadlineText.Text = "Scan cancelled";
        HeadlineText.Foreground = (Brush)FindResource("MutedBrush");
        PhaseText.Text = "The scan was stopped by the user";
        CurrentFileText.Text = "No clean verdict was recorded";
        PercentText.Text = "—";
        ScanProgressBar.IsIndeterminate = false;
        ShowDoneButton();
    }

    public void ShowFailure(string message)
    {
        _scanFinished = true;
        StopActivityAnimation();
        HeadlineText.Text = "Scan failed";
        HeadlineText.Foreground = Brush("#FF5A67");
        PhaseText.Text = "The scanning engine returned an error";
        CurrentFileText.Text = message;
        PercentText.Text = "—";
        ScanProgressBar.IsIndeterminate = false;
        ShowDoneButton();
    }

    private void ShowDoneButton()
    {
        CancelButton.Visibility = Visibility.Collapsed;
        DoneButton.Visibility = Visibility.Visible;
        HintText.Text = string.IsNullOrWhiteSpace(HintText.Text)
            ? "The scan has finished."
            : HintText.Text;
    }

    private void ShowFileCount(long filesScanned)
    {
        var isReported = filesScanned >= 0;
        FilesScannedText.Text = isReported ? filesScanned.ToString("N0") : "—";
        FilesScannedLabel.Text = isReported ? "Files scanned" : "Count not reported";
    }

    private void StartActivityAnimation()
    {
        if (_activityTimer.IsEnabled) return;
        _activityClock.Restart();
        _activityTimer.Start();
    }

    private void StopActivityAnimation()
    {
        _activityTimer.Stop();
        _activityClock.Stop();
    }

    private void CancelScan(object sender, RoutedEventArgs e)
    {
        if (_scanFinished || _cancelRequested) return;
        _cancelRequested = true;
        CancelButton.IsEnabled = false;
        CancelButton.Content = "Stopping...";
        PhaseText.Text = "Stopping the active scan";
        _cancel();
    }

    private void CloseWindow(object sender, RoutedEventArgs e) => Close();

    private void DragWindow(object sender, MouseButtonEventArgs e)
    {
        if (e.LeftButton == MouseButtonState.Pressed)
            DragMove();
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        StopActivityAnimation();
        if (!_scanFinished && !_cancelRequested)
        {
            _cancelRequested = true;
            _cancel();
        }
        base.OnClosing(e);
    }

    private static string SystemTarget(ScanKind kind) => kind == ScanKind.Full
        ? "All files and protected operating-system areas"
        : "Critical files, running processes, and system locations";

    private static SolidColorBrush Brush(string value) => new((Color)ColorConverter.ConvertFromString(value));
}
