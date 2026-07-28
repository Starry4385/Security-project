using System.Windows;
using System.Windows.Input;
using System.Windows.Interop;
using System.Runtime.InteropServices;
using StarShield.Core.Scanning;
using StarShield.UI.Dashboard;

namespace StarShield.UI;

public partial class MainWindow : Window
{
    private readonly DashboardViewModel _dashboard = new();
    private Rect _restoreBounds;
    private bool _isWorkAreaMaximized;

    public MainWindow()
    {
        InitializeComponent();
        DataContext = _dashboard;
        Loaded += (_, _) =>
        {
            SizeForStartup();
            _dashboard.Start();
        };
        Closed += (_, _) =>
        {
            _dashboard.Dispose();
            MonitoringPage.Dispose();
        };
    }

    private void DragWindow(object sender, MouseButtonEventArgs e)
    {
        if (e.ClickCount == 2)
        {
            MaximizeWindow(sender, e);
            return;
        }
        if (e.LeftButton == MouseButtonState.Pressed) DragMove();
    }

    private void MinimizeWindow(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void MaximizeWindow(object sender, RoutedEventArgs e)
    {
        if (_isWorkAreaMaximized)
        {
            Left = _restoreBounds.Left;
            Top = _restoreBounds.Top;
            Width = _restoreBounds.Width;
            Height = _restoreBounds.Height;
            _isWorkAreaMaximized = false;
            return;
        }

        _restoreBounds = new Rect(Left, Top, ActualWidth, ActualHeight);
        var workArea = GetCurrentMonitorWorkArea();
        Left = workArea.Left;
        Top = workArea.Top;
        Width = workArea.Width;
        Height = workArea.Height;
        _isWorkAreaMaximized = true;
    }
    private void CloseWindow(object sender, RoutedEventArgs e) => Close();

    private void NavigateDashboard(object sender, RoutedEventArgs e)
    {
        DashboardPage.Visibility = Visibility.Visible;
        MonitoringPage.Visibility = Visibility.Collapsed;
        ScanPage.Visibility = Visibility.Collapsed;
        DashboardNavButton.Background = new System.Windows.Media.SolidColorBrush(
            System.Windows.Media.Color.FromRgb(8, 32, 68));
        MonitoringNavButton.Background = System.Windows.Media.Brushes.Transparent;
        ScanNavButton.Background = System.Windows.Media.Brushes.Transparent;
        _dashboard.StatusMessage = "All engines are active and up to date";
    }

    private void NavigateMonitoring(object sender, RoutedEventArgs e)
    {
        DashboardPage.Visibility = Visibility.Collapsed;
        MonitoringPage.Visibility = Visibility.Visible;
        ScanPage.Visibility = Visibility.Collapsed;
        DashboardNavButton.Background = System.Windows.Media.Brushes.Transparent;
        MonitoringNavButton.Background = new System.Windows.Media.SolidColorBrush(
            System.Windows.Media.Color.FromRgb(8, 32, 68));
        ScanNavButton.Background = System.Windows.Media.Brushes.Transparent;
        _dashboard.StatusMessage = "Real-time monitoring is active";
    }

    private void NavigateScan(object sender, RoutedEventArgs e)
    {
        DashboardPage.Visibility = Visibility.Collapsed;
        MonitoringPage.Visibility = Visibility.Collapsed;
        ScanPage.Visibility = Visibility.Visible;
        DashboardNavButton.Background = System.Windows.Media.Brushes.Transparent;
        MonitoringNavButton.Background = System.Windows.Media.Brushes.Transparent;
        ScanNavButton.Background = new System.Windows.Media.SolidColorBrush(
            System.Windows.Media.Color.FromRgb(8, 32, 68));
        _dashboard.StatusMessage = "Security scan tools are ready";
    }

    private void PlaceholderNavigation(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string page })
            _dashboard.StatusMessage = $"{page} is planned for the next implementation slice.";
    }

    private void OpenSettings(object sender, RoutedEventArgs e)
    {
        var dialog = new SettingsWindow { Owner = this };
        if (dialog.ShowDialog() != true) return;

        _dashboard.StatusMessage = dialog.SelectedEngine switch
        {
            ScanEngineMode.Local => "Scan engine: StarShield local",
            ScanEngineMode.WindowsDefender => "Scan engine: Microsoft Defender",
            _ => "Scan engines: Microsoft Defender and StarShield local"
        };
    }

    private void SizeForStartup()
    {
        var workArea = GetCurrentMonitorWorkArea();
        Width = Math.Max(MinWidth, workArea.Width * 0.5);
        Height = Math.Max(MinHeight, workArea.Height * 0.5);
        Left = workArea.Left + (workArea.Width - Width) / 2;
        Top = workArea.Top + (workArea.Height - Height) / 2;
        _restoreBounds = new Rect(Left, Top, Width, Height);
    }

    private Rect GetCurrentMonitorWorkArea()
    {
        var handle = new WindowInteropHelper(this).Handle;
        var monitor = MonitorFromWindow(handle, 2);
        var info = new MonitorInfo { Size = Marshal.SizeOf<MonitorInfo>() };
        return monitor != IntPtr.Zero && GetMonitorInfo(monitor, ref info)
            ? new Rect(info.Work.Left, info.Work.Top,
                info.Work.Right - info.Work.Left, info.Work.Bottom - info.Work.Top)
            : SystemParameters.WorkArea;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        public int Left, Top, Right, Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MonitorInfo
    {
        public int Size;
        public NativeRect Monitor;
        public NativeRect Work;
        public uint Flags;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr MonitorFromWindow(IntPtr windowHandle, uint flags);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetMonitorInfo(IntPtr monitor, ref MonitorInfo info);
}
