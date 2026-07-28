using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Threading;
using StarShield.Core;
using StarShield.Core.Model;

namespace StarShield.Monitoring.UI;

public partial class MonitoringView : UserControl, INotifyPropertyChanged, IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeMonitoringSnapshot
    {
        public ulong EventsAnalyzed, ThreatsDetected, BlockedActions, SuspiciousActivities, AllowedActions;
        public uint ProcessCount, ConnectionCount, CategoryMask;
        public int Active;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct NativeEvent
    {
        public int HasEvent, RiskLevel, Verdict;
        public uint ProcessId;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 16)] public string Timestamp;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string EventType;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)] public string Source;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string Target;
    }

    [DllImport("StarShield.Monitoring.Engine.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int StarShield_MonitoringSetActive(int active);
    [DllImport("StarShield.Monitoring.Engine.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int StarShield_MonitoringSetCategory(uint index, int enabled);
    [DllImport("StarShield.Monitoring.Engine.dll", CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Unicode)]
    private static extern int StarShield_MonitoringPoll(out NativeMonitoringSnapshot snapshot, out NativeEvent monitoringEvent);
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private bool _nativeAvailable = true;
    private bool _active = true;
    private ulong _eventsAnalyzed;
    private ulong _threatsDetected;
    private ulong _blockedActions;
    private ulong _suspiciousActivities;
    private ulong _allowedActions;
    private uint _processCount;
    private uint _connectionCount;
    private double _cpuUsage;
    private double _memoryUsage;
    private double _diskUsage;
    private double _uploadMbps;
    private double _downloadMbps;
    private readonly Queue<double> _cpuHistory = new();
    private readonly Queue<double> _memoryHistory = new();
    private readonly Queue<double> _diskHistory = new();
    private ICollectionView? _eventsView;
    private string _selectedEventCategory = "All";

    private StarShieldBackend Backend => BackendHost.Current;

    public MonitoringView()
    {
        InitializeComponent();
        _eventsView = CollectionViewSource.GetDefaultView(Events);
        _eventsView.Filter = FilterEvent;
        DataContext = this;
        LoadRecentFromDatabase();
        Backend.Bus.EventPublished += OnBackendEvent;
        _timer.Tick += (_, _) => { Poll(); PollSystemImpact(); _eventsView.Refresh(); };
        Loaded += (_, _) => { InitializeCategoryToggles(); Poll(); PollSystemImpact(); _timer.Start(); };
        Unloaded += (_, _) => { _timer.Stop(); Backend.Bus.EventPublished -= OnBackendEvent; };
    }

    public event PropertyChangedEventHandler? PropertyChanged;
    public ObservableCollection<MonitoringRow> Events { get; } = [];
    public ICollectionView EventsView => _eventsView!;
    public ulong EventsAnalyzed { get => _eventsAnalyzed; private set { if (Set(ref _eventsAnalyzed, value)) NotifyBreakdown(); } }
    public ulong ThreatsDetected { get => _threatsDetected; private set => Set(ref _threatsDetected, value); }
    public ulong BlockedActions { get => _blockedActions; private set { if (Set(ref _blockedActions, value)) NotifyBreakdown(); } }
    public ulong SuspiciousActivities { get => _suspiciousActivities; private set { if (Set(ref _suspiciousActivities, value)) NotifyBreakdown(); } }
    public ulong AllowedActions { get => _allowedActions; private set { if (Set(ref _allowedActions, value)) NotifyBreakdown(); } }
    public uint ProcessCount { get => _processCount; private set => Set(ref _processCount, value); }
    public uint ConnectionCount { get => _connectionCount; private set => Set(ref _connectionCount, value); }
    public double CpuUsage { get => _cpuUsage; private set => Set(ref _cpuUsage, value); }
    public double MemoryUsage { get => _memoryUsage; private set => Set(ref _memoryUsage, value); }
    public double DiskUsage { get => _diskUsage; private set => Set(ref _diskUsage, value); }
    public double UploadMbps { get => _uploadMbps; private set => Set(ref _uploadMbps, value); }
    public double DownloadMbps { get => _downloadMbps; private set => Set(ref _downloadMbps, value); }
    public ulong OtherEvents
    {
        get
        {
            var categorized = SaturatingAdd(AllowedActions, SuspiciousActivities, BlockedActions);
            return EventsAnalyzed > categorized ? EventsAnalyzed - categorized : 0;
        }
    }
    public double AllowedPercentage => Percentage(AllowedActions);
    public double SuspiciousPercentage => Percentage(SuspiciousActivities);
    public double BlockedPercentage => Percentage(BlockedActions);
    public double OtherPercentage => Percentage(OtherEvents);

    private static readonly string[] CategoryByIndex =
    [
        "File", "Process", "Registry", "Network", "Driver",
        "WMI", "PowerShell", "ScheduledTask", "Service", "Other"
    ];

    private void ToggleMonitoring(object sender, RoutedEventArgs e)
    {
        _active = !_active;
        Backend.SetMonitoringActive(_active);
        TryNative(() => StarShield_MonitoringSetActive(_active ? 1 : 0));
        RefreshStatus();
    }

    private void SelectEventCategory(object sender, RoutedEventArgs e)
    {
        if (sender is not Button { Tag: string category } selected) return;
        _selectedEventCategory = category;

        Button[] tabs = [AllEventsTab, FileEventsTab, ProcessEventsTab, RegistryEventsTab, NetworkEventsTab];
        foreach (var tab in tabs)
        {
            var isSelected = ReferenceEquals(tab, selected);
            tab.Background = isSelected ? Brush("#0870D9") : Brushes.Transparent;
            tab.Foreground = isSelected ? Brushes.White : Brush("#C2CCE0");
            tab.Padding = isSelected ? new Thickness(18, 7, 18, 7) : new Thickness(14, 7, 14, 7);
        }
        _eventsView?.Refresh();
    }

    private void FilterSelectionChanged(object sender, SelectionChangedEventArgs e) =>
        _eventsView?.Refresh();

    private void SearchEventsChanged(object sender, TextChangedEventArgs e) =>
        _eventsView?.Refresh();

    private bool FilterEvent(object item)
    {
        if (item is not MonitoringRow row) return false;
        if (_selectedEventCategory != "All" &&
            !string.Equals(row.Category, _selectedEventCategory, StringComparison.Ordinal))
            return false;

        var severity = SelectedFilterValue(SeverityFilter);
        if (severity is not "All Severity" &&
            !string.Equals(row.Risk, severity, StringComparison.OrdinalIgnoreCase))
            return false;

        var status = SelectedFilterValue(StatusFilter);
        if (status is not "All Status" &&
            !string.Equals(row.Status, status, StringComparison.OrdinalIgnoreCase))
            return false;

        var cutoff = SelectedFilterValue(TimeFilter) switch
        {
            "Last 1 Hour" => DateTime.Now - TimeSpan.FromHours(1),
            "Last 24 Hours" => DateTime.Now - TimeSpan.FromHours(24),
            _ => DateTime.MinValue
        };
        if (row.Timestamp < cutoff) return false;

        var search = SearchEventsBox?.Text.Trim();
        if (string.IsNullOrEmpty(search)) return true;
        return Contains(row.Event, search) ||
               Contains(row.Source, search) ||
               Contains(row.Target, search) ||
               Contains(row.Status, search) ||
               Contains(row.Risk, search) ||
               Contains(row.Action, search) ||
               Contains(row.Category, search);
    }

    private static string SelectedFilterValue(ComboBox? comboBox) =>
        (comboBox?.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? string.Empty;

    private static bool Contains(string value, string search) =>
        value.Contains(search, StringComparison.OrdinalIgnoreCase);

    private void ToggleCategory(object sender, RoutedEventArgs e)
    {
        if (sender is not CheckBox { Tag: string tag } box || !uint.TryParse(tag, out var index)) return;
        if (index >= CategoryByIndex.Length) return;
        var enabled = box.IsChecked == true;
        Backend.SetMonitoringCategory(CategoryByIndex[index], enabled);
        TryNative(() => StarShield_MonitoringSetCategory(index, enabled ? 1 : 0));
    }

    private void InitializeCategoryToggles()
    {
        CheckBox[] toggles =
        [
            FileCategoryToggle, ProcessCategoryToggle, RegistryCategoryToggle, NetworkCategoryToggle,
            DriverCategoryToggle, WmiCategoryToggle, PowerShellCategoryToggle,
            ScheduledTaskCategoryToggle, ServiceCategoryToggle, OtherCategoryToggle
        ];
        for (uint index = 0; index < toggles.Length; index++)
        {
            var enabled = Backend.IsMonitoringCategoryEnabled(CategoryByIndex[index]);
            toggles[index].IsChecked = enabled;
            var nativeIndex = index;
            TryNative(() => StarShield_MonitoringSetCategory(nativeIndex, enabled ? 1 : 0));
        }
    }

    private void OnBackendEvent(TelemetryEvent evt)
    {
        if (!_active || !Backend.IsMonitoringCategoryEnabled(evt.Category)) return;
        Dispatcher.BeginInvoke(() =>
        {
            EventsAnalyzed++;
            if (evt.Verdict == "Allow") AllowedActions++;
            else if (evt.Verdict == "Block") BlockedActions++;
            else SuspiciousActivities++;

            Events.Insert(0, new MonitoringRow(
                evt.TimestampUtc.ToLocalTime(), evt.Category,
                evt.EventType, evt.Source ?? "unknown", evt.Target ?? string.Empty,
                evt.Verdict == "Allow" ? "Allowed" : evt.Verdict == "Block" ? "Blocked" : "Review",
                evt.RiskScore >= 70 ? "High" : evt.RiskScore >= 40 ? "Medium" : "Low",
                evt.Verdict == "Allow" ? "Observed" : evt.Verdict));
            while (Events.Count > 50) Events.RemoveAt(Events.Count - 1);
        });
    }

    private void LoadRecentFromDatabase()
    {
        var recent = Backend.Repo.RecentEvents(20);
        foreach (var evt in recent)
        {
            Events.Add(new MonitoringRow(
                evt.TimestampUtc.ToLocalTime(), evt.Category,
                evt.EventType, evt.Source ?? "unknown", evt.Target ?? string.Empty,
                evt.Verdict == "Allow" ? "Allowed" : evt.Verdict == "Block" ? "Blocked" : "Review",
                evt.RiskScore >= 70 ? "High" : evt.RiskScore >= 40 ? "Medium" : "Low",
                evt.Verdict == "Allow" ? "Observed" : evt.Verdict));
        }
        var (events, alerts, processes, files) = Backend.Repo.DashboardCounts();
        EventsAnalyzed = (ulong)events;
        SuspiciousActivities = (ulong)alerts;
        AllowedActions = (ulong)Math.Max(0, events - alerts);
    }

    private void Poll()
    {
        if (_nativeAvailable)
        {
            try
            {
                if (StarShield_MonitoringPoll(out var snapshot, out var observed) == 0)
                {
                    _active = snapshot.Active != 0;
                    EventsAnalyzed = snapshot.EventsAnalyzed;
                    ThreatsDetected = snapshot.ThreatsDetected;
                    BlockedActions = snapshot.BlockedActions;
                    SuspiciousActivities = snapshot.SuspiciousActivities;
                    AllowedActions = snapshot.AllowedActions;
                    ProcessCount = snapshot.ProcessCount;
                    ConnectionCount = snapshot.ConnectionCount;
                    RefreshStatus();
                    if (observed.HasEvent != 0)
                    {
                        Events.Insert(0, new MonitoringRow(DateTime.Now, "Process", observed.EventType, observed.Source, observed.Target,
                            observed.Verdict == 0 ? "Allowed" : "Review", observed.RiskLevel == 0 ? "Low" : "Medium",
                            observed.Verdict == 0 ? "Observed" : "Flagged"));
                        while (Events.Count > 12) Events.RemoveAt(Events.Count - 1);
                    }
                    return;
                }
            }
            catch (DllNotFoundException) { _nativeAvailable = false; }
            catch (EntryPointNotFoundException) { _nativeAvailable = false; }
            catch (BadImageFormatException) { _nativeAvailable = false; }
        }


        ProcessCount = (uint)System.Diagnostics.Process.GetProcesses().Length;
        ConnectionCount = (uint)Backend.NetworkSnapshotCount();
        RefreshStatus();
    }

    private void PollSystemImpact()
    {
        var snapshot = Backend.Metrics.GetSnapshot();
        CpuUsage = snapshot.CpuPercent;
        MemoryUsage = snapshot.MemoryPercent;
        DiskUsage = snapshot.DiskPercent;
        UploadMbps = snapshot.NetworkUploadKbps / 1024d;
        DownloadMbps = snapshot.NetworkDownloadKbps / 1024d;
        UpdateSystemImpactSparklines();
    }

    private void UpdateSystemImpactSparklines()
    {
        UpdateSparkline(CpuSparkline, _cpuHistory, CpuUsage);
        UpdateSparkline(MemorySparkline, _memoryHistory, MemoryUsage);
        UpdateSparkline(DiskSparkline, _diskHistory, DiskUsage);
    }

    private static void UpdateSparkline(System.Windows.Shapes.Polyline sparkline,
        Queue<double> history, double value)
    {
        const int sampleCount = 16;
        value = Math.Clamp(value, 0, 100);
        if (history.Count == 0)
        {
            for (var index = 0; index < sampleCount; index++) history.Enqueue(value);
        }
        else
        {
            if (history.Count >= sampleCount) history.Dequeue();
            history.Enqueue(value);
        }

        var points = new PointCollection();
        var samples = history.ToArray();
        for (var index = 0; index < samples.Length; index++)
            points.Add(new Point(index, 100d - samples[index]));
        sparkline.Points = points;
    }

    private void RefreshStatus()
    {
        MonitoringStatus.Text = _active ? "Active" : "Paused";
        MonitoringStatus.Foreground = Brush(_active ? "#20E477" : "#FFB020");
        MonitoringToggle.IsChecked = _active;
    }

    private void TryNative(Func<int> operation)
    {
        if (!_nativeAvailable) return;
        try { operation(); }
        catch (DllNotFoundException) { _nativeAvailable = false; }
        catch (EntryPointNotFoundException) { _nativeAvailable = false; }
        catch (BadImageFormatException) { _nativeAvailable = false; }
    }

    private static SolidColorBrush Brush(string value) => new((Color)ColorConverter.ConvertFromString(value));
    private void NotifyBreakdown()
    {
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(OtherEvents)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(AllowedPercentage)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(SuspiciousPercentage)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(BlockedPercentage)));
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(OtherPercentage)));
    }

    private double Percentage(ulong value) =>
        EventsAnalyzed == 0 ? 0 : Math.Min(100d, value * 100d / EventsAnalyzed);

    private static ulong SaturatingAdd(params ulong[] values)
    {
        ulong total = 0;
        foreach (var value in values)
            total = ulong.MaxValue - total < value ? ulong.MaxValue : total + value;
        return total;
    }

    private bool Set<T>(ref T field, T value, [CallerMemberName] string? property = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(property));
        return true;
    }

    public void Dispose() => _timer.Stop();
}

public sealed record MonitoringRow(
    DateTime Timestamp, string Category, string Event, string Source, string Target,
    string Status, string Risk, string Action)
{
    public string Time => Timestamp.ToString("HH:mm:ss");
}
