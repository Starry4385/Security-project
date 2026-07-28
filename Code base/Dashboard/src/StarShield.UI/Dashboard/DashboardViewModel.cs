using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Threading;
using StarShield.Core;

namespace StarShield.UI.Dashboard;

public sealed class DashboardViewModel : INotifyPropertyChanged, IDisposable
{
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(1) };
    private string _statusMessage = "All engines are active and up to date";
    private double _cpuUsage;
    private double _memoryUsage;
    private double _diskUsage;
    private double _uploadMbps;
    private double _downloadMbps;
    private uint _processCount;
    private uint _connectionCount;
    private TimeSpan _uptime;
    private int _activeThreats;
    private string _activeThreatsSummary = "No active threats";

    private StarShieldBackend Backend => BackendHost.Current;

    public DashboardViewModel()
    {
        _timer.Tick += (_, _) => Refresh();
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public double CpuUsage { get => _cpuUsage; private set => Set(ref _cpuUsage, value); }
    public double MemoryUsage { get => _memoryUsage; private set => Set(ref _memoryUsage, value); }
    public double DiskUsage { get => _diskUsage; private set => Set(ref _diskUsage, value); }
    public double UploadMbps { get => _uploadMbps; private set => Set(ref _uploadMbps, value); }
    public double DownloadMbps { get => _downloadMbps; private set => Set(ref _downloadMbps, value); }
    public uint ProcessCount { get => _processCount; private set => Set(ref _processCount, value); }
    public uint ConnectionCount { get => _connectionCount; private set => Set(ref _connectionCount, value); }
    public TimeSpan Uptime { get => _uptime; private set { if (Set(ref _uptime, value)) OnPropertyChanged(nameof(UptimeText)); } }
    public string UptimeText => $"{(int)Uptime.TotalDays}d {Uptime.Hours}h {Uptime.Minutes}m";
    public int SystemLoad => (int)Math.Round((CpuUsage + MemoryUsage + DiskUsage) / 3);
    public string StatusMessage { get => _statusMessage; set => Set(ref _statusMessage, value); }
    public int ActiveThreats { get => _activeThreats; private set => Set(ref _activeThreats, value); }
    public string ActiveThreatsSummary { get => _activeThreatsSummary; private set => Set(ref _activeThreatsSummary, value); }

    public void Start()
    {
        Refresh();
        _timer.Start();
    }

    private void Refresh()
    {
        var snapshot = Backend.Metrics.GetSnapshot();
        CpuUsage = snapshot.CpuPercent;
        MemoryUsage = snapshot.MemoryPercent;
        DiskUsage = snapshot.DiskPercent;
        UploadMbps = snapshot.NetworkUploadKbps / 1024d;
        DownloadMbps = snapshot.NetworkDownloadKbps / 1024d;
        ProcessCount = snapshot.ProcessCount;
        ConnectionCount = snapshot.ConnectionCount;
        Uptime = TimeSpan.FromSeconds(snapshot.UptimeSeconds);
        OnPropertyChanged(nameof(SystemLoad));
        RefreshBackendCounts();
    }


    private void RefreshBackendCounts()
    {
        var backend = BackendHost.Current;
        if (backend is null) return;
        try
        {
            var (_, alertsToday, _, _) = backend.Repo.DashboardCounts();
            ActiveThreats = (int)alertsToday;
            ActiveThreatsSummary = alertsToday == 0 ? "No active threats" : $"{alertsToday} alert(s) in the last 24h";
        }
        catch {  }
    }

    private bool Set<T>(ref T field, T value, [CallerMemberName] string? property = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        OnPropertyChanged(property);
        return true;
    }

    private void OnPropertyChanged([CallerMemberName] string? property = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(property));

    public void Dispose()
    {
        _timer.Stop();
    }
}
