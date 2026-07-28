using System.Diagnostics;
using System.Management;
using System.Security.Cryptography;
using StarShield.Core.Model;

namespace StarShield.Core.Collectors;






public sealed class ProcessCollector : IDisposable
{
    private readonly EventBus _bus;
    private ManagementEventWatcher? _startWatcher;
    private ManagementEventWatcher? _stopWatcher;
    private System.Threading.Timer? _pollTimer;
    private HashSet<int> _knownPids = [];
    private bool _enabled;

    public ProcessCollector(EventBus bus) => _bus = bus;

    public void Start()
    {
        if (_enabled) return;
        _enabled = true;
        try
        {
            _startWatcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStartTrace"));
            _startWatcher.EventArrived += OnProcessStart;
            _startWatcher.Start();

            _stopWatcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_ProcessStopTrace"));
            _stopWatcher.EventArrived += OnProcessStop;
            _stopWatcher.Start();

        }
        catch
        {
            _knownPids = Process.GetProcesses().Select(p => p.Id).ToHashSet();
            _pollTimer = new System.Threading.Timer(_ => PollOnce(), null, TimeSpan.FromSeconds(2), TimeSpan.FromSeconds(2));
        }
    }

    private void PollOnce()
    {
        if (!_enabled) return;
        try
        {
            var current = Process.GetProcesses();
            var currentIds = current.Select(p => p.Id).ToHashSet();
            foreach (var proc in current)
            {
                if (_knownPids.Contains(proc.Id)) continue;
                Emit(proc.Id, TryGetPath(proc), null, "started (polled)");
            }
            _knownPids = currentIds;
        }
        catch {  }
    }

    private void OnProcessStart(object sender, EventArrivedEventArgs e)
    {
        if (!_enabled) return;
        try
        {
            var pid = Convert.ToInt32(e.NewEvent.Properties["ProcessID"].Value);
            var name = e.NewEvent.Properties["ProcessName"].Value?.ToString() ?? "unknown";
            var parentPid = Convert.ToInt32(e.NewEvent.Properties["ParentProcessID"].Value);
            var path = ResolveExecutablePath(pid) ?? name;
            var cmdLine = ResolveCommandLine(pid);
            Emit(pid, path, parentPid, "started", cmdLine);
        }
        catch { }
    }

    private void OnProcessStop(object sender, EventArrivedEventArgs e)
    {
        if (!_enabled) return;
        try
        {
            var pid = Convert.ToInt32(e.NewEvent.Properties["ProcessID"].Value);
            var name = e.NewEvent.Properties["ProcessName"].Value?.ToString() ?? "unknown";
            _bus.Publish(new TelemetryEvent
            {
                Category = "Process",
                EventType = "ProcessStopped",
                Source = name,
                Target = name,
                ProcessId = pid
            });
        }
        catch { }
    }

    private void Emit(int pid, string path, int? parentPid, string suffix, string? cmdLine = null)
    {
        var name = Path.GetFileName(path);
        _bus.Publish(new TelemetryEvent
        {
            Category = "Process",
            EventType = "ProcessStarted",
            Source = name,
            Target = path,
            ProcessId = pid,
            ParentProcessId = parentPid,
            CommandLine = cmdLine,
            Sha256 = TryHash(path)
        });
    }

    public void SetEnabled(bool enabled)
    {
        if (enabled) { Start(); return; }
        if (!_enabled) return;
        _enabled = false;
        try { _startWatcher?.Stop(); } catch { }
        try { _stopWatcher?.Stop(); } catch { }
        _startWatcher?.Dispose();
        _stopWatcher?.Dispose();
        _pollTimer?.Dispose();
        _startWatcher = null;
        _stopWatcher = null;
        _pollTimer = null;
        _knownPids.Clear();
    }

    private static string? ResolveExecutablePath(int pid)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher($"SELECT ExecutablePath FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (ManagementObject mo in searcher.Get())
                return mo["ExecutablePath"]?.ToString();
        }
        catch { }
        return null;
    }

    private static string? ResolveCommandLine(int pid)
    {
        try
        {
            using var searcher = new ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (ManagementObject mo in searcher.Get())
                return mo["CommandLine"]?.ToString();
        }
        catch { }
        return null;
    }

    private static string TryGetPath(Process p)
    {
        try { return p.MainModule?.FileName ?? p.ProcessName; }
        catch { return p.ProcessName; }
    }

    private static string? TryHash(string? path)
    {
        try
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return null;
            using var stream = File.OpenRead(path);
            return Convert.ToHexString(SHA256.HashData(stream));
        }
        catch { return null; }
    }

    public void Dispose()
    {
        SetEnabled(false);
    }
}
