using Microsoft.Win32;
using StarShield.Core.Model;

namespace StarShield.Core.Collectors;










public sealed class RegistryCollector : IDisposable
{
    private readonly EventBus _bus;
    private System.Threading.Timer? _timer;
    private readonly Dictionary<string, Dictionary<string, string>> _lastSnapshot = new();
    private bool _enabled;

    private static readonly (RegistryHive Hive, string Path)[] Keys =
    [
        (RegistryHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (RegistryHive.CurrentUser, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (RegistryHive.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\Run"),
        (RegistryHive.LocalMachine, @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (RegistryHive.LocalMachine, @"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"),
    ];

    public RegistryCollector(EventBus bus) => _bus = bus;

    public void Start()
    {
        if (_enabled) return;
        _enabled = true;
        foreach (var key in Keys)
            _lastSnapshot[KeyId(key)] = ReadValues(key.Hive, key.Path);

        _timer ??= new System.Threading.Timer(_ => PollOnce(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        _timer.Change(TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(3));
    }

    private void PollOnce()
    {
        if (!_enabled) return;
        foreach (var key in Keys)
        {
            var id = KeyId(key);
            var current = ReadValues(key.Hive, key.Path);
            var previous = _lastSnapshot.TryGetValue(id, out var p) ? p : new Dictionary<string, string>();

            foreach (var (name, value) in current)
            {
                if (!previous.ContainsKey(name))
                    Publish(id, "RunKeyAdded", name, value);
                else if (previous[name] != value)
                    Publish(id, "RunKeyModified", name, value);
            }
            foreach (var name in previous.Keys.Except(current.Keys))
                Publish(id, "RunKeyRemoved", name, string.Empty);

            _lastSnapshot[id] = current;
        }
    }

    public void SetEnabled(bool enabled)
    {
        if (enabled) { Start(); return; }
        _enabled = false;
        _timer?.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        _lastSnapshot.Clear();
    }

    private void Publish(string keyId, string type, string valueName, string value) =>
        _bus.Publish(new TelemetryEvent
        {
            Category = "Registry",
            EventType = type,
            Source = "RegistryPoll",
            Target = $"{keyId}\\{valueName} = {value}"
        });

    private static Dictionary<string, string> ReadValues(RegistryHive hive, string path)
    {
        var result = new Dictionary<string, string>();
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive, RegistryView.Default);
            using var key = baseKey.OpenSubKey(path);
            if (key is null) return result;
            foreach (var name in key.GetValueNames())
                result[name] = key.GetValue(name)?.ToString() ?? string.Empty;
        }
        catch {  }
        return result;
    }

    private static string KeyId((RegistryHive Hive, string Path) key) => $"{key.Hive}\\{key.Path}";

    public void Dispose()
    {
        _enabled = false;
        _timer?.Dispose();
    }
}
