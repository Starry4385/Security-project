using StarShield.Core.Model;

namespace StarShield.Core.Collectors;






public sealed class FileCollector : IDisposable
{
    private readonly EventBus _bus;
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly Dictionary<string, Queue<DateTime>> _recentTouches = new();
    private readonly object _lock = new();
    private bool _started;

    public FileCollector(EventBus bus) => _bus = bus;

    public IReadOnlyList<string> WatchedDirectories { get; private set; } = [];

    public void Start(IEnumerable<string>? directories = null)
    {
        if (_started)
        {
            SetEnabled(true);
            return;
        }
        _started = true;
        var userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var dirs = (directories ?? new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            Path.Combine(userProfile, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Path.GetTempPath()
        }).Where(Directory.Exists).Distinct().ToList();

        WatchedDirectories = dirs;

        foreach (var dir in dirs)
        {
            try
            {
                var watcher = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = false,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime
                };
                watcher.Created += (_, e) => OnEvent(e.FullPath, "Created");
                watcher.Changed += (_, e) => OnEvent(e.FullPath, "Modified");
                watcher.Deleted += (_, e) => OnEvent(e.FullPath, "Deleted");
                watcher.Renamed += (_, e) => OnEvent(e.FullPath, "Renamed");
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            catch {  }
        }
    }

    private void OnEvent(string path, string type)
    {
        var isBulk = TrackBulkActivity(path);
        _bus.Publish(new TelemetryEvent
        {
            Category = "File",
            EventType = isBulk ? "MassModify" : type,
            Source = "FileSystemWatcher",
            Target = path
        });
    }

    public void SetEnabled(bool enabled)
    {
        if (!_started && enabled) { Start(); return; }
        foreach (var watcher in _watchers)
        {
            try { watcher.EnableRaisingEvents = enabled; } catch { }
        }
    }


    private bool TrackBulkActivity(string path)
    {
        var dir = Path.GetDirectoryName(path) ?? string.Empty;
        lock (_lock)
        {
            if (!_recentTouches.TryGetValue(dir, out var queue))
            {
                queue = new Queue<DateTime>();
                _recentTouches[dir] = queue;
            }
            var now = DateTime.UtcNow;
            queue.Enqueue(now);
            while (queue.Count > 0 && (now - queue.Peek()) > TimeSpan.FromSeconds(5))
                queue.Dequeue();
            return queue.Count >= 8;
        }
    }

    public void Dispose()
    {
        foreach (var w in _watchers) { w.EnableRaisingEvents = false; w.Dispose(); }
        _watchers.Clear();
        _started = false;
    }
}
