using System.Diagnostics.Eventing.Reader;
using StarShield.Core.Model;

namespace StarShield.Core.Collectors;

/// <summary>
/// Subscribes to the Windows Event Log channels used by the extended monitoring
/// categories. Enabling a category creates the Windows subscription; disabling it
/// disposes that subscription so Windows stops delivering those records.
/// </summary>
public sealed class WindowsEventCollector(EventBus bus) : IDisposable
{
    private sealed record Subscription(string LogName, string Query);

    private static readonly IReadOnlyDictionary<string, Subscription[]> Subscriptions =
        new Dictionary<string, Subscription[]>(StringComparer.Ordinal)
        {
            ["Driver"] =
            [
                new("System", "*[System[(EventID=6 or EventID=219)]]")
            ],
            ["WMI"] =
            [
                new("Microsoft-Windows-WMI-Activity/Operational", "*[System[(Level <= 3)]]")
            ],
            ["PowerShell"] =
            [
                new("Microsoft-Windows-PowerShell/Operational",
                    "*[System[(EventID=4103 or EventID=4104 or EventID=4105 or EventID=4106)]]")
            ],
            ["ScheduledTask"] =
            [
                new("Microsoft-Windows-TaskScheduler/Operational",
                    "*[System[(EventID=106 or EventID=140 or EventID=141 or EventID=142 or EventID=200 or EventID=201)]]")
            ],
            ["Service"] =
            [
                new("System", "*[System[Provider[@Name='Service Control Manager'] and " +
                    "(EventID=7030 or EventID=7035 or EventID=7036 or EventID=7040 or EventID=7045)]]")
            ],
            ["Other"] =
            [
                new("System", "*[System[(Level=1 or Level=2 or Level=3)]]")
            ]
        };

    private readonly Dictionary<string, List<EventLogWatcher>> _watchers =
        new(StringComparer.Ordinal);
    private bool _disposed;

    public void SetEnabled(string category, bool enabled)
    {
        if (_disposed) return;
        Disable(category);
        if (!enabled || !Subscriptions.TryGetValue(category, out var subscriptions)) return;

        var created = new List<EventLogWatcher>();
        foreach (var subscription in subscriptions)
        {
            try
            {
                var query = new EventLogQuery(subscription.LogName, PathType.LogName, subscription.Query)
                {
                    ReverseDirection = false,
                    TolerateQueryErrors = true
                };
                var watcher = new EventLogWatcher(query);
                watcher.EventRecordWritten += (_, args) => Publish(category, args);
                watcher.Enabled = true;
                created.Add(watcher);
            }
            catch (EventLogException)
            {
                // A channel can be unavailable or disabled on a particular Windows edition.
            }
            catch (UnauthorizedAccessException)
            {
                // Some security channels require elevation; other categories remain active.
            }
        }
        if (created.Count > 0) _watchers[category] = created;
    }

    private void Publish(string category, EventRecordWrittenEventArgs args)
    {
        using var record = args.EventRecord;
        if (record is null || args.EventException is not null) return;

        string description;
        try { description = record.FormatDescription() ?? record.Id.ToString(); }
        catch (EventLogException) { description = $"Windows event {record.Id}"; }

        bus.Publish(new TelemetryEvent
        {
            TimestampUtc = record.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow,
            Category = category,
            EventType = CategoryEventType(category),
            Source = record.ProviderName ?? record.LogName ?? "Windows Event Log",
            Target = description,
            ProcessId = record.ProcessId
        });
    }

    private void Disable(string category)
    {
        if (!_watchers.Remove(category, out var watchers)) return;
        foreach (var watcher in watchers)
        {
            try { watcher.Enabled = false; } catch (EventLogException) { }
            watcher.Dispose();
        }
    }

    private static string CategoryEventType(string category) => category switch
    {
        "Driver" => "DriverLoad",
        "WMI" => "WmiActivity",
        "PowerShell" => "PowerShellActivity",
        "ScheduledTask" => "ScheduledTaskChange",
        "Service" => "ServiceModification",
        _ => "SystemEvent"
    };

    public void Dispose()
    {
        foreach (var category in _watchers.Keys.ToArray()) Disable(category);
        _disposed = true;
    }
}
