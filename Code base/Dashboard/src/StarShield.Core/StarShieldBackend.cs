using StarShield.Core.Collectors;
using StarShield.Core.Detection;
using StarShield.Core.Model;
using StarShield.Core.Simulation;
using StarShield.Core.Scanning;
using StarShield.Core.Storage;
using StarShield.Core.ThreatIntel;
using StarShield.Core.Yara;

namespace StarShield.Core;






public sealed class StarShieldBackend : IDisposable
{
    public Db Db { get; }
    public Repository Repo { get; }
    public EventBus Bus { get; }
    public ConfigStore Config { get; }
    public DetectionEngine Detection { get; }
    public YaraLiteEngine Yara { get; }
    public CommunityYaraEngine CommunityYara { get; }
    public ThreatIntelService ThreatIntel { get; }
    public SimulationRunner Simulation { get; }
    public ScanService Scanner { get; }
    public SystemMetricsProvider Metrics { get; }

    private readonly ProcessCollector _processCollector;
    private readonly FileCollector _fileCollector;
    private readonly RegistryCollector _registryCollector;
    private readonly NetworkCollector _networkCollector;
    private readonly WindowsEventCollector _windowsEventCollector;
    private bool _monitoringActive = true;
    private readonly System.Net.Http.HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(30) };
    private readonly System.Threading.Timer _feedTimer;
    public DateTime StartedAtUtc { get; } = DateTime.UtcNow;

    public StarShieldBackend()
    {
        Db = new Db();
        Repo = new Repository(Db);
        Bus = new EventBus();
        Config = new ConfigStore(Repo);
        Detection = new DetectionEngine(Repo, Config);
        Yara = new YaraLiteEngine(Repo);
        CommunityYara = new CommunityYaraEngine();
        ThreatIntel = new ThreatIntelService(Repo, _http);
        Simulation = new SimulationRunner(Repo);
        Scanner = new ScanService(Repo, Yara, CommunityYara, Config);
        Metrics = new SystemMetricsProvider();

        _processCollector = new ProcessCollector(Bus);
        _fileCollector = new FileCollector(Bus);
        _registryCollector = new RegistryCollector(Bus);
        _networkCollector = new NetworkCollector(Bus);
        _windowsEventCollector = new WindowsEventCollector(Bus);

        Bus.EventPublished += OnEvent;


        _feedTimer = new System.Threading.Timer(_ => _ = ThreatIntel.RefreshAllAsync(), null,
            TimeSpan.FromSeconds(5), TimeSpan.FromMinutes(45));
    }

    public void Start()
    {
        ApplyMonitoringCategory("File");
        ApplyMonitoringCategory("Process");
        ApplyMonitoringCategory("Registry");
        ApplyMonitoringCategory("Network");
        foreach (var category in ExtendedMonitoringCategories)
            ApplyMonitoringCategory(category);
    }

    public static readonly string[] MonitoringCategories =
    [
        "File", "Process", "Registry", "Network", "Driver",
        "WMI", "PowerShell", "ScheduledTask", "Service", "Other"
    ];

    private static readonly string[] ExtendedMonitoringCategories =
        ["Driver", "WMI", "PowerShell", "ScheduledTask", "Service", "Other"];

    public bool IsMonitoringCategoryEnabled(string category) =>
        Config.IsMonitoringCategoryEnabled(category);

    public void SetMonitoringCategory(string category, bool enabled)
    {
        if (!MonitoringCategories.Contains(category, StringComparer.Ordinal))
            throw new ArgumentOutOfRangeException(nameof(category));
        Config.SetMonitoringCategory(category, enabled);
        ApplyMonitoringCategory(category);
    }

    public void SetMonitoringActive(bool active)
    {
        _monitoringActive = active;
        foreach (var category in MonitoringCategories)
            ApplyMonitoringCategory(category);
    }

    private void ApplyMonitoringCategory(string category)
    {
        var enabled = _monitoringActive && Config.IsMonitoringCategoryEnabled(category);
        switch (category)
        {
            case "File":
                if (enabled) _fileCollector.Start(); else _fileCollector.SetEnabled(false);
                break;
            case "Process":
                _processCollector.SetEnabled(enabled);
                break;
            case "Registry":
                _registryCollector.SetEnabled(enabled);
                break;
            case "Network":
                _networkCollector.SetEnabled(enabled);
                break;
            default:
                _windowsEventCollector.SetEnabled(category, enabled);
                break;
        }
    }

    public Task RefreshThreatIntelAsync() => ThreatIntel.RefreshAllAsync();

    public int NetworkSnapshotCount() => _networkCollector.Snapshot().Count;

    private void OnEvent(TelemetryEvent evt)
    {
        try
        {
            Detection.Evaluate(evt);
            Repo.InsertEvent(evt);
        }
        catch
        {

        }
    }

    public void Dispose()
    {
        _processCollector.Dispose();
        _fileCollector.Dispose();
        _registryCollector.Dispose();
        _networkCollector.Dispose();
        _windowsEventCollector.Dispose();
        _feedTimer.Dispose();
        CommunityYara.Dispose();
        _http.Dispose();
    }
}
