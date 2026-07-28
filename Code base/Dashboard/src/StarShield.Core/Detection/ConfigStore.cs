using System.Collections.Concurrent;
using StarShield.Core.Scanning;
using StarShield.Core.Storage;

namespace StarShield.Core.Detection;






public sealed class ConfigStore(Repository repo)
{
    private readonly ConcurrentDictionary<string, bool> _cache = new();

    public static readonly string[] AllFeatures =
    [
        "BehaviorMonitoring", "PredictiveAnalysis", "ExploitPrevention", "RansomwareProtection",
        "DeviceControl", "ApplicationControl", "WebProtection",

        "UnsignedExecution", "DownloadsExecution", "AppDataExecution", "OfficeSpawnsShell",
        "EncodedPowerShell", "LolbinUsage", "PersistenceMonitoring", "ThreatIntelEnrichment", "RansomwareHeuristic"
    ];

    public bool AdvancedDefenseEnabled
    {
        get => GetBool("AdvancedDefenseEnabled", true);
        set => SetBool("AdvancedDefenseEnabled", value);
    }

    public ScanEngineMode ScanEngine
    {
        get
        {
            var configured = repo.GetConfig("Scan.Engine");
            return Enum.TryParse<ScanEngineMode>(configured, ignoreCase: true, out var mode)
                ? mode
                : ScanEngineMode.Both;
        }
        set => repo.SetConfig("Scan.Engine", value.ToString());
    }

    public bool IsFeatureEnabled(string feature) => GetBool($"Feature.{feature}", true);

    public void SetFeature(string feature, bool enabled) => SetBool($"Feature.{feature}", enabled);

    public bool IsMonitoringCategoryEnabled(string category) =>
        GetBool($"Monitoring.Category.{category}", true);

    public void SetMonitoringCategory(string category, bool enabled) =>
        SetBool($"Monitoring.Category.{category}", enabled);

    private bool GetBool(string key, bool @default)
    {
        if (_cache.TryGetValue(key, out var cached)) return cached;
        var raw = repo.GetConfig(key);
        var value = raw is null ? @default : raw == "1";
        _cache[key] = value;
        return value;
    }

    private void SetBool(string key, bool value)
    {
        _cache[key] = value;
        repo.SetConfig(key, value ? "1" : "0");
    }
}
