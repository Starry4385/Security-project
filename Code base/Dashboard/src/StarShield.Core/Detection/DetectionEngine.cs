using System.Text.RegularExpressions;
using StarShield.Core.Model;
using StarShield.Core.Storage;

namespace StarShield.Core.Detection;






public sealed class DetectionEngine(Repository repo, ConfigStore config)
{
    private static readonly string[] LolBins =
        ["certutil.exe", "bitsadmin.exe", "mshta.exe", "regsvr32.exe", "wscript.exe", "cscript.exe", "rundll32.exe"];

    private static readonly string[] OfficeParents =
        ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe"];

    public int PromptThreshold { get; set; } = 40;
    public int BlockThreshold { get; set; } = 70;


    public void Evaluate(TelemetryEvent evt)
    {
        var score = 0;
        var matched = new List<string>();

        void Add(string feature, string rule, int points)
        {
            if (!config.IsFeatureEnabled(feature)) return;
            score += points;
            matched.Add(rule);
        }

        var target = evt.Target ?? string.Empty;
        var source = (evt.Source ?? string.Empty).ToLowerInvariant();
        var cmd = evt.CommandLine ?? string.Empty;

        if (evt.Category == "Process")
        {
            if (IsUnsignedLocation(target))
                Add("UnsignedExecution", "Unsigned/unknown-location executable", 15);

            if (target.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase))
                Add("DownloadsExecution", "Executable launched from Downloads", 10);

            if (target.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase))
                Add("AppDataExecution", "Executable created/run from AppData", 15);

            if (OfficeParents.Any(p => source.Contains(p)) && target.Contains("powershell", StringComparison.OrdinalIgnoreCase))
                Add("OfficeSpawnsShell", "Office application spawned PowerShell", 30);

            if (target.Contains("powershell", StringComparison.OrdinalIgnoreCase) && LooksBase64Encoded(cmd))
                Add("EncodedPowerShell", "Encoded/Base64 PowerShell command line", 25);

            if (LolBins.Any(b => target.EndsWith(b, StringComparison.OrdinalIgnoreCase)))
                Add("LolbinUsage", "Living-off-the-land binary usage", 20);
        }
        else if (evt.Category == "Registry")
        {
            if (evt.EventType is "RunKeyAdded" or "RunKeyModified")
                Add("PersistenceMonitoring", "New Run-key persistence entry", 25);
        }
        else if (evt.Category == "Network")
        {
            var indicator = target.Split(':')[0];
            var ioc = repo.LookupIoc(indicator);
            if (ioc is not null)
                Add("ThreatIntelEnrichment", $"Matched threat intel indicator ({ioc.Source})", 40);
        }
        else if (evt.Category == "File")
        {
            if (evt.EventType == "MassModify")
                Add("RansomwareHeuristic", "Rapid bulk file modification pattern", 35);
        }

        score = Math.Clamp(score, 0, 100);
        evt.RiskScore = score;
        evt.MatchedRules = matched.Count == 0 ? null : string.Join("; ", matched);
        evt.Verdict = score >= BlockThreshold ? "Block" : score >= PromptThreshold ? "Prompt" : "Allow";

        if (score >= PromptThreshold)
        {
            repo.InsertAlert(null, score >= BlockThreshold ? "High" : "Medium", score,
                $"{evt.EventType} - {evt.Source}", $"Matched rules: {evt.MatchedRules}", evt.MatchedRules);
        }
    }

    private static bool IsUnsignedLocation(string path) =>
        !string.IsNullOrEmpty(path) &&
        (path.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
         path.Contains(@"\AppData\Local\Temp", StringComparison.OrdinalIgnoreCase));

    private static bool LooksBase64Encoded(string commandLine) =>
        Regex.IsMatch(commandLine, @"-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", RegexOptions.IgnoreCase);
}
