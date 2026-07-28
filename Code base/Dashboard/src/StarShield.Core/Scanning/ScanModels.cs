namespace StarShield.Core.Scanning;

public enum ScanKind
{
    Quick,
    Full,
    Custom
}

public enum ScanEngineMode
{
    Local,
    WindowsDefender,
    Both
}

public enum ScanVerdict
{
    Clean,
    Suspicious,
    Malware,
    Error,
    Cancelled
}

public sealed record ScanRequest(ScanKind Kind, string? Path = null);

public sealed record ScanFinding(
    string FilePath,
    string Provider,
    string ThreatName,
    ScanVerdict Verdict,
    string Detail);

public sealed record ScanProgress(
    string Phase,
    string? CurrentPath,
    long FilesScanned,
    int ThreatsFound,
    int? Percent = null);

public sealed record ScanResult(
    long ScanId,
    ScanKind Kind,
    DateTime StartedUtc,
    DateTime FinishedUtc,
    ScanVerdict Verdict,
    long FilesScanned,
    IReadOnlyList<ScanFinding> Findings,
    IReadOnlyList<string> ProvidersUsed,
    IReadOnlyList<string> ProviderWarnings);
