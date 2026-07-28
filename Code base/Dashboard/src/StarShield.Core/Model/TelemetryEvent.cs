namespace StarShield.Core.Model;


public sealed class TelemetryEvent
{
    public DateTime TimestampUtc { get; init; } = DateTime.UtcNow;
    public required string Category { get; init; }
    public required string EventType { get; init; }
    public string? Source { get; init; }
    public string? Target { get; init; }
    public int? ProcessId { get; init; }
    public int? ParentProcessId { get; init; }
    public string? CommandLine { get; init; }
    public string? Sha256 { get; init; }
    public int RiskScore { get; set; }
    public string Verdict { get; set; } = "Allow";
    public string? MatchedRules { get; set; }
    public string? RawJson { get; init; }


    public bool FromSimulation { get; init; }
}
