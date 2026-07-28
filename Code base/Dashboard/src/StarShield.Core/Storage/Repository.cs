using Microsoft.Data.Sqlite;
using StarShield.Core.Model;
using StarShield.Core.Scanning;

namespace StarShield.Core.Storage;


public sealed class Repository(Db db)
{
    public long StartScan(string scanType, string? targetPath, DateTime startedUtc)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO Scans (StartedUtc, ScanType, TargetPath, Verdict)
            VALUES ($started, $type, $target, 'Running');
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$started", startedUtc.ToString("o"));
        cmd.Parameters.AddWithValue("$type", scanType);
        cmd.Parameters.AddWithValue("$target", (object?)targetPath ?? DBNull.Value);
        return (long)cmd.ExecuteScalar()!;
    }

    public void CompleteScan(long scanId, string verdict, long filesScanned, int threatsFound,
        DateTime finishedUtc, string? diagnostic)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            UPDATE Scans SET FinishedUtc=$finished, Verdict=$verdict, FilesScanned=$files,
                ThreatsFound=$threats, Diagnostic=$diagnostic WHERE Id=$id
            """;
        cmd.Parameters.AddWithValue("$finished", finishedUtc.ToString("o"));
        cmd.Parameters.AddWithValue("$verdict", verdict);
        cmd.Parameters.AddWithValue("$files", filesScanned);
        cmd.Parameters.AddWithValue("$threats", threatsFound);
        cmd.Parameters.AddWithValue("$diagnostic", (object?)diagnostic ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$id", scanId);
        cmd.ExecuteNonQuery();
    }

    public void InsertScanFinding(long scanId, ScanFinding finding)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO ScanFindings (ScanId, FilePath, Provider, ThreatName, Verdict, Detail)
            VALUES ($scan, $path, $provider, $name, $verdict, $detail)
            """;
        cmd.Parameters.AddWithValue("$scan", scanId);
        cmd.Parameters.AddWithValue("$path", finding.FilePath);
        cmd.Parameters.AddWithValue("$provider", finding.Provider);
        cmd.Parameters.AddWithValue("$name", finding.ThreatName);
        cmd.Parameters.AddWithValue("$verdict", finding.Verdict.ToString());
        cmd.Parameters.AddWithValue("$detail", finding.Detail);
        cmd.ExecuteNonQuery();
    }

    public ScanSummaryRow? LastScan()
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT Id, StartedUtc, FinishedUtc, ScanType, Verdict, FilesScanned, ThreatsFound, Diagnostic
            FROM Scans ORDER BY Id DESC LIMIT 1
            """;
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return null;
        return new ScanSummaryRow(reader.GetInt64(0), DateTime.Parse(reader.GetString(1)).ToUniversalTime(),
            reader.IsDBNull(2) ? null : DateTime.Parse(reader.GetString(2)).ToUniversalTime(),
            reader.GetString(3), reader.GetString(4), reader.GetInt64(5), reader.GetInt32(6),
            reader.IsDBNull(7) ? null : reader.GetString(7));
    }

    public long InsertEvent(TelemetryEvent e)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO Events (TimestampUtc, Category, EventType, Source, Target, ProcessId, ParentProcessId,
                                 CommandLine, Sha256, RiskScore, Verdict, MatchedRules, RawJson)
            VALUES ($ts, $cat, $type, $src, $tgt, $pid, $ppid, $cmd, $sha, $risk, $verdict, $rules, $raw);
            SELECT last_insert_rowid();
            """;
        cmd.Parameters.AddWithValue("$ts", e.TimestampUtc.ToString("o"));
        cmd.Parameters.AddWithValue("$cat", e.Category);
        cmd.Parameters.AddWithValue("$type", e.EventType);
        cmd.Parameters.AddWithValue("$src", (object?)e.Source ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$tgt", (object?)e.Target ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$pid", (object?)e.ProcessId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$ppid", (object?)e.ParentProcessId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$cmd", (object?)e.CommandLine ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$sha", (object?)e.Sha256 ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$risk", e.RiskScore);
        cmd.Parameters.AddWithValue("$verdict", e.Verdict);
        cmd.Parameters.AddWithValue("$rules", (object?)e.MatchedRules ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$raw", (object?)e.RawJson ?? DBNull.Value);
        var id = (long)cmd.ExecuteScalar()!;
        return id;
    }

    public void InsertAlert(long? eventId, string severity, int riskScore, string title, string description, string? matchedRules)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO Alerts (TimestampUtc, EventId, Severity, RiskScore, Title, Description, MatchedRules)
            VALUES ($ts, $eid, $sev, $risk, $title, $desc, $rules);
            """;
        cmd.Parameters.AddWithValue("$ts", DateTime.UtcNow.ToString("o"));
        cmd.Parameters.AddWithValue("$eid", (object?)eventId ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$sev", severity);
        cmd.Parameters.AddWithValue("$risk", riskScore);
        cmd.Parameters.AddWithValue("$title", title);
        cmd.Parameters.AddWithValue("$desc", description);
        cmd.Parameters.AddWithValue("$rules", (object?)matchedRules ?? DBNull.Value);
        cmd.ExecuteNonQuery();
    }

    public List<TelemetryEvent> RecentEvents(int limit = 50, string? category = null)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = category is null
            ? "SELECT TimestampUtc, Category, EventType, Source, Target, ProcessId, ParentProcessId, CommandLine, Sha256, RiskScore, Verdict, MatchedRules FROM Events ORDER BY Id DESC LIMIT $lim"
            : "SELECT TimestampUtc, Category, EventType, Source, Target, ProcessId, ParentProcessId, CommandLine, Sha256, RiskScore, Verdict, MatchedRules FROM Events WHERE Category = $cat ORDER BY Id DESC LIMIT $lim";
        cmd.Parameters.AddWithValue("$lim", limit);
        if (category is not null) cmd.Parameters.AddWithValue("$cat", category);
        using var reader = cmd.ExecuteReader();
        var results = new List<TelemetryEvent>();
        while (reader.Read())
        {
            results.Add(new TelemetryEvent
            {
                TimestampUtc = DateTime.Parse(reader.GetString(0)).ToUniversalTime(),
                Category = reader.GetString(1),
                EventType = reader.GetString(2),
                Source = reader.IsDBNull(3) ? null : reader.GetString(3),
                Target = reader.IsDBNull(4) ? null : reader.GetString(4),
                ProcessId = reader.IsDBNull(5) ? null : reader.GetInt32(5),
                ParentProcessId = reader.IsDBNull(6) ? null : reader.GetInt32(6),
                CommandLine = reader.IsDBNull(7) ? null : reader.GetString(7),
                Sha256 = reader.IsDBNull(8) ? null : reader.GetString(8),
                RiskScore = reader.GetInt32(9),
                Verdict = reader.GetString(10),
                MatchedRules = reader.IsDBNull(11) ? null : reader.GetString(11),
            });
        }
        return results;
    }

    public (long events, long alerts, long processesToday, long filesScanned) DashboardCounts()
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT (SELECT COUNT(*) FROM Events), (SELECT COUNT(*) FROM Alerts WHERE TimestampUtc > $today)," +
                           " (SELECT COUNT(DISTINCT ProcessId) FROM Events WHERE Category='Process')," +
                           " (SELECT COUNT(*) FROM Events WHERE Category='File')";
        cmd.Parameters.AddWithValue("$today", DateTime.UtcNow.Date.ToString("o"));
        using var reader = cmd.ExecuteReader();
        if (reader.Read())
            return (reader.GetInt64(0), reader.GetInt64(1), reader.GetInt64(2), reader.GetInt64(3));
        return (0, 0, 0, 0);
    }

    public void UpsertIoc(string indicator, string type, string source, int confidence)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        var now = DateTime.UtcNow.ToString("o");
        cmd.CommandText = """
            INSERT INTO IOCCache (Indicator, Type, Source, Confidence, FirstSeenUtc, LastSeenUtc)
            VALUES ($ind, $type, $src, $conf, $now, $now)
            ON CONFLICT(Indicator, Type, Source) DO UPDATE SET LastSeenUtc = $now, Confidence = $conf;
            """;
        cmd.Parameters.AddWithValue("$ind", indicator);
        cmd.Parameters.AddWithValue("$type", type);
        cmd.Parameters.AddWithValue("$src", source);
        cmd.Parameters.AddWithValue("$conf", confidence);
        cmd.Parameters.AddWithValue("$now", now);
        cmd.ExecuteNonQuery();
    }

    public IocLookupResult? LookupIoc(string indicator)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Type, Source, Confidence, LastSeenUtc FROM IOCCache WHERE Indicator = $ind COLLATE NOCASE ORDER BY Confidence DESC LIMIT 1";
        cmd.Parameters.AddWithValue("$ind", indicator);
        using var reader = cmd.ExecuteReader();
        if (!reader.Read()) return null;
        return new IocLookupResult(indicator, reader.GetString(0), reader.GetString(1), reader.GetInt32(2), reader.GetString(3));
    }

    public List<IocLookupResult> AllIocsOfType(string type)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Indicator, Source, Confidence, LastSeenUtc FROM IOCCache WHERE Type = $type";
        cmd.Parameters.AddWithValue("$type", type);
        using var reader = cmd.ExecuteReader();
        var results = new List<IocLookupResult>();
        while (reader.Read())
            results.Add(new IocLookupResult(reader.GetString(0), type, reader.GetString(1), reader.GetInt32(2), reader.GetString(3)));
        return results;
    }

    public long IocCount()
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM IOCCache";
        return (long)cmd.ExecuteScalar()!;
    }

    public (long ips, long domains, long hashes, long urls, uint feeds, DateTime? lastUpdate) IocBreakdown()
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT " +
            "(SELECT COUNT(*) FROM IOCCache WHERE Type='IP')," +
            "(SELECT COUNT(*) FROM IOCCache WHERE Type='Domain')," +
            "(SELECT COUNT(*) FROM IOCCache WHERE Type='Hash')," +
            "(SELECT COUNT(*) FROM IOCCache WHERE Type='URL')," +
            "(SELECT COUNT(DISTINCT Source) FROM IOCCache)," +
            "(SELECT MAX(LastSeenUtc) FROM IOCCache)";
        using var reader = cmd.ExecuteReader();
        if (reader.Read())
        {
            DateTime? last = reader.IsDBNull(5) ? null : DateTime.Parse(reader.GetString(5)).ToUniversalTime();
            return (reader.GetInt64(0), reader.GetInt64(1), reader.GetInt64(2), reader.GetInt64(3), (uint)reader.GetInt64(4), last);
        }
        return (0, 0, 0, 0, 0, null);
    }

    public void InsertSimulationRun(string scenario, string result, int detections, int blocked, string status)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO SimulationRuns (TimestampUtc, Scenario, Result, Detections, Blocked, Status)
            VALUES ($ts, $sc, $res, $det, $blk, $status);
            """;
        cmd.Parameters.AddWithValue("$ts", DateTime.UtcNow.ToString("o"));
        cmd.Parameters.AddWithValue("$sc", scenario);
        cmd.Parameters.AddWithValue("$res", result);
        cmd.Parameters.AddWithValue("$det", detections);
        cmd.Parameters.AddWithValue("$blk", blocked);
        cmd.Parameters.AddWithValue("$status", status);
        cmd.ExecuteNonQuery();
    }

    public List<SimulationRunRow> RecentSimulationRuns(int limit = 10)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT TimestampUtc, Scenario, Result, Detections, Blocked, Status FROM SimulationRuns ORDER BY Id DESC LIMIT $lim";
        cmd.Parameters.AddWithValue("$lim", limit);
        using var reader = cmd.ExecuteReader();
        var rows = new List<SimulationRunRow>();
        while (reader.Read())
            rows.Add(new SimulationRunRow(
                DateTime.Parse(reader.GetString(0)).ToUniversalTime().ToLocalTime(),
                reader.GetString(1), reader.GetString(2), reader.GetInt32(3), reader.GetInt32(4), reader.GetString(5)));
        return rows;
    }

    public void SetConfig(string key, string value)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO Config(Key, Value) VALUES ($k, $v) ON CONFLICT(Key) DO UPDATE SET Value = $v";
        cmd.Parameters.AddWithValue("$k", key);
        cmd.Parameters.AddWithValue("$v", value);
        cmd.ExecuteNonQuery();
    }

    public string? GetConfig(string key)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT Value FROM Config WHERE Key = $k";
        cmd.Parameters.AddWithValue("$k", key);
        var result = cmd.ExecuteScalar();
        return result as string;
    }

    public void UpsertYaraRule(string name, string author, string severity, string mitreId, string description)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO YaraRules (Name, Author, Severity, MitreId, Description, Enabled)
            VALUES ($n, $a, $sev, $m, $d, 1)
            ON CONFLICT(Name) DO UPDATE SET Author=$a, Severity=$sev, MitreId=$m, Description=$d;
            """;
        cmd.Parameters.AddWithValue("$n", name);
        cmd.Parameters.AddWithValue("$a", author);
        cmd.Parameters.AddWithValue("$sev", severity);
        cmd.Parameters.AddWithValue("$m", mitreId);
        cmd.Parameters.AddWithValue("$d", description);
        cmd.ExecuteNonQuery();
    }

    public void InsertRuleMatch(string ruleName, string filePath, long fileSize, string source, string severity)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            INSERT INTO RuleMatches (TimestampUtc, RuleName, FilePath, FileSize, Source, Severity)
            VALUES ($ts, $rn, $fp, $fs, $src, $sev);
            """;
        cmd.Parameters.AddWithValue("$ts", DateTime.UtcNow.ToString("o"));
        cmd.Parameters.AddWithValue("$rn", ruleName);
        cmd.Parameters.AddWithValue("$fp", filePath);
        cmd.Parameters.AddWithValue("$fs", fileSize);
        cmd.Parameters.AddWithValue("$src", source);
        cmd.Parameters.AddWithValue("$sev", severity);
        cmd.ExecuteNonQuery();
    }

    public List<RuleMatchRow> RecentRuleMatches(int limit = 20)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT TimestampUtc, RuleName, FilePath, FileSize, Source, Severity FROM RuleMatches ORDER BY Id DESC LIMIT $lim";
        cmd.Parameters.AddWithValue("$lim", limit);
        using var reader = cmd.ExecuteReader();
        var rows = new List<RuleMatchRow>();
        while (reader.Read())
            rows.Add(new RuleMatchRow(
                DateTime.Parse(reader.GetString(0)).ToUniversalTime().ToLocalTime(),
                reader.GetString(1), reader.GetString(2), reader.GetInt64(3), reader.GetString(4), reader.GetString(5)));
        return rows;
    }

    public void Audit(string actor, string action, string detail)
    {
        using var conn = db.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "INSERT INTO AuditLog (TimestampUtc, Actor, Action, Detail) VALUES ($ts, $a, $act, $d)";
        cmd.Parameters.AddWithValue("$ts", DateTime.UtcNow.ToString("o"));
        cmd.Parameters.AddWithValue("$a", actor);
        cmd.Parameters.AddWithValue("$act", action);
        cmd.Parameters.AddWithValue("$d", detail);
        cmd.ExecuteNonQuery();
    }
}

public sealed record IocLookupResult(string Indicator, string Type, string Source, int Confidence, string LastSeenUtc);
public sealed record SimulationRunRow(DateTime When, string Scenario, string Result, int Detections, int Blocked, string Status);
public sealed record RuleMatchRow(DateTime When, string RuleName, string FilePath, long FileSize, string Source, string Severity);
public sealed record ScanSummaryRow(long Id, DateTime StartedUtc, DateTime? FinishedUtc, string ScanType,
    string Verdict, long FilesScanned, int ThreatsFound, string? Diagnostic);
