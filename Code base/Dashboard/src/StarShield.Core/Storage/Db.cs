using Microsoft.Data.Sqlite;

namespace StarShield.Core.Storage;







public sealed class Db
{
    public string DbPath { get; }
    private readonly string _connectionString;

    public Db(string? path = null)
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "StarShield");
        Directory.CreateDirectory(dir);
        DbPath = path ?? Path.Combine(dir, "starshield.db");
        _connectionString = $"Data Source={DbPath};Cache=Shared";
        Initialize();
    }

    public SqliteConnection Open()
    {
        var conn = new SqliteConnection(_connectionString);
        conn.Open();
        using var pragma = conn.CreateCommand();
        pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;";
        pragma.ExecuteNonQuery();
        return conn;
    }

    private void Initialize()
    {
        using var conn = Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
        CREATE TABLE IF NOT EXISTS Events (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            TimestampUtc TEXT NOT NULL,
            Category TEXT NOT NULL,
            EventType TEXT NOT NULL,
            Source TEXT,
            Target TEXT,
            ProcessId INTEGER,
            ParentProcessId INTEGER,
            CommandLine TEXT,
            Sha256 TEXT,
            RiskScore INTEGER NOT NULL DEFAULT 0,
            Verdict TEXT NOT NULL DEFAULT 'Allow',
            MatchedRules TEXT,
            RawJson TEXT
        );
        CREATE INDEX IF NOT EXISTS IX_Events_Time ON Events(TimestampUtc);
        CREATE INDEX IF NOT EXISTS IX_Events_Category ON Events(Category);

        CREATE TABLE IF NOT EXISTS Alerts (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            TimestampUtc TEXT NOT NULL,
            EventId INTEGER,
            Severity TEXT NOT NULL,
            RiskScore INTEGER NOT NULL,
            Title TEXT NOT NULL,
            Description TEXT,
            MatchedRules TEXT,
            FOREIGN KEY(EventId) REFERENCES Events(Id)
        );
        CREATE INDEX IF NOT EXISTS IX_Alerts_Time ON Alerts(TimestampUtc);

        CREATE TABLE IF NOT EXISTS Incidents (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            TimestampUtc TEXT NOT NULL,
            Title TEXT NOT NULL,
            Severity TEXT NOT NULL,
            Status TEXT NOT NULL DEFAULT 'Open',
            Summary TEXT
        );

        CREATE TABLE IF NOT EXISTS IOCCache (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            Indicator TEXT NOT NULL,
            Type TEXT NOT NULL,
            Source TEXT NOT NULL,
            Confidence INTEGER NOT NULL DEFAULT 50,
            FirstSeenUtc TEXT NOT NULL,
            LastSeenUtc TEXT NOT NULL,
            UNIQUE(Indicator, Type, Source)
        );
        CREATE INDEX IF NOT EXISTS IX_IOC_Indicator ON IOCCache(Indicator);

        CREATE TABLE IF NOT EXISTS YaraRules (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            Name TEXT NOT NULL UNIQUE,
            Author TEXT,
            Severity TEXT NOT NULL DEFAULT 'Medium',
            MitreId TEXT,
            Description TEXT,
            Enabled INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS RuleMatches (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            TimestampUtc TEXT NOT NULL,
            RuleName TEXT NOT NULL,
            FilePath TEXT,
            FileSize INTEGER,
            Source TEXT,
            Severity TEXT
        );

        CREATE TABLE IF NOT EXISTS Scans (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            StartedUtc TEXT NOT NULL,
            FinishedUtc TEXT,
            ScanType TEXT NOT NULL,
            TargetPath TEXT,
            Verdict TEXT NOT NULL DEFAULT 'Running',
            FilesScanned INTEGER NOT NULL DEFAULT 0,
            ThreatsFound INTEGER NOT NULL DEFAULT 0,
            Diagnostic TEXT
        );
        CREATE INDEX IF NOT EXISTS IX_Scans_Started ON Scans(StartedUtc);

        CREATE TABLE IF NOT EXISTS ScanFindings (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            ScanId INTEGER NOT NULL,
            FilePath TEXT NOT NULL,
            Provider TEXT NOT NULL,
            ThreatName TEXT NOT NULL,
            Verdict TEXT NOT NULL,
            Detail TEXT,
            FOREIGN KEY(ScanId) REFERENCES Scans(Id)
        );
        CREATE INDEX IF NOT EXISTS IX_ScanFindings_Scan ON ScanFindings(ScanId);

        CREATE TABLE IF NOT EXISTS SimulationRuns (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            TimestampUtc TEXT NOT NULL,
            Scenario TEXT NOT NULL,
            Result TEXT NOT NULL,
            Detections INTEGER NOT NULL DEFAULT 0,
            Blocked INTEGER NOT NULL DEFAULT 0,
            Status TEXT NOT NULL DEFAULT 'Completed'
        );

        CREATE TABLE IF NOT EXISTS Config (
            Key TEXT PRIMARY KEY,
            Value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS AuditLog (
            Id INTEGER PRIMARY KEY AUTOINCREMENT,
            TimestampUtc TEXT NOT NULL,
            Actor TEXT NOT NULL,
            Action TEXT NOT NULL,
            Detail TEXT
        );
        """;
        cmd.ExecuteNonQuery();
    }
}
