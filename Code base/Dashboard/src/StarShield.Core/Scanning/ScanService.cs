using System.Security.Cryptography;
using libyaraNET;
using StarShield.Core.Detection;
using StarShield.Core.Storage;
using StarShield.Core.Yara;

namespace StarShield.Core.Scanning;

/// <summary>
/// Coordinates installed antivirus engines with local YARA signatures and the IOC cache.
/// Files are never uploaded; threat-intelligence matching uses locally cached SHA-256 values.
/// </summary>
public sealed class ScanService(
    Repository repo,
    YaraLiteEngine yara,
    CommunityYaraEngine communityYara,
    ConfigStore config)
{
    private const int LocalInspectionLimitBytes = 32 * 1024 * 1024;
    private const long HashInspectionLimitBytes = 512L * 1024 * 1024;
    private const int MaximumRecordedFindings = 1000;
    // MpCmdRun does not expose Defender's live or final file count. Keep an
    // explicit sentinel so the UI does not misrepresent "unknown" as zero.
    private const long UnknownFileCount = -1;

    private static readonly HashSet<string> ScannableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".drv", ".efi",
        ".msi", ".msp", ".msix", ".appx", ".cab", ".jar", ".class",
        ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
        ".wsf", ".wsh", ".hta", ".sh", ".py", ".pl", ".php", ".asp", ".aspx", ".jsp",
        ".doc", ".docm", ".docx", ".dotm", ".xls", ".xlsm", ".xlsx", ".ppt", ".pptm",
        ".pptx", ".rtf", ".pdf", ".one", ".chm", ".lnk", ".url",
        ".zip", ".rar", ".7z", ".gz", ".bz2", ".xz", ".iso", ".img", ".vhd", ".vhdx"
    };

    public async Task<ScanResult> ScanAsync(
        ScanRequest request,
        IProgress<ScanProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        Validate(request);
        var started = DateTime.UtcNow;
        var scanId = repo.StartScan(request.Kind.ToString(), request.Path, started);
        var findings = new List<ScanFinding>();
        var providers = new List<string>();
        var warnings = new List<string>();
        long filesScanned = UnknownFileCount;

        try
        {
            var engineMode = config.ScanEngine;
            ExternalScanOutcome defender;
            if (engineMode == ScanEngineMode.Local)
            {
                defender = new ExternalScanOutcome(false, false, "Microsoft Defender", []);
            }
            else
            {
                progress?.Report(new ScanProgress(
                    "Preparing Microsoft Defender", DefenderTarget(request), 0, 0, null));
                progress?.Report(new ScanProgress(
                    "Connecting to Microsoft Defender", DefenderTarget(request), filesScanned, findings.Count, null));
                defender = await ExternalAntivirus.ScanWithDefenderAsync(
                    request,
                    elapsed => progress?.Report(new ScanProgress(
                    $"Microsoft Defender active — elapsed {FormatElapsed(elapsed)}",
                    DefenderTarget(request),
                    filesScanned,
                    findings.Count,
                    null)),
                    cancellationToken);
                AddOutcome(defender, findings, providers, warnings);
            }

            if (defender.Completed)
            {
                filesScanned = request.Kind == ScanKind.Custom ? 1 : UnknownFileCount;
            }
            else
            {
                if (engineMode == ScanEngineMode.WindowsDefender)
                {
                    warnings.Add("The selected Microsoft Defender engine did not complete the scan.");
                }
                else
                {
                    if (engineMode != ScanEngineMode.Local)
                        warnings.Add("Microsoft Defender did not complete; StarShield local detection was used as a fallback.");
                    if (engineMode == ScanEngineMode.Local)
                    {
                        progress?.Report(new ScanProgress(
                            "Starting StarShield local engine",
                            request.Path,
                            filesScanned,
                            findings.Count,
                            null));
                    }
                    else
                    {
                    progress?.Report(new ScanProgress(
                    "Microsoft Defender unavailable — starting local fallback",
                    request.Path,
                    filesScanned,
                    findings.Count,
                    null));
                    }

                    if (request.Kind == ScanKind.Custom)
                    {
                        await InspectCustomFileAsync(
                            request.Path!, findings, providers, warnings, cancellationToken);
                        filesScanned = 1;
                    }
                    else
                    {
                        filesScanned = await ScanLocalScopeAsync(
                            request.Kind, findings, providers, warnings, progress, cancellationToken);
                    }
                }
            }

            if (engineMode == ScanEngineMode.Both && defender.Completed)
            {
                progress?.Report(new ScanProgress(
                    "Microsoft Defender phase complete; starting StarShield local engine",
                    request.Path,
                    filesScanned,
                    findings.Count,
                    null));
                if (request.Kind == ScanKind.Custom)
                {
                    await InspectCustomFileAsync(
                        request.Path!, findings, providers, warnings, cancellationToken);
                    filesScanned = 1;
                }
                else
                {
                    filesScanned = await ScanLocalScopeAsync(
                        request.Kind, findings, providers, warnings, progress, cancellationToken);
                }
            }

            findings = Deduplicate(findings);
            var verdict = findings.Any(f => f.Verdict == ScanVerdict.Malware)
                ? ScanVerdict.Malware
                : findings.Any(f => f.Verdict == ScanVerdict.Suspicious)
                    ? ScanVerdict.Suspicious
                    : providers.Count == 0
                        ? ScanVerdict.Error
                        : ScanVerdict.Clean;

            foreach (var finding in findings.Take(MaximumRecordedFindings))
                repo.InsertScanFinding(scanId, finding);
            repo.CompleteScan(scanId, verdict.ToString(), filesScanned, findings.Count, DateTime.UtcNow,
                string.Join("; ", warnings));

            progress?.Report(new ScanProgress("Scan complete", request.Path, filesScanned, findings.Count, 100));
            return new ScanResult(scanId, request.Kind, started, DateTime.UtcNow, verdict, filesScanned,
                findings, providers.Distinct().ToArray(), warnings);
        }
        catch (OperationCanceledException)
        {
            repo.CompleteScan(scanId, ScanVerdict.Cancelled.ToString(), filesScanned, findings.Count,
                DateTime.UtcNow, "Cancelled by user.");
            throw;
        }
        catch (Exception ex)
        {
            repo.CompleteScan(scanId, ScanVerdict.Error.ToString(), filesScanned, findings.Count,
                DateTime.UtcNow, ex.Message);
            throw;
        }
    }

    private async Task<long> ScanLocalScopeAsync(
        ScanKind kind,
        List<ScanFinding> findings,
        List<string> providers,
        List<string> warnings,
        IProgress<ScanProgress>? progress,
        CancellationToken cancellationToken)
    {
        progress?.Report(new ScanProgress(
            "Loading community YARA rules", null, 0, findings.Count, null));

        var communityAvailable = communityYara.IsAvailable;
        if (communityAvailable)
            providers.Add($"Community YARA ({communityYara.RuleCount:N0} rules)");
        else if (communityYara.LoadError is not null)
            warnings.Add(communityYara.LoadError);

        providers.Add("StarShield YARA-lite");
        providers.Add("StarShield threat intelligence");

        using var amsi = new AmsiScanner();
        if (amsi.IsAvailable)
            providers.Add("Windows AMSI");
        else if (amsi.InitializationError is not null)
            warnings.Add($"Windows AMSI: {amsi.InitializationError}");

        long scanned = 0;
        long skipped = 0;
        foreach (var filePath in EnumerateScanFiles(kind, cancellationToken))
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                await InspectLocalFileAsync(
                    filePath, findings, communityAvailable, amsi, cancellationToken);
                scanned++;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or
                                       System.Security.SecurityException or YaraException)
            {
                skipped++;
                continue;
            }

            progress?.Report(new ScanProgress(
                $"Scanning files with local detection engines ({scanned:N0} completed)",
                filePath,
                scanned,
                findings.Count,
                null));
        }

        if (skipped > 0)
            warnings.Add($"{skipped:N0} file(s) could not be read and were skipped.");
        return scanned;
    }

    private async Task InspectCustomFileAsync(
        string filePath,
        List<ScanFinding> findings,
        List<string> providers,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        var communityAvailable = communityYara.IsAvailable;
        if (communityAvailable)
            providers.Add($"Community YARA ({communityYara.RuleCount:N0} rules)");
        else if (communityYara.LoadError is not null)
            warnings.Add(communityYara.LoadError);

        providers.Add("StarShield YARA-lite");
        providers.Add("StarShield threat intelligence");
        using var amsi = new AmsiScanner();
        if (amsi.IsAvailable)
            providers.Add("Windows AMSI");
        else if (amsi.InitializationError is not null)
            warnings.Add($"Windows AMSI: {amsi.InitializationError}");

        await InspectLocalFileAsync(filePath, findings, communityAvailable, amsi, cancellationToken);
    }

    private async Task InspectLocalFileAsync(
        string filePath,
        List<ScanFinding> findings,
        bool communityAvailable,
        AmsiScanner amsi,
        CancellationToken cancellationToken)
    {
        var info = new FileInfo(filePath);
        if (communityAvailable)
        {
            foreach (var match in communityYara.ScanFile(filePath))
            {
                AddFinding(findings, new ScanFinding(
                    filePath,
                    "Community YARA",
                    match.RuleName,
                    ScanVerdict.Suspicious,
                    match.Description));
            }
        }

        if (info.Length <= LocalInspectionLimitBytes)
        {
            var bytes = await File.ReadAllBytesAsync(filePath, cancellationToken);
            foreach (var rule in yara.ScanBytes(bytes, filePath))
            {
                AddFinding(findings, new ScanFinding(
                    filePath,
                    "StarShield YARA-lite",
                    rule.Name,
                    SeverityVerdict(rule.Severity),
                    rule.Description));
            }

            if (amsi.IsAvailable)
            {
                var finding = amsi.Scan(bytes, filePath);
                if (finding is not null) AddFinding(findings, finding);
            }
        }

        if (info.Length <= HashInspectionLimitBytes)
        {
            await using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read,
                1024 * 128, FileOptions.Asynchronous | FileOptions.SequentialScan);
            var hash = Convert.ToHexString(await SHA256.HashDataAsync(stream, cancellationToken));
            var ioc = repo.LookupIoc(hash);
            if (ioc is not null)
            {
                AddFinding(findings, new ScanFinding(
                    filePath,
                    $"Threat intelligence: {ioc.Source}",
                    "Known malicious SHA-256",
                    ScanVerdict.Malware,
                    $"The file hash matched the local {ioc.Source} cache (confidence {ioc.Confidence}%)."));
            }
        }
    }

    private static IEnumerable<string> EnumerateScanFiles(ScanKind kind, CancellationToken cancellationToken)
    {
        var roots = kind == ScanKind.Full ? FullScanRoots() : QuickScanRoots();
        var pending = new Stack<string>(roots.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase));
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        while (pending.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var directory = pending.Pop();
            if (!visited.Add(directory)) continue;

            string[] files;
            try { files = Directory.GetFiles(directory); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { continue; }

            foreach (var file in files)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (ScannableExtensions.Contains(Path.GetExtension(file)))
                    yield return file;
            }

            string[] directories;
            try { directories = Directory.GetDirectories(directory); }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { continue; }

            foreach (var child in directories)
            {
                try
                {
                    if ((File.GetAttributes(child) & FileAttributes.ReparsePoint) == 0)
                        pending.Push(child);
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
                {
                    // Skip inaccessible/reparse directories.
                }
            }
        }
    }

    private static IEnumerable<string> QuickScanRoots()
    {
        var user = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        yield return Path.Combine(user, "Downloads");
        yield return Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        yield return Path.GetTempPath();
        yield return Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32");
    }

    private static IEnumerable<string> FullScanRoots() =>
        DriveInfo.GetDrives()
            .Where(drive => drive.IsReady && drive.DriveType is DriveType.Fixed or DriveType.Removable)
            .Select(drive => drive.RootDirectory.FullName);

    private static void AddFinding(List<ScanFinding> findings, ScanFinding finding)
    {
        if (findings.Count < MaximumRecordedFindings)
            findings.Add(finding);
    }

    private static void AddOutcome(
        ExternalScanOutcome outcome,
        List<ScanFinding> findings,
        List<string> providers,
        List<string> warnings)
    {
        if (outcome.Available && outcome.Completed)
            providers.Add(outcome.Provider);
        foreach (var finding in outcome.Findings)
            AddFinding(findings, finding);
        if (outcome.Warning is not null)
            warnings.Add(outcome.Warning);
    }

    private static List<ScanFinding> Deduplicate(IEnumerable<ScanFinding> findings) =>
        findings.DistinctBy(f => (f.FilePath, f.Provider, f.ThreatName)).ToList();

    private static ScanVerdict SeverityVerdict(string severity) =>
        severity.Equals("High", StringComparison.OrdinalIgnoreCase)
            ? ScanVerdict.Malware
            : ScanVerdict.Suspicious;

    private static string FormatElapsed(TimeSpan elapsed) =>
        elapsed.TotalHours >= 1
            ? $"{(int)elapsed.TotalHours}:{elapsed.Minutes:00}:{elapsed.Seconds:00}"
            : $"{(int)elapsed.TotalMinutes}:{elapsed.Seconds:00}";

    private static string DefenderTarget(ScanRequest request) => request.Path ??
        (request.Kind == ScanKind.Full
            ? "Microsoft Defender full-system scan"
            : "Microsoft Defender critical-area scan");

    private static void Validate(ScanRequest request)
    {
        if (request.Kind != ScanKind.Custom) return;
        if (string.IsNullOrWhiteSpace(request.Path))
            throw new ArgumentException("A custom scan requires a file path.", nameof(request));
        if (!File.Exists(request.Path))
            throw new FileNotFoundException("The selected file no longer exists.", request.Path);
    }
}
