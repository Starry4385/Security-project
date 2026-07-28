using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace StarShield.Core.Scanning;

internal sealed record ExternalScanOutcome(
    bool Available,
    bool Completed,
    string Provider,
    IReadOnlyList<ScanFinding> Findings,
    string? Warning = null);

internal static partial class ExternalAntivirus
{
    public static async Task<ExternalScanOutcome> ScanWithDefenderAsync(
        ScanRequest request,
        Action<TimeSpan>? heartbeat,
        CancellationToken cancellationToken)
    {
        var executable = FindDefender();
        if (executable is null)
            return new(false, false, "Microsoft Defender", [],
                "Microsoft Defender command-line scanner was not found.");

        var arguments = new List<string> { "-Scan", "-ScanType" };
        switch (request.Kind)
        {
            case ScanKind.Quick:
                arguments.Add("1");
                break;
            case ScanKind.Full:
                arguments.Add("2");
                break;
            case ScanKind.Custom:
                arguments.Add("3");
                arguments.Add("-File");
                arguments.Add(request.Path!);
                arguments.Add("-DisableRemediation");
                break;
        }

        var processResult = await RunProcessAsync(executable, arguments, cancellationToken, heartbeat);
        var findings = ParseDefenderOutput(processResult.Output, request.Path);
        var completed = processResult.ExitCode == 0 || findings.Count > 0;
        var warning = completed ? null : BuildDefenderWarning(processResult);
        return new(true, completed, "Microsoft Defender", findings, warning);
    }

    public static async Task<ExternalScanOutcome> ScanWithClamAvAsync(
        string filePath,
        CancellationToken cancellationToken)
    {
        var executable = FindClamScan();
        if (executable is null)
            return new(false, false, "ClamAV", [],
                "ClamAV is optional and clamscan.exe was not found. Set CLAMSCAN_PATH to enable it.");

        var processResult = await RunProcessAsync(
            executable,
            ["--no-summary", "--stdout", "--infected", filePath],
            cancellationToken);

        var findings = new List<ScanFinding>();
        foreach (var line in processResult.Output.Split(Environment.NewLine,
                     StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var match = ClamFoundRegex().Match(line);
            if (!match.Success) continue;
            findings.Add(new ScanFinding(filePath, "ClamAV", match.Groups["name"].Value,
                ScanVerdict.Malware, line));
        }


        var completed = processResult.ExitCode is 0 or 1;
        var warning = completed ? null :
            $"ClamAV exited with code {processResult.ExitCode}. {LastUsefulLine(processResult.Output)}";
        return new(true, completed, "ClamAV", findings, warning);
    }

    private static string? FindDefender()
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var platformRoot = Path.Combine(programData, "Microsoft", "Windows Defender", "Platform");
        try
        {
            var latest = Directory.Exists(platformRoot)
                ? Directory.EnumerateDirectories(platformRoot)
                    .OrderByDescending(Path.GetFileName, StringComparer.OrdinalIgnoreCase)
                    .Select(path => Path.Combine(path, "MpCmdRun.exe"))
                    .FirstOrDefault(File.Exists)
                : null;
            if (latest is not null) return latest;
        }
        catch
        {

        }

        var stable = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "Windows Defender",
            "MpCmdRun.exe");
        return File.Exists(stable) ? stable : null;
    }

    private static string? FindClamScan()
    {
        var configured = Environment.GetEnvironmentVariable("CLAMSCAN_PATH");
        if (!string.IsNullOrWhiteSpace(configured) && File.Exists(configured))
            return configured;

        var pathValue = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var directory in pathValue.Split(Path.PathSeparator,
                     StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            try
            {
                var candidate = Path.Combine(directory.Trim('"'), "clamscan.exe");
                if (File.Exists(candidate)) return candidate;
            }
            catch
            {

            }
        }

        var standard = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "ClamAV",
            "clamscan.exe");
        return File.Exists(standard) ? standard : null;
    }

    private static async Task<(int ExitCode, string Output)> RunProcessAsync(
        string executable,
        IEnumerable<string> arguments,
        CancellationToken cancellationToken,
        Action<TimeSpan>? heartbeat = null)
    {
        var startInfo = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };
        foreach (var argument in arguments)
            startInfo.ArgumentList.Add(argument);

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
            throw new InvalidOperationException($"Could not start {Path.GetFileName(executable)}.");

        var stdout = process.StandardOutput.ReadToEndAsync(cancellationToken);
        var stderr = process.StandardError.ReadToEndAsync(cancellationToken);
        var elapsed = Stopwatch.StartNew();
        try
        {
            var waitTask = process.WaitForExitAsync(cancellationToken);
            while (!waitTask.IsCompleted)
            {
                var tick = Task.Delay(TimeSpan.FromSeconds(1), cancellationToken);
                if (await Task.WhenAny(waitTask, tick) == waitTask)
                    break;
                heartbeat?.Invoke(elapsed.Elapsed);
            }
            await waitTask;
        }
        catch (OperationCanceledException)
        {
            try
            {
                if (!process.HasExited) process.Kill(entireProcessTree: true);
            }
            catch
            {

            }
            throw;
        }

        return (process.ExitCode, $"{await stdout}{Environment.NewLine}{await stderr}".Trim());
    }

    private static List<ScanFinding> ParseDefenderOutput(string output, string? requestedPath)
    {
        var findings = new List<ScanFinding>();
        foreach (var line in output.Split(Environment.NewLine,
                     StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!line.Contains("threat", StringComparison.OrdinalIgnoreCase) &&
                !line.Contains("infected", StringComparison.OrdinalIgnoreCase))
                continue;
            if (line.Contains("no threat", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("0 threat", StringComparison.OrdinalIgnoreCase))
                continue;

            findings.Add(new ScanFinding(requestedPath ?? "System scan", "Microsoft Defender",
                "Microsoft Defender detection", ScanVerdict.Malware, line));
        }
        return findings;
    }

    private static string LastUsefulLine(string output) =>
        output.Split(Environment.NewLine,
                StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .LastOrDefault() ?? "No diagnostic output was returned.";

    private static string BuildDefenderWarning((int ExitCode, string Output) result)
    {
        if (result.Output.Contains("Product/Feature disabled", StringComparison.OrdinalIgnoreCase))
        {
            return "Microsoft Defender Antivirus is disabled on this device. Open Windows Security → " +
                   "Virus & threat protection → Manage providers to enable Defender or confirm which antivirus is active.";
        }

        if (result.Output.Contains("another scan is already running", StringComparison.OrdinalIgnoreCase))
            return "Microsoft Defender could not start because another antivirus scan is already running.";

        if (result.Output.Contains("access is denied", StringComparison.OrdinalIgnoreCase))
            return "Microsoft Defender denied access. Run StarShield as administrator and try again.";

        return $"Microsoft Defender exited with code 0x{result.ExitCode:X8}. {LastUsefulLine(result.Output)}";
    }

    [GeneratedRegex(@"^(?<path>.+):\s+(?<name>.+)\s+FOUND$", RegexOptions.IgnoreCase)]
    private static partial Regex ClamFoundRegex();
}
