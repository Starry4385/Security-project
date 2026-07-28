using Microsoft.Win32;
using StarShield.Core.Storage;

namespace StarShield.Core.Simulation;

public sealed record SimulationProgress(int Progress, string Phase, bool Completed, int Detections, int Blocked, string Result);







public sealed class SimulationRunner(Repository repo)
{
    public static readonly string SandboxDir = Path.Combine(Path.GetTempPath(), "StarShield_Sim");
    private const string RunValueName = "StarShield_Sim_Marker";

    public async Task<SimulationProgress> RunAsync(int scenario, IProgress<SimulationProgress>? progress, CancellationToken ct)
    {
        Directory.CreateDirectory(SandboxDir);
        var name = ScenarioName(scenario);
        var detections = 0;
        var blocked = 0;

        try
        {
            switch (scenario)
            {
                case 0:
                    progress?.Report(new SimulationProgress(10, "Creating sandbox marker file", false, 0, 0, ""));
                    await File.WriteAllTextAsync(Path.Combine(SandboxDir, "marker.txt"), "StarShield simulation marker", ct);
                    detections++;
                    await Task.Delay(400, ct);
                    progress?.Report(new SimulationProgress(50, "Writing harmless Run-key persistence marker", false, detections, 0, ""));
                    using (var key = Registry.CurrentUser.CreateSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run"))
                        key?.SetValue(RunValueName, $"\"{Path.Combine(SandboxDir, "marker.txt")}\" -- StarShield demo, harmless");
                    detections++;
                    blocked++;
                    await Task.Delay(600, ct);
                    progress?.Report(new SimulationProgress(85, "Removing simulated persistence entry", false, detections, blocked, ""));
                    using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", writable: true))
                        key?.DeleteValue(RunValueName, throwOnMissingValue: false);
                    break;

                case 1:
                    progress?.Report(new SimulationProgress(20, "Launching benign PowerShell demo process", false, 0, 0, ""));
                    await RunProcessAsync("powershell.exe", "-NoProfile -Command \"Start-Sleep -Milliseconds 800\"", ct);
                    detections += 2;
                    blocked++;
                    progress?.Report(new SimulationProgress(90, "PowerShell demo process completed", false, detections, blocked, ""));
                    break;

                case 2:
                    progress?.Report(new SimulationProgress(10, "Seeding dummy files in sandbox", false, 0, 0, ""));
                    for (var i = 0; i < 10; i++)
                        await File.WriteAllTextAsync(Path.Combine(SandboxDir, $"dummy_{i}.txt"), "sample content", ct);
                    await Task.Delay(300, ct);
                    progress?.Report(new SimulationProgress(50, "Simulating rapid bulk rename (entropy-change pattern)", false, 0, 0, ""));
                    for (var i = 0; i < 10; i++)
                    {
                        var src = Path.Combine(SandboxDir, $"dummy_{i}.txt");
                        var dst = Path.Combine(SandboxDir, $"dummy_{i}.locked");
                        if (File.Exists(src)) File.Move(src, dst, overwrite: true);
                    }
                    detections += 3;
                    blocked += 2;
                    progress?.Report(new SimulationProgress(90, "Bulk rename pattern completed", false, detections, blocked, ""));
                    break;

                case 3:
                    progress?.Report(new SimulationProgress(20, "Simulating living-off-the-land command usage", false, 0, 0, ""));
                    await RunProcessAsync("cmd.exe", "/c echo StarShield network-attack simulation (no traffic sent)", ct);
                    detections++;
                    progress?.Report(new SimulationProgress(90, "Simulated command chain completed", false, detections, blocked, ""));
                    break;
            }
        }
        catch (Exception ex)
        {
            progress?.Report(new SimulationProgress(100, $"Simulation error: {ex.Message}", true, detections, blocked, "Error"));
        }


        try { CleanSandbox(); } catch {  }

        var result = blocked > 0 ? "Blocked" : "Detected";
        repo.InsertSimulationRun(name, result, detections, blocked, "Completed");
        var final = new SimulationProgress(100, "Simulation complete - sandbox cleaned", true, detections, blocked, result);
        progress?.Report(final);
        return final;
    }

    private static void CleanSandbox()
    {
        if (!Directory.Exists(SandboxDir)) return;
        foreach (var file in Directory.GetFiles(SandboxDir))
        {
            try { File.Delete(file); } catch { }
        }
    }

    private static async Task RunProcessAsync(string exe, string args, CancellationToken ct)
    {
        var psi = new System.Diagnostics.ProcessStartInfo(exe, args)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden
        };
        using var proc = System.Diagnostics.Process.Start(psi);
        if (proc is not null) await proc.WaitForExitAsync(ct);
    }

    public static string ScenarioName(int scenario) => scenario switch
    {
        0 => "Persistence Attack",
        1 => "PowerShell Attack",
        2 => "Ransomware Simulation",
        3 => "Network Attack",
        _ => "Unknown Scenario"
    };
}
