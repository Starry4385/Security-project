using System.Net.NetworkInformation;
using System.Runtime.InteropServices;

namespace StarShield.Core;

public readonly record struct SystemMetricsSnapshot(
    double CpuPercent,
    double MemoryPercent,
    double DiskPercent,
    double NetworkUploadKbps,
    double NetworkDownloadKbps,
    ulong UptimeSeconds,
    uint ProcessCount,
    uint ConnectionCount);

/// <summary>Shares one cached Windows metrics sample across all UI modules.</summary>
public sealed class SystemMetricsProvider
{
    [StructLayout(LayoutKind.Sequential)]
    private struct NativeSnapshot
    {
        public double CpuPercent, MemoryPercent, DiskPercent;
        public double NetworkUploadKbps, NetworkDownloadKbps;
        public ulong UptimeSeconds;
        public uint ProcessCount, ConnectionCount;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Auto)]
    private struct MemoryStatus
    {
        public uint Length, MemoryLoad;
        public ulong TotalPhysical, AvailablePhysical, TotalPageFile, AvailablePageFile;
        public ulong TotalVirtual, AvailableVirtual, AvailableExtendedVirtual;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FileTime
    {
        public uint Low, High;
        public ulong Value => ((ulong)High << 32) | Low;
    }

    [DllImport("StarShield.Engine.dll", CallingConvention = CallingConvention.Cdecl)]
    private static extern int StarShield_GetDashboardSnapshot(out NativeSnapshot snapshot);
    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GlobalMemoryStatusEx(ref MemoryStatus status);
    [DllImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSystemTimes(out FileTime idle, out FileTime kernel, out FileTime user);

    private readonly object _lock = new();
    private SystemMetricsSnapshot _cached;
    private long _lastSampleTick;
    private bool _nativeAvailable = true;
    private ulong _previousIdle, _previousKernel, _previousUser;
    private long _previousSentBytes, _previousReceivedBytes, _previousNetworkTick;

    public SystemMetricsProvider()
    {
        if (GetSystemTimes(out var idle, out var kernel, out var user))
        {
            _previousIdle = idle.Value;
            _previousKernel = kernel.Value;
            _previousUser = user.Value;
        }
        (_previousSentBytes, _previousReceivedBytes) = ReadNetworkTotals();
        _previousNetworkTick = Environment.TickCount64;
    }

    public SystemMetricsSnapshot GetSnapshot()
    {
        lock (_lock)
        {
            var now = Environment.TickCount64;
            if (_lastSampleTick != 0 && now - _lastSampleTick < 750) return _cached;
            _cached = TryNative(out var native) ? native : CaptureWindowsFallback();
            _lastSampleTick = now;
            return _cached;
        }
    }

    private bool TryNative(out SystemMetricsSnapshot result)
    {
        result = default;
        if (!_nativeAvailable) return false;
        try
        {
            if (StarShield_GetDashboardSnapshot(out var value) != 0) return false;
            result = new SystemMetricsSnapshot(
                value.CpuPercent, value.MemoryPercent, value.DiskPercent,
                value.NetworkUploadKbps, value.NetworkDownloadKbps, value.UptimeSeconds,
                value.ProcessCount, value.ConnectionCount);
            return true;
        }
        catch (DllNotFoundException) { _nativeAvailable = false; }
        catch (EntryPointNotFoundException) { _nativeAvailable = false; }
        catch (BadImageFormatException) { _nativeAvailable = false; }
        return false;
    }

    private SystemMetricsSnapshot CaptureWindowsFallback()
    {
        var memory = new MemoryStatus { Length = (uint)Marshal.SizeOf<MemoryStatus>() };
        var memoryPercent = GlobalMemoryStatusEx(ref memory) ? memory.MemoryLoad : 0;
        var root = Path.GetPathRoot(Environment.SystemDirectory);
        var diskPercent = 0d;
        if (root is not null)
        {
            var drive = new DriveInfo(root);
            if (drive.TotalSize > 0)
                diskPercent = (drive.TotalSize - drive.AvailableFreeSpace) * 100d / drive.TotalSize;
        }
        var (uploadKbps, downloadKbps) = CaptureFallbackNetwork();
        uint connectionCount;
        try
        {
            connectionCount = (uint)IPGlobalProperties.GetIPGlobalProperties()
                .GetActiveTcpConnections().Length;
        }
        catch { connectionCount = 0; }

        return new SystemMetricsSnapshot(
            CaptureFallbackCpu(), memoryPercent, diskPercent, uploadKbps, downloadKbps,
            (ulong)Math.Max(0, Environment.TickCount64 / 1000),
            (uint)System.Diagnostics.Process.GetProcesses().Length, connectionCount);
    }

    private double CaptureFallbackCpu()
    {
        if (!GetSystemTimes(out var idle, out var kernel, out var user)) return 0;
        var idleDelta = idle.Value - _previousIdle;
        var totalDelta = kernel.Value - _previousKernel + user.Value - _previousUser;
        _previousIdle = idle.Value;
        _previousKernel = kernel.Value;
        _previousUser = user.Value;
        return totalDelta == 0 ? 0 :
            Math.Clamp((1d - idleDelta / (double)totalDelta) * 100d, 0, 100);
    }

    private (double UploadKbps, double DownloadKbps) CaptureFallbackNetwork()
    {
        var (sent, received) = ReadNetworkTotals();
        var now = Environment.TickCount64;
        var elapsed = now - _previousNetworkTick;
        var upload = elapsed <= 0 || sent < _previousSentBytes
            ? 0 : (sent - _previousSentBytes) * 1000d / elapsed / 1024d;
        var download = elapsed <= 0 || received < _previousReceivedBytes
            ? 0 : (received - _previousReceivedBytes) * 1000d / elapsed / 1024d;
        _previousSentBytes = sent;
        _previousReceivedBytes = received;
        _previousNetworkTick = now;
        return (upload, download);
    }

    private static (long Sent, long Received) ReadNetworkTotals()
    {
        long sent = 0, received = 0;
        foreach (var adapter in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (adapter.OperationalStatus != OperationalStatus.Up ||
                adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            try
            {
                var statistics = adapter.GetIPv4Statistics();
                sent += statistics.BytesSent;
                received += statistics.BytesReceived;
            }
            catch (NetworkInformationException) { }
        }
        return (sent, received);
    }
}
