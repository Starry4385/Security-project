using System.Net;
using System.Runtime.InteropServices;
using StarShield.Core.Model;

namespace StarShield.Core.Collectors;







public sealed class NetworkCollector : IDisposable
{
    private readonly EventBus _bus;
    private System.Threading.Timer? _timer;
    private HashSet<string> _known = [];
    private bool _enabled;

    public NetworkCollector(EventBus bus) => _bus = bus;

    public void Start()
    {
        if (_enabled) return;
        _enabled = true;
        _known = GetTcpTable().Select(Key).ToHashSet();
        _timer ??= new System.Threading.Timer(_ => PollOnce(), null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        _timer.Change(TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(3));
    }

    public List<TcpConnectionInfo> Snapshot() => GetTcpTable();

    private void PollOnce()
    {
        if (!_enabled) return;
        try
        {
            var connections = GetTcpTable();
            var currentKeys = connections.Select(Key).ToHashSet();
            foreach (var c in connections)
            {
                var key = Key(c);
                if (_known.Contains(key)) continue;
                _bus.Publish(new TelemetryEvent
                {
                    Category = "Network",
                    EventType = "TcpConnection",
                    Source = c.ProcessName,
                    Target = $"{c.RemoteAddress}:{c.RemotePort}",
                    ProcessId = c.ProcessId
                });
            }
            _known = currentKeys;
        }
        catch { }
    }

    public void SetEnabled(bool enabled)
    {
        if (enabled) { Start(); return; }
        _enabled = false;
        _timer?.Change(Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        _known.Clear();
    }

    private static string Key(TcpConnectionInfo c) => $"{c.ProcessId}:{c.RemoteAddress}:{c.RemotePort}";

    private static List<TcpConnectionInfo> GetTcpTable()
    {
        var results = new List<TcpConnectionInfo>();
        var size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        var buffer = Marshal.AllocHGlobal(size);
        try
        {
            var ret = GetExtendedTcpTable(buffer, ref size, false, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (ret != 0) return results;

            var numEntries = Marshal.ReadInt32(buffer);
            var rowPtr = IntPtr.Add(buffer, 4);
            var rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();
            for (var i = 0; i < numEntries; i++)
            {
                var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(IntPtr.Add(rowPtr, i * rowSize));
                if (row.State != 5 ) continue;
                string processName;
                try { processName = System.Diagnostics.Process.GetProcessById((int)row.OwningPid).ProcessName; }
                catch { processName = "unknown"; }
                results.Add(new TcpConnectionInfo(
                    (int)row.OwningPid, processName,
                    new IPAddress(BitConverter.GetBytes(row.LocalAddr)).ToString(), ntohs((ushort)row.LocalPort),
                    new IPAddress(BitConverter.GetBytes(row.RemoteAddr)).ToString(), ntohs((ushort)row.RemotePort)));
            }
        }
        finally { Marshal.FreeHGlobal(buffer); }
        return results;
    }

    private static ushort ntohs(ushort port) => (ushort)IPAddress.NetworkToHostOrder((short)port);

    private const int AF_INET = 2;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr tcpTable, ref int size, bool sort, int ipVersion, int tableClass, uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    public void Dispose()
    {
        _enabled = false;
        _timer?.Dispose();
    }
}

public sealed record TcpConnectionInfo(int ProcessId, string ProcessName, string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort);
