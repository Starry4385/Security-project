using System.Runtime.InteropServices;

namespace StarShield.Core.Scanning;


internal sealed class AmsiScanner : IDisposable
{
    private const int S_OK = 0;
    private const uint AmsiResultDetected = 32768;
    private IntPtr _context;

    public bool IsAvailable { get; }
    public string? InitializationError { get; }

    public AmsiScanner()
    {
        if (!OperatingSystem.IsWindows())
        {
            InitializationError = "AMSI is only available on Windows.";
            return;
        }

        try
        {
            var hr = AmsiInitialize("StarShield", out _context);
            IsAvailable = hr == S_OK && _context != IntPtr.Zero;
            if (!IsAvailable)
                InitializationError = $"AmsiInitialize failed (HRESULT 0x{hr:X8}).";
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException)
        {
            InitializationError = ex.Message;
        }
    }

    public ScanFinding? Scan(byte[] content, string contentName)
    {
        if (!IsAvailable || content.Length == 0)
            return null;

        var handle = GCHandle.Alloc(content, GCHandleType.Pinned);
        try
        {
            var hr = AmsiScanBuffer(
                _context,
                handle.AddrOfPinnedObject(),
                checked((uint)content.Length),
                contentName,
                IntPtr.Zero,
                out var result);

            if (hr != S_OK)
                throw new InvalidOperationException($"AmsiScanBuffer failed (HRESULT 0x{hr:X8}).");

            return result >= AmsiResultDetected
                ? new ScanFinding(contentName, "Windows AMSI", $"AMSI detection ({result})",
                    ScanVerdict.Malware, "The installed Windows antimalware provider classified this content as malware.")
                : null;
        }
        finally
        {
            handle.Free();
        }
    }

    public void Dispose()
    {
        if (_context == IntPtr.Zero) return;
        AmsiUninitialize(_context);
        _context = IntPtr.Zero;
    }

    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    private static extern int AmsiInitialize(string appName, out IntPtr amsiContext);

    [DllImport("amsi.dll", CharSet = CharSet.Unicode)]
    private static extern int AmsiScanBuffer(
        IntPtr amsiContext,
        IntPtr buffer,
        uint length,
        string contentName,
        IntPtr amsiSession,
        out uint result);

    [DllImport("amsi.dll")]
    private static extern void AmsiUninitialize(IntPtr amsiContext);
}
