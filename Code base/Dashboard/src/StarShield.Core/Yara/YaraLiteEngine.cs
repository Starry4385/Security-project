using System.Buffers.Binary;
using System.Text;
using StarShield.Core.Storage;

namespace StarShield.Core.Yara;







public sealed record YaraLiteRule(string Name, string Author, string Severity, string MitreId, string Description,
    IReadOnlyList<string> AsciiStrings, IReadOnlyList<byte[]> HexStrings, bool RequireAll = false);

public sealed class YaraLiteEngine
{
    private readonly List<YaraLiteRule> _rules = [];
    private readonly Repository _repo;

    public YaraLiteEngine(Repository repo)
    {
        _repo = repo;
        LoadBuiltInRules();
        foreach (var rule in _rules)
            _repo.UpsertYaraRule(rule.Name, rule.Author, rule.Severity, rule.MitreId, rule.Description);
    }

    public IReadOnlyList<YaraLiteRule> Rules => _rules;

    public IReadOnlyList<YaraLiteRule> Scan(string filePath)
    {
        if (!File.Exists(filePath)) return [];
        byte[] bytes;
        try { bytes = File.ReadAllBytes(filePath); } catch { return []; }
        return ScanBytes(bytes, filePath);
    }

    public IReadOnlyList<YaraLiteRule> ScanBytes(byte[] bytes, string? sourceLabel = null)
    {
        var text = Encoding.Latin1.GetString(bytes);
        var hits = new List<YaraLiteRule>();
        foreach (var rule in _rules)
        {
            bool matched;
            if (rule.Name == "PE_MZ_With_Suspicious_Section")
            {
                // An incidental "MZ" byte pair can occur in any binary file. Validate the
                // DOS header, PE signature and COFF section table before treating section
                // names as executable packer evidence.
                matched = IsPackedPortableExecutable(bytes);
            }
            else
            {
                var asciiHits = rule.AsciiStrings.Count(s => text.Contains(s, StringComparison.OrdinalIgnoreCase));
                var hexHits = rule.HexStrings.Count(h => IndexOfBytes(bytes, h) >= 0);
                var totalMatches = asciiHits + hexHits;
                var totalNeedles = rule.AsciiStrings.Count + rule.HexStrings.Count;
                matched = totalNeedles > 0 &&
                          (rule.RequireAll ? totalMatches == totalNeedles : totalMatches > 0);
            }

            if (matched)
            {
                hits.Add(rule);
                if (sourceLabel is not null)
                    _repo.InsertRuleMatch(rule.Name, sourceLabel, bytes.LongLength, "Local scan", rule.Severity);
            }
        }
        return hits;
    }

    private static bool IsPackedPortableExecutable(ReadOnlySpan<byte> bytes)
    {
        const int DosPeOffsetLocation = 0x3C;
        const int CoffHeaderSize = 24; // PE signature (4) + COFF header (20)
        const int SectionHeaderSize = 40;

        if (bytes.Length < DosPeOffsetLocation + sizeof(int) ||
            bytes[0] != (byte)'M' || bytes[1] != (byte)'Z')
            return false;

        var peOffset = BinaryPrimitives.ReadInt32LittleEndian(bytes.Slice(DosPeOffsetLocation, sizeof(int)));
        if (peOffset < 0 || peOffset > bytes.Length - CoffHeaderSize ||
            bytes[peOffset] != (byte)'P' || bytes[peOffset + 1] != (byte)'E' ||
            bytes[peOffset + 2] != 0 || bytes[peOffset + 3] != 0)
            return false;

        var sectionCount = BinaryPrimitives.ReadUInt16LittleEndian(bytes.Slice(peOffset + 6, sizeof(ushort)));
        var optionalHeaderSize = BinaryPrimitives.ReadUInt16LittleEndian(bytes.Slice(peOffset + 20, sizeof(ushort)));
        if (sectionCount is 0 or > 96)
            return false;

        var sectionTableOffset = (long)peOffset + CoffHeaderSize + optionalHeaderSize;
        var sectionTableLength = (long)sectionCount * SectionHeaderSize;
        if (sectionTableOffset < 0 || sectionTableOffset + sectionTableLength > bytes.Length)
            return false;

        for (var index = 0; index < sectionCount; index++)
        {
            var nameBytes = bytes.Slice(checked((int)sectionTableOffset) + index * SectionHeaderSize, 8);
            var terminator = nameBytes.IndexOf((byte)0);
            if (terminator >= 0) nameBytes = nameBytes[..terminator];
            var name = Encoding.ASCII.GetString(nameBytes);

            if (name.StartsWith("UPX", StringComparison.OrdinalIgnoreCase) ||
                name.Equals(".packed", StringComparison.OrdinalIgnoreCase) ||
                name.Equals(".aspack", StringComparison.OrdinalIgnoreCase) ||
                name.Equals(".petite", StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    private static int IndexOfBytes(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0 || needle.Length > haystack.Length) return -1;
        for (var i = 0; i <= haystack.Length - needle.Length; i++)
        {
            var found = true;
            for (var j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j]) { found = false; break; }
            }
            if (found) return i;
        }
        return -1;
    }





    private void LoadBuiltInRules()
    {
        _rules.Add(new YaraLiteRule("EICAR_Test_File", "StarShield", "High", "N/A",
            "Detects the standard EICAR antivirus test string.",
            ["X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"], []));

        _rules.Add(new YaraLiteRule("Suspicious_PowerShell_Downloader", "StarShield", "High", "T1059.001",
            "Detects common PowerShell download-cradle strings.",
            ["Net.WebClient", "DownloadString", "IEX (New-Object", "-EncodedCommand", "Invoke-Expression"], []));

        _rules.Add(new YaraLiteRule("Possible_Credential_Dumper", "StarShield", "High", "T1003.001",
            "Detects string markers commonly associated with Mimikatz-style credential dumping.",
            ["sekurlsa::logonpasswords", "mimikatz", "lsadump::sam", "gentilkiwi"], []));

        _rules.Add(new YaraLiteRule("Webshell_Marker_Generic", "StarShield", "Medium", "T1505.003",
            "Detects generic webshell command-execution markers.",
            ["eval($_POST", "eval($_REQUEST", "cmd.exe /c", "System.Diagnostics.Process.Start", "Runtime.getRuntime().exec"], []));

        _rules.Add(new YaraLiteRule("Malicious_Office_Macro", "StarShield", "Medium", "T1204.002",
            "Detects auto-executing Office macro markers combined with shell invocation.",
            ["AutoOpen", "Auto_Open", "Shell(", "Wscript.Shell"], []));

        _rules.Add(new YaraLiteRule("Obfuscated_Script_Marker", "StarShield", "Low", "T1027",
            "Detects common script obfuscation/encoding markers.",
            ["FromBase64String", "-bxor", "char]", "[Convert]::"], []));

        _rules.Add(new YaraLiteRule("LOLBin_Download_Chain", "StarShield", "Medium", "T1105",
            "Detects use of certutil/bitsadmin for file download (living-off-the-land).",
            ["certutil -urlcache", "certutil.exe -urlcache", "bitsadmin /transfer"], []));

        _rules.Add(new YaraLiteRule("Reverse_Shell_Marker", "StarShield", "High", "T1059",
            "Detects common reverse-shell one-liner markers.",
            ["/dev/tcp/", "nc -e", "socket.socket(", "os.dup2"], []));

        _rules.Add(new YaraLiteRule("Ransom_Note_Marker", "StarShield", "High", "T1486",
            "Detects common ransom-note phrasing used by simulated/demo ransomware.",
            ["your files have been encrypted", "decrypt your files", "bitcoin wallet"], []));

        _rules.Add(new YaraLiteRule("PE_MZ_With_Suspicious_Section", "StarShield", "Low", "T1027.002",
            "Detects an MZ/PE header alongside a suspicious packer section name.",
            [".UPX", ".packed"], [new byte[] { 0x4D, 0x5A }]));
    }
}
