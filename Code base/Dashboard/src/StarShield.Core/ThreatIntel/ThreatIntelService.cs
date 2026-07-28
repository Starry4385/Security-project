using System.Net;
using System.Net.Http;
using System.Text.Json;
using StarShield.Core.Storage;

namespace StarShield.Core.ThreatIntel;














public sealed class ThreatIntelService(Repository repo, HttpClient http)
{
    public DateTime? LastRefreshUtc { get; private set; }
    public List<string> LastRefreshErrors { get; } = [];

    public async Task RefreshAllAsync(CancellationToken ct = default)
    {
        LastRefreshErrors.Clear();
        await SafeRun("URLhaus", RefreshUrlhausAsync, ct);
        await SafeRun("Spamhaus DROP", RefreshSpamhausAsync, ct);
        await SafeRun("Feodo Tracker", RefreshFeodoAsync, ct);
        await SafeRun("ThreatFox", RefreshThreatFoxAsync, ct);
        await SafeRun("MalwareBazaar", RefreshMalwareBazaarAsync, ct);
        LastRefreshUtc = DateTime.UtcNow;
    }

    private async Task SafeRun(string name, Func<CancellationToken, Task> action, CancellationToken ct)
    {
        try { await action(ct); }
        catch (Exception ex) { LastRefreshErrors.Add($"{name}: {ex.Message}"); }
    }

    private async Task RefreshUrlhausAsync(CancellationToken ct)
    {
        var text = await http.GetStringAsync("https://urlhaus.abuse.ch/downloads/text_recent/", ct);
        var count = 0;
        foreach (var line in text.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;
            if (!Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)) continue;
            repo.UpsertIoc(trimmed, "URL", "URLhaus", 70);
            if (!string.IsNullOrEmpty(uri.Host))
                repo.UpsertIoc(uri.Host, "Domain", "URLhaus", 60);
            if (++count > 2000) break;
        }
    }

    private async Task RefreshSpamhausAsync(CancellationToken ct)
    {
        var text = await http.GetStringAsync("https://www.spamhaus.org/drop/drop.txt", ct);
        foreach (var line in text.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith(';')) continue;
            var cidr = trimmed.Split(';')[0].Trim();
            if (cidr.Length == 0) continue;
            repo.UpsertIoc(cidr, "IPRange", "Spamhaus DROP", 80);
        }
    }

    private async Task RefreshFeodoAsync(CancellationToken ct)
    {
        var text = await http.GetStringAsync("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", ct);
        foreach (var line in text.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.Length == 0 || trimmed.StartsWith('#')) continue;
            if (IPAddress.TryParse(trimmed, out _))
                repo.UpsertIoc(trimmed, "IP", "Feodo Tracker", 90);
        }
    }


    private async Task RefreshThreatFoxAsync(CancellationToken ct)
    {
        var apiKey = Environment.GetEnvironmentVariable("THREATFOX_API_KEY");
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            LastRefreshErrors.Add("ThreatFox: skipped (requires user-supplied THREATFOX_API_KEY env var; no key configured)");
            return;
        }
        using var request = new HttpRequestMessage(HttpMethod.Post, "https://threatfox-api.abuse.ch/api/v1/");
        request.Headers.Add("Auth-Key", apiKey);
        request.Content = new StringContent("""{"query":"get_iocs","days":1}""", System.Text.Encoding.UTF8, "application/json");
        var response = await http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
        if (!document.RootElement.TryGetProperty("data", out var data) ||
            data.ValueKind != JsonValueKind.Array)
            return;

        foreach (var item in data.EnumerateArray())
        {


            if (item.TryGetProperty("malware_sha256_hash", out var hashElement))
                CacheSha256(hashElement.GetString(), "ThreatFox", 90);
            if (item.TryGetProperty("ioc_type", out var typeElement) &&
                typeElement.GetString()?.Contains("sha256", StringComparison.OrdinalIgnoreCase) == true &&
                item.TryGetProperty("ioc", out var iocElement))
                CacheSha256(iocElement.GetString(), "ThreatFox", 90);
        }
    }





    private async Task RefreshMalwareBazaarAsync(CancellationToken ct)
    {
        var apiKey = Environment.GetEnvironmentVariable("MALWAREBAZAAR_API_KEY");
        if (string.IsNullOrWhiteSpace(apiKey))
        {
            LastRefreshErrors.Add("MalwareBazaar: skipped (requires user-supplied MALWAREBAZAAR_API_KEY env var; no key configured)");
            return;
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, "https://mb-api.abuse.ch/api/v1/");
        request.Headers.Add("Auth-Key", apiKey);
        request.Content = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["query"] = "get_recent",
            ["selector"] = "time"
        });
        using var response = await http.SendAsync(request, ct);
        response.EnsureSuccessStatusCode();
        await using var stream = await response.Content.ReadAsStreamAsync(ct);
        using var document = await JsonDocument.ParseAsync(stream, cancellationToken: ct);
        if (!document.RootElement.TryGetProperty("data", out var data) ||
            data.ValueKind != JsonValueKind.Array)
            return;

        foreach (var item in data.EnumerateArray())
        {
            if (item.TryGetProperty("sha256_hash", out var hashElement))
                CacheSha256(hashElement.GetString(), "MalwareBazaar", 95);
        }
    }

    private void CacheSha256(string? value, string source, int confidence)
    {
        if (value is null || value.Length != 64 || !value.All(Uri.IsHexDigit))
            return;
        repo.UpsertIoc(value.ToUpperInvariant(), "Hash", source, confidence);
    }
}
