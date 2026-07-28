using libyaraNET;

namespace StarShield.Core.Yara;

public sealed record CommunityYaraMatch(string RuleName, string Description);

/// <summary>
/// Executes the downloaded Yara-Rules community feed with Microsoft's libyara wrapper.
/// The high-signal malware/document/exploit categories are compiled once and reused.
/// </summary>
public sealed class CommunityYaraEngine : IDisposable
{
    private static readonly string[] DetectionCategories =
        ["cve_rules", "email", "exploit_kits", "maldocs", "malware", "webshells"];

    private readonly object _sync = new();
    private YaraContext? _context;
    private Rules? _rules;
    private string? _loadError;
    private bool _loadAttempted;

    public int RuleCount { get; private set; }
    public string? LoadError
    {
        get
        {
            EnsureLoaded();
            return _loadError;
        }
    }

    public bool IsAvailable
    {
        get
        {
            EnsureLoaded();
            return _rules is not null;
        }
    }

    public IReadOnlyList<CommunityYaraMatch> ScanFile(string filePath)
    {
        lock (_sync)
        {
            EnsureLoadedCore();
            if (_rules is null) return [];

            var scanner = new Scanner();
            var results = scanner.ScanFile(filePath, _rules);
            return results
                .Where(result => IsReportable(result.MatchingRule))
                .Select(result => new CommunityYaraMatch(
                    result.MatchingRule.Identifier,
                    Description(result.MatchingRule)))
                .DistinctBy(match => match.RuleName)
                .ToArray();
        }
    }

    private void EnsureLoaded()
    {
        lock (_sync)
            EnsureLoadedCore();
    }

    private void EnsureLoadedCore()
    {
        if (_loadAttempted) return;
        _loadAttempted = true;

        try
        {
            var rulesRoot = Path.Combine(AppContext.BaseDirectory, "Rules");
            var indexPath = Path.Combine(rulesRoot, "index.yar");
            if (!File.Exists(indexPath))
            {
                _loadError = $"Community YARA index was not found at {indexPath}.";
                return;
            }

            var source = BuildCompatibleIndex(indexPath, rulesRoot);
            _context = new YaraContext();
            using var compiler = new Compiler();
            compiler.AddRuleString(source);
            _rules = compiler.GetRules();
            RuleCount = _rules.GetRules().Count;
        }
        catch (Exception ex)
        {
            _rules?.Dispose();
            _rules = null;
            _context?.Dispose();
            _context = null;
            _loadError = $"Community YARA rules could not be compiled: {ex.Message}";
        }
    }

    private static string BuildCompatibleIndex(string indexPath, string rulesRoot)
    {
        var includes = new List<string>();
        foreach (var line in File.ReadLines(indexPath))
        {
            var trimmed = line.Trim();
            if (!trimmed.StartsWith("include \"", StringComparison.OrdinalIgnoreCase))
                continue;

            var firstQuote = trimmed.IndexOf('"');
            var lastQuote = trimmed.LastIndexOf('"');
            if (firstQuote < 0 || lastQuote <= firstQuote) continue;
            var relative = trimmed[(firstQuote + 1)..lastQuote].Replace('/', Path.DirectorySeparatorChar);
            var category = relative.TrimStart('.', Path.DirectorySeparatorChar)
                .Split(Path.DirectorySeparatorChar, StringSplitOptions.RemoveEmptyEntries)
                .FirstOrDefault();

            if (category is null ||
                !DetectionCategories.Contains(category, StringComparer.OrdinalIgnoreCase) ||
                relative.Contains("MALW_AZORULT.yar", StringComparison.OrdinalIgnoreCase))
                continue;

            var absolute = Path.GetFullPath(Path.Combine(rulesRoot, relative))
                .Replace('\\', '/')
                .Replace("\"", "\\\"");
            includes.Add($"include \"{absolute}\"");
        }

        if (includes.Count == 0)
            throw new InvalidOperationException("No compatible detection rules were found in the community index.");
        return string.Join(Environment.NewLine, includes);
    }

    private static bool IsReportable(Rule rule)
    {
        // This helper rule matches legitimate incrementally-updated PDFs and its own
        // metadata explicitly states that it carries no detection weight.
        if (rule.Identifier.Equals("multiple_versions", StringComparison.OrdinalIgnoreCase))
            return false;

        var description = MetaValue(rule, "description");
        if (description.Contains("doesn't hold any weight", StringComparison.OrdinalIgnoreCase) ||
            description.Contains("does not hold any weight", StringComparison.OrdinalIgnoreCase))
            return false;

        var weight = MetaValue(rule, "weight");
        return !weight.Equals("0", StringComparison.OrdinalIgnoreCase);
    }

    private static string Description(Rule rule)
    {
        var description = MetaValue(rule, "description");
        return string.IsNullOrWhiteSpace(description)
            ? $"Matched community YARA rule {rule.Identifier}."
            : description;
    }

    private static string MetaValue(Rule rule, string name)
    {
        // Metadata is optional in YARA. Several community rules legitimately expose
        // a null collection, so never pass it directly to LINQ.
        var metas = rule.Metas;
        if (metas is null)
            return string.Empty;

        return metas.FirstOrDefault(meta =>
            meta?.Identifier?.Equals(name, StringComparison.OrdinalIgnoreCase) == true)
            ?.Value?.ToString() ?? string.Empty;
    }

    public void Dispose()
    {
        lock (_sync)
        {
            _rules?.Dispose();
            _rules = null;
            _context?.Dispose();
            _context = null;
        }
    }
}
