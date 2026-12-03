using System.Text.RegularExpressions;

namespace NetworkScanner;

/// <summary>Product and version pulled out of a service banner, e.g. "OpenSSH 8.9p1".</summary>
public sealed record ServiceFingerprint(string Product, string Version)
{
    // Most specific patterns first.
    private static readonly Regex[] Patterns =
    {
        // SSH-2.0-OpenSSH_8.9p1 Ubuntu-3
        new(@"SSH-\d+\.\d+-(?<p>[A-Za-z][A-Za-z0-9]*?)[_-](?<v>\d+(?:\.\d+)+(?:p\d+)?)", RegexOptions.Compiled),
        // Server: Apache/2.4.52
        new(@"Server:\s*(?<p>[A-Za-z][A-Za-z0-9\-]*)/(?<v>\d+(?:\.\d+)+)", RegexOptions.Compiled | RegexOptions.IgnoreCase),
        // 220 ProFTPD 1.3.5 Server, 220 (vsFTPd 3.0.3), 220 mail Postfix 3.6.4
        new(@"(?<p>[A-Za-z][A-Za-z0-9\-]{2,})[ /_](?<v>\d+(?:\.\d+)+)", RegexOptions.Compiled),
    };

    public static ServiceFingerprint? Parse(string? banner)
    {
        if (string.IsNullOrWhiteSpace(banner))
        {
            return null;
        }

        foreach (Regex pattern in Patterns)
        {
            Match match = pattern.Match(banner);
            if (match.Success)
            {
                return new ServiceFingerprint(match.Groups["p"].Value, match.Groups["v"].Value);
            }
        }

        return null;
    }

    public override string ToString() => $"{Product} {Version}";
}
