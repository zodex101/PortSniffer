using System.Net;
using System.Text.Json;

namespace NetworkScanner;

/// <summary>
/// Looks up CVEs for a detected product/version using the NVD API 2.0 (no key required;
/// set the NVD_API_KEY environment variable for higher rate limits).
/// </summary>
public class CVEChecker
{
    private const string NvdUrl = "https://services.nvd.nist.gov/rest/json/cves/2.0";
    private const int ResultsToShow = 5;

    private static readonly HttpClient Http = CreateClient();
    private readonly HashSet<string> _alreadyChecked = new(StringComparer.OrdinalIgnoreCase);

    private static HttpClient CreateClient()
    {
        var client = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd("PortSniffer/1.0");

        string? apiKey = Environment.GetEnvironmentVariable("NVD_API_KEY");
        if (!string.IsNullOrWhiteSpace(apiKey))
        {
            client.DefaultRequestHeaders.Add("apiKey", apiKey);
        }

        return client;
    }

    public async Task CheckCVEAsync(ServiceFingerprint service, CancellationToken cancellationToken = default)
    {
        string query = service.ToString();
        if (!_alreadyChecked.Add(query))
        {
            return; // same product/version on another port; avoid hammering the API
        }

        string url = $"{NvdUrl}?keywordSearch={Uri.EscapeDataString(query)}&resultsPerPage={ResultsToShow}";

        try
        {
            using HttpResponseMessage response = await Http.GetAsync(url, cancellationToken);

            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
            {
                Console.WriteLine("  NVD rate limit reached. Wait ~30 seconds, or set NVD_API_KEY for higher limits.");
                _alreadyChecked.Remove(query);
                return;
            }

            response.EnsureSuccessStatusCode();

            await using Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken);
            using JsonDocument doc = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken);
            PrintResults(query, doc.RootElement);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            Console.WriteLine($"  NVD request for '{query}' timed out.");
        }
        catch (Exception ex) when (ex is HttpRequestException or JsonException)
        {
            Console.WriteLine($"  Error fetching CVE data for '{query}': {ex.Message}");
        }
    }

    private static void PrintResults(string query, JsonElement root)
    {
        int total = root.TryGetProperty("totalResults", out JsonElement t) ? t.GetInt32() : 0;
        if (total == 0 ||
            !root.TryGetProperty("vulnerabilities", out JsonElement vulns) ||
            vulns.GetArrayLength() == 0)
        {
            Console.WriteLine($"  No CVE keyword matches found for {query}.");
            return;
        }

        Console.WriteLine($"  {total} NVD keyword match(es) for {query} (showing up to {ResultsToShow}; leads, not confirmed vulnerabilities):");

        foreach (JsonElement item in vulns.EnumerateArray())
        {
            JsonElement cve = item.GetProperty("cve");
            string id = cve.GetProperty("id").GetString() ?? "unknown";
            string score = TryGetScore(cve, out double s) ? $"CVSS {s:0.0}" : "no score";
            Console.WriteLine($"  - {id} ({score}): {GetDescription(cve)}");
        }
    }

    private static string GetDescription(JsonElement cve)
    {
        if (cve.TryGetProperty("descriptions", out JsonElement descriptions))
        {
            foreach (JsonElement d in descriptions.EnumerateArray())
            {
                if (d.TryGetProperty("lang", out JsonElement lang) && lang.GetString() == "en")
                {
                    string text = (d.GetProperty("value").GetString() ?? "").ReplaceLineEndings(" ");
                    return text.Length > 140 ? text[..140] + "..." : text;
                }
            }
        }

        return "(no description)";
    }

    private static bool TryGetScore(JsonElement cve, out double score)
    {
        score = 0;
        if (!cve.TryGetProperty("metrics", out JsonElement metrics))
        {
            return false;
        }

        // Newest CVSS version available wins.
        foreach (string key in new[] { "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" })
        {
            if (metrics.TryGetProperty(key, out JsonElement list) &&
                list.GetArrayLength() > 0 &&
                list[0].TryGetProperty("cvssData", out JsonElement data) &&
                data.TryGetProperty("baseScore", out JsonElement baseScore))
            {
                score = baseScore.GetDouble();
                return true;
            }
        }

        return false;
    }
}
