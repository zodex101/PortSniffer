using System;
using System.Net.Http;
using System.Threading.Tasks;
using Newtonsoft.Json;

public class CVEChecker
{
    private static readonly HttpClient client = new HttpClient();

    // Method to check vulnerabilities from the Vulners API or another CVE API
    public async Task CheckCVEAsync(string software)
    {
        try
        {
            string url = $"https://vulners.com/api/v3/search/lucene/?query={software}";
            var response = await client.GetStringAsync(url);

            // Parse the response (assuming JSON format here)
            var cveData = JsonConvert.DeserializeObject<CveResponse>(response);

            if (cveData != null && cveData.data != null)
            {
                foreach (var vulnerability in cveData.data)
                {
                    Console.WriteLine($"CVE ID: {vulnerability.id}, Title: {vulnerability.title}");
                }
            }
            else
            {
                Console.WriteLine("No vulnerabilities found.");
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error fetching CVE data: {ex.Message}");
        }
    }
}

// Define the classes for deserialization (these depend on the API's response structure)
public class CveResponse
{
    public CveData[] data { get; set; }
}

public class CveData
{
    public string id { get; set; }
    public string title { get; set; }
}
