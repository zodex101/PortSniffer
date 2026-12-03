using System.Net;
using System.Net.Sockets;

namespace NetworkScanner;

internal static class Program
{
    private const int DefaultStartPort = 1;
    private const int DefaultEndPort = 1024;

    private static async Task<int> Main(string[] args)
    {
        if (args.Length == 2 || args.Length > 3)
        {
            Console.Error.WriteLine("Usage: NetworkScanner [host] [startPort endPort]");
            return 1;
        }

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        string? hostInput = args.Length > 0 ? args[0] : Prompt("Enter the target IP address or hostname:");
        IPAddress? target = await ResolveAsync(hostInput);
        if (target is null)
        {
            Console.Error.WriteLine($"Could not resolve '{hostInput}'. Enter a valid IP address or hostname.");
            return 1;
        }

        int startPort = DefaultStartPort;
        int endPort = DefaultEndPort;
        if (args.Length == 3 &&
            (!TryParsePort(args[1], out startPort) || !TryParsePort(args[2], out endPort) || startPort > endPort))
        {
            Console.Error.WriteLine("Ports must be numbers between 1 and 65535, and startPort must not exceed endPort.");
            return 1;
        }

        string host = target.ToString();

        try
        {
            Console.WriteLine($"Scanning {host} ports {startPort}-{endPort}...");
            var scanner = new PortScanner();
            List<int> openPorts = await scanner.ScanPortsAsync(host, startPort, endPort, cts.Token);

            if (openPorts.Count == 0)
            {
                Console.WriteLine("No open ports found.");
                return 0;
            }

            Console.WriteLine();
            var cveChecker = new CVEChecker();

            foreach (int port in openPorts)
            {
                string? banner = await BannerGrabber.GrabBannerAsync(host, port, cancellationToken: cts.Token);
                if (string.IsNullOrEmpty(banner))
                {
                    Console.WriteLine($"Port {port}: no banner.");
                    continue;
                }

                Console.WriteLine($"Port {port}: {banner.ReplaceLineEndings(" | ")}");

                ServiceFingerprint? service = ServiceFingerprint.Parse(banner);
                if (service is null)
                {
                    Console.WriteLine("  Could not identify a product/version; skipping CVE lookup.");
                    continue;
                }

                await cveChecker.CheckCVEAsync(service, cts.Token);
            }

            return 0;
        }
        catch (OperationCanceledException)
        {
            Console.WriteLine("Scan cancelled.");
            return 130;
        }
    }

    private static string? Prompt(string message)
    {
        Console.WriteLine(message);
        return Console.ReadLine();
    }

    private static bool TryParsePort(string text, out int port) =>
        int.TryParse(text, out port) && port is >= 1 and <= 65535;

    private static async Task<IPAddress?> ResolveAsync(string? input)
    {
        if (string.IsNullOrWhiteSpace(input))
        {
            return null;
        }

        input = input.Trim();
        if (IPAddress.TryParse(input, out IPAddress? ip))
        {
            return ip;
        }

        try
        {
            IPAddress[] addresses = await Dns.GetHostAddressesAsync(input);
            return addresses.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
                   ?? addresses.FirstOrDefault();
        }
        catch (SocketException)
        {
            return null;
        }
    }
}
