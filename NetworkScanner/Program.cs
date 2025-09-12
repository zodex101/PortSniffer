using System;
using System.Collections.Generic;
using System.Threading.Tasks;

class Program
{
    static async Task Main(string[] args)
    {
        Console.WriteLine("Enter the target IP address:");
        string targetIp = Console.ReadLine();

        // Scan open ports
        var portScanner = new PortScanner();
        List<int> openPorts = await portScanner.ScanPortsAsync(targetIp, 1, 1024); // Scanning ports 1-1024

        if (openPorts.Count > 0)
        {
            foreach (int port in openPorts)
            {
                // Grab banners from open ports
                string banner = BannerGrabber.GrabBanner(targetIp, port);
                Console.WriteLine($"Banner for port {port}: {banner}");

                // Check CVEs based on the banner/service
                if (!string.IsNullOrEmpty(banner))
                {
                    var cveChecker = new CVEChecker();
                    await cveChecker.CheckCVEAsync(banner);
                }
            }
        }
        else
        {
            Console.WriteLine("No open ports found.");
        }
    }
}
