using System;
using System.Collections.Generic;
using System.Net.Sockets;
using System.Threading.Tasks;

public class PortScanner
{
    public async Task<List<int>> ScanPortsAsync(string host, int startPort, int endPort)
    {
        List<int> openPorts = new List<int>();

        for (int port = startPort; port <= endPort; port++)
        {
            bool isOpen = await CheckPortAsync(host, port);
            if (isOpen)
            {
                openPorts.Add(port);
                Console.WriteLine($"Port {port} is open.");
            }
        }

        return openPorts;
    }


    // Check if a port is open by trying to connect to it
    private async Task<bool> CheckPortAsync(string host, int port)
    {
        try
        {
            using (var client = new TcpClient())
            {
                var connectTask = client.ConnectAsync(host, port);
                var timeoutTask = Task.Delay(1000); // 1 second timeout

                var completedTask = await Task.WhenAny(connectTask, timeoutTask);

                if (completedTask == connectTask && client.Connected)
                {
                    return true;
                }
            }
        }
        catch
        {
            // You can log the error if needed
        }

        return false;
    }

}
