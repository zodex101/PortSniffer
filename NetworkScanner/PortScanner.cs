using System.Collections.Concurrent;
using System.Net.Sockets;

namespace NetworkScanner;

public class PortScanner
{
    private readonly int _maxConcurrency;
    private readonly int _timeoutMs;

    public PortScanner(int maxConcurrency = 200, int timeoutMs = 1000)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(maxConcurrency, 1);
        ArgumentOutOfRangeException.ThrowIfLessThan(timeoutMs, 1);

        _maxConcurrency = maxConcurrency;
        _timeoutMs = timeoutMs;
    }

    /// <summary>Scans an inclusive port range, up to maxConcurrency ports at a time.</summary>
    public async Task<List<int>> ScanPortsAsync(
        string host, int startPort, int endPort, CancellationToken cancellationToken = default)
    {
        if (startPort < 1 || endPort > 65535 || startPort > endPort)
        {
            throw new ArgumentOutOfRangeException(nameof(startPort), "Ports must be 1-65535 and startPort <= endPort.");
        }

        var openPorts = new ConcurrentBag<int>();
        using var gate = new SemaphoreSlim(_maxConcurrency);
        var tasks = new List<Task>();

        for (int port = startPort; port <= endPort; port++)
        {
            await gate.WaitAsync(cancellationToken);
            int current = port;

            tasks.Add(Task.Run(async () =>
            {
                try
                {
                    if (await CheckPortAsync(host, current, cancellationToken))
                    {
                        openPorts.Add(current);
                        Console.WriteLine($"Port {current} is open.");
                    }
                }
                finally
                {
                    gate.Release();
                }
            }, CancellationToken.None));
        }

        await Task.WhenAll(tasks);
        return openPorts.OrderBy(p => p).ToList();
    }

    // A port is open if a TCP connection succeeds before the timeout.
    private async Task<bool> CheckPortAsync(string host, int port, CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(_timeoutMs);

        using var client = new TcpClient();
        try
        {
            await client.ConnectAsync(host, port, timeout.Token);
            return client.Connected;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false; // timed out (filtered or dropped)
        }
        catch (SocketException)
        {
            return false; // refused or unreachable (closed)
        }
    }
}
