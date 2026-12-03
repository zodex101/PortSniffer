using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;

namespace NetworkScanner;

public static class BannerGrabber
{
    private const int MaxBannerLength = 512;
    private const int ReadTimeoutMs = 1500;

    /// <summary>
    /// Connects and reads a service banner. Services that speak first (SSH, FTP, SMTP) are read directly;
    /// silent services (HTTP) get a minimal HEAD probe. Returns null if nothing was received.
    /// </summary>
    public static async Task<string?> GrabBannerAsync(
        string host, int port, int connectTimeoutMs = 3000, CancellationToken cancellationToken = default)
    {
        try
        {
            using var client = new TcpClient();
            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                connectCts.CancelAfter(connectTimeoutMs);
                await client.ConnectAsync(host, port, connectCts.Token);
            }

            using NetworkStream stream = client.GetStream();

            string? banner = await ReadAsync(stream, cancellationToken);
            if (banner is null)
            {
                byte[] probe = Encoding.ASCII.GetBytes($"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n");
                await stream.WriteAsync(probe, cancellationToken);
                banner = await ReadAsync(stream, cancellationToken);
            }

            return banner;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null; // timed out
        }
        catch (Exception ex) when (ex is SocketException or IOException)
        {
            Console.WriteLine($"Error grabbing banner from {host}:{port} - {ex.Message}");
            return null;
        }
    }

    private static async Task<string?> ReadAsync(NetworkStream stream, CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(ReadTimeoutMs);

        var buffer = new byte[MaxBannerLength];
        try
        {
            int bytesRead = await stream.ReadAsync(buffer, cts.Token);
            if (bytesRead <= 0)
            {
                return null;
            }

            string text = Encoding.ASCII.GetString(buffer, 0, bytesRead);
            return Regex.Replace(text, @"[^\x20-\x7E\r\n]", ".").Trim();
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return null; // nothing arrived in time
        }
    }
}
