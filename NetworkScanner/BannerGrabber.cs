using System;
using System.Net.Sockets;

public class BannerGrabber
{
    // Method to grab the banner from a remote service
    public static string GrabBanner(string host, int port)
    {
        try
        {
            using (var client = new TcpClient(host, port))
            {
                // Send a simple request to the server (if required)
                var stream = client.GetStream();
                byte[] buffer = new byte[1024];
                int bytesRead = stream.Read(buffer, 0, buffer.Length);
                string banner = System.Text.Encoding.ASCII.GetString(buffer, 0, bytesRead);

                return banner;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"Error grabbing banner from {host}:{port} - {ex.Message}");
            return null;
        }
    }
}
