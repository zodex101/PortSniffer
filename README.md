# PortSniffer 🔎

A small .NET network scanner I'm building to learn more about cybersecurity. It scans TCP ports, grabs service banners, and looks up possible CVEs for the software it detects.

> ⚠️ **Only scan hosts you own or have explicit permission to test.** Scanning systems without authorization may be illegal.

## Features
- Concurrent TCP port scanning (default: ports 1–1024, 200 at a time, 1 s timeout per port)
- Banner grabbing with timeouts, plus an HTTP probe for services that don't speak first
- Product/version detection from banners (SSH, HTTP `Server:` header, FTP/SMTP greetings)
- CVE lookup against the [NVD API](https://nvd.nist.gov/developers/vulnerabilities)
- Input validation, hostname resolution, and clean Ctrl+C cancellation

## Requirements
- [.NET 10 SDK](https://dotnet.microsoft.com/download)

## Getting Started
```bash
git clone https://github.com/zodex101/PortSniffer
cd PortSniffer

# Interactive: prompts for the target
dotnet run --project NetworkScanner

# Or pass a target and an optional port range
dotnet run --project NetworkScanner -- 192.168.1.10
dotnet run --project NetworkScanner -- scanme.nmap.org 1 1024
```

## CVE lookups
Lookups use an NVD keyword search on the detected product and version (for example `OpenSSH 8.9p1`). Results are **leads to investigate, not confirmed vulnerabilities**. Banners can be missing, customised, or wrong, and keyword matching can return unrelated CVEs.

The NVD allows a limited number of requests without a key. For heavier use, request a free API key and set it as an environment variable:

```bash
export NVD_API_KEY=your-key-here
```

## To Do
- [ ] Network discovery (host sweep across a subnet)
- [ ] UDP scanning
- [ ] CPE-based CVE matching to reduce false positives
- [ ] JSON/CSV output
- [ ] Unit tests for the banner parser

If you have suggestions or want to contribute, feel free to open an issue or submit a pull request!
