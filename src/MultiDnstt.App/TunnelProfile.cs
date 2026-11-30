using System.Net;
using System.Text.RegularExpressions;

namespace MultiDnstt.App;

public sealed record TunnelProfile(
    string Domain,
    string Resolver,
    string DnsUpstream,
    string PublicKey,
    string Username,
    string Password,
    string HostKeyFingerprint,
    int CloneCount)
{
    public IReadOnlyList<string> Validate()
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(Domain) || Uri.CheckHostName(Domain) != UriHostNameType.Dns)
        {
            errors.Add("Enter a valid DNSTT domain.");
        }

        if (!TryParseResolver(Resolver, out _, out _))
        {
            errors.Add("Resolver must be an IPv4 or IPv6 literal in host:port form. Hostnames are not supported because the resolver route must bypass the VPN.");
        }

        if (!IPAddress.TryParse(DnsUpstream, out _))
        {
            errors.Add("DNS-over-TCP server must be an IPv4 or IPv6 address.");
        }

        if (!Regex.IsMatch(PublicKey, "^[0-9a-fA-F]{64}$"))
        {
            errors.Add("DNSTT public key must contain exactly 64 hexadecimal digits.");
        }

        if (string.IsNullOrWhiteSpace(Username) || string.IsNullOrEmpty(Password))
        {
            errors.Add("SSH username and password are required.");
        }

        if (!Regex.IsMatch(HostKeyFingerprint, "^SHA256:[A-Za-z0-9+/]{43}=?$"))
        {
            errors.Add("A valid OpenSSH SHA-256 SSH host-key fingerprint is required.");
        }

        if (CloneCount is < 1 or > 64)
        {
            errors.Add("Clone count must be between 1 and 64.");
        }

        return errors;
    }

    public static bool TryParseResolver(string value, out IPAddress address, out int port)
    {
        address = IPAddress.None;
        port = 0;
        if (!IPEndPoint.TryParse(value, out var endpoint) || endpoint is null ||
            endpoint.Port is < 1 or > 65535 ||
            (endpoint.Address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 &&
             endpoint.Address.ScopeId != 0))
        {
            return false;
        }

        address = endpoint.Address;
        port = endpoint.Port;
        return true;
    }
}
