using System.Collections.Concurrent;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using MultiDnstt.App.Network;
using Tmds.Ssh;

namespace MultiDnstt.App;

public sealed class TunnelController(Action<string> log) : IAsyncDisposable
{
    private readonly List<CloneSession> _clones = [];
    private SocksLoadBalancer? _balancer;
    private DnsOverTcpRelay? _dnsRelay;
    private bool _disposed;

    public int ReadyCloneCount => _clones.Count(clone => clone.IsReady);

    public async Task StartAsync(TunnelProfile profile, CancellationToken cancellationToken)
    {
        var startup = Enumerable.Range(0, profile.CloneCount).Select(async id =>
        {
            var clone = new CloneSession(id, profile, log);
            try
            {
                await clone.StartAsync(cancellationToken);
                lock (_clones)
                {
                    _clones.Add(clone);
                }
                log($"Clone {id + 1}: DNSTT and independent SSH session ready on SOCKS :{clone.SocksPort}.");
            }
            catch (Exception ex)
            {
                log($"Clone {id + 1} failed: {ex.Message}");
                await clone.DisposeAsync();
            }
        });
        await Task.WhenAll(startup);

        try
        {
            if (_clones.Count == 0)
            {
                throw new IOException("No DNSTT/SSH clone authenticated successfully.");
            }

            _dnsRelay = new DnsOverTcpRelay(10808, profile.DnsUpstream, log);
            _balancer = new SocksLoadBalancer(_clones, _dnsRelay, log);
            _balancer.Start();
            _dnsRelay.Start();
        }
        catch
        {
            await DisposeAsync();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }
        _disposed = true;

        if (_balancer is not null)
        {
            await _balancer.DisposeAsync();
            _balancer = null;
        }
        if (_dnsRelay is not null)
        {
            await _dnsRelay.DisposeAsync();
            _dnsRelay = null;
        }

        foreach (var clone in _clones.ToArray())
        {
            await clone.DisposeAsync();
        }
        _clones.Clear();
    }
}

internal sealed class CloneSession : IAsyncDisposable
{
    private readonly TunnelProfile _profile;
    private readonly Action<string> _log;
    private Process? _process;
    private SshClient? _ssh;
    private CloneSocksListener? _socks;

    public CloneSession(int id, TunnelProfile profile, Action<string> log)
    {
        Id = id;
        DnsttPort = 21000 + id;
        SocksPort = 22000 + id;
        _profile = profile;
        _log = log;
    }

    public int Id { get; }
    public int DnsttPort { get; }
    public int SocksPort { get; }
    public bool IsReady => _process is { HasExited: false } && _ssh is { Disconnected.IsCancellationRequested: false } &&
        _socks is not null;

    public async Task StartAsync(CancellationToken cancellationToken)
    {
        var nativeLibraryDir = Android.App.Application.Context.ApplicationInfo?.NativeLibraryDir
            ?? throw new InvalidOperationException("Android native library directory was not found.");
        var executable = Path.Combine(nativeLibraryDir, "libdnstt-client.so");
        if (!File.Exists(executable))
        {
            throw new FileNotFoundException("The Android DNSTT client binary is missing from this APK.", executable);
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = executable,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        startInfo.ArgumentList.Add("-udp");
        startInfo.ArgumentList.Add(_profile.Resolver);
        startInfo.ArgumentList.Add("-pubkey");
        startInfo.ArgumentList.Add(_profile.PublicKey);
        startInfo.ArgumentList.Add(_profile.Domain);
        startInfo.ArgumentList.Add($"127.0.0.1:{DnsttPort}");

        _process = new Process { StartInfo = startInfo, EnableRaisingEvents = true };
        _process.OutputDataReceived += (_, e) => { if (e.Data is not null) _log($"DNSTT #{Id + 1}: {e.Data}"); };
        _process.ErrorDataReceived += (_, e) => { if (e.Data is not null) _log($"DNSTT #{Id + 1}: {e.Data}"); };
        if (!_process.Start())
        {
            throw new IOException("Android could not start the DNSTT client.");
        }
        _process.BeginOutputReadLine();
        _process.BeginErrorReadLine();

        await WaitForListenerAsync(cancellationToken);

        var expectedFingerprint = _profile.HostKeyFingerprint.TrimEnd('=');
        var settings = new SshClientSettings
        {
            HostName = IPAddress.Loopback.ToString(),
            Port = DnsttPort,
            UserName = _profile.Username,
            Credentials = new List<Credential> { new PasswordCredential(_profile.Password) },
            ConnectTimeout = TimeSpan.FromSeconds(30),
            KeepAliveInterval = TimeSpan.FromSeconds(15),
            AutoConnect = false,
            AutoReconnect = false,
            BatchMode = true,
            UserKnownHostsFilePaths = [],
            GlobalKnownHostsFilePaths = [],
            HostAuthentication = (host, _) =>
            {
                var received = "SHA256:" + host.ConnectionInfo.ServerKey.Key.SHA256FingerPrint.TrimEnd('=');
                return ValueTask.FromResult(string.Equals(received, expectedFingerprint, StringComparison.Ordinal));
            },
        };
        _ssh = new SshClient(settings);
        await _ssh.ConnectAsync(cancellationToken);
        _socks = new CloneSocksListener(_ssh, SocksPort, _log, Id);
        _socks.Start();
    }

    private async Task WaitForListenerAsync(CancellationToken cancellationToken)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        while (!timeout.IsCancellationRequested)
        {
            if (_process is null || _process.HasExited)
            {
                throw new IOException("DNSTT client exited before opening its local SSH endpoint.");
            }

            try
            {
                using var probe = new TcpClient();
                await probe.ConnectAsync(IPAddress.Loopback, DnsttPort, timeout.Token);
                return;
            }
            catch (SocketException)
            {
                await Task.Delay(250, timeout.Token);
            }
        }
        timeout.Token.ThrowIfCancellationRequested();
        throw new TimeoutException("Timed out waiting for the DNSTT local TCP endpoint.");
    }

    public async ValueTask DisposeAsync()
    {
        if (_socks is not null)
        {
            await _socks.DisposeAsync();
            _socks = null;
        }
        _ssh?.Dispose();
        _ssh = null;

        if (_process is not null)
        {
            try
            {
                if (!_process.HasExited)
                {
                    _process.Kill(entireProcessTree: true);
                    await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
                }
            }
            catch (Exception ex)
            {
                _log($"DNSTT #{Id + 1} cleanup: {ex.Message}");
            }
            _process.Dispose();
            _process = null;
        }
    }
}

internal sealed class CloneSocksListener : IAsyncDisposable
{
    private readonly SshClient _ssh;
    private readonly TcpListener _listener;
    private readonly Action<string> _log;
    private readonly int _id;
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<int, Task> _clients = new();
    private int _nextClient;
    private Task? _loop;

    public CloneSocksListener(SshClient ssh, int port, Action<string> log, int id)
    {
        _ssh = ssh;
        _listener = new TcpListener(IPAddress.Loopback, port);
        _log = log;
        _id = id;
    }

    public void Start()
    {
        _listener.Start(128);
        _loop = AcceptAsync(_stop.Token);
    }

    private async Task AcceptAsync(CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(token);
                if (_clients.Count >= 512)
                {
                    client.Dispose();
                    continue;
                }
                var id = Interlocked.Increment(ref _nextClient);
                var task = ServeAsync(client, token);
                _clients[id] = task;
                _ = task.ContinueWith(completed =>
                {
                    _clients.TryRemove(id, out var ignored);
                }, CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (token.IsCancellationRequested) { }
    }

    private async Task ServeAsync(TcpClient client, CancellationToken token)
    {
        using (client)
        {
            try
            {
                client.NoDelay = true;
                var stream = client.GetStream();
                var greeting = new byte[2];
                await stream.ReadExactlyAsync(greeting, token);
                if (greeting[0] != 5)
                {
                    return;
                }
                if (greeting[1] == 0)
                {
                    await stream.WriteAsync(new byte[] { 5, 0 }, token);
                }
                else
                {
                    var methods = new byte[greeting[1]];
                    await stream.ReadExactlyAsync(methods, token);
                    if (!methods.Contains((byte)0))
                    {
                        await stream.WriteAsync(new byte[] { 5, 0xff }, token);
                        return;
                    }
                    await stream.WriteAsync(new byte[] { 5, 0 }, token);
                }

                var header = new byte[4];
                await stream.ReadExactlyAsync(header, token);
                if (header[0] != 5 || header[1] != 1)
                {
                    await stream.WriteAsync(SocksReply(7), token);
                    return;
                }

                string host;
                switch (header[3])
                {
                    case 1:
                        var ipv4 = new byte[4];
                        await stream.ReadExactlyAsync(ipv4, token);
                        host = new IPAddress(ipv4).ToString();
                        break;
                    case 3:
                        var length = new byte[1];
                        await stream.ReadExactlyAsync(length, token);
                        var domain = new byte[length[0]];
                        await stream.ReadExactlyAsync(domain, token);
                        host = Encoding.ASCII.GetString(domain);
                        break;
                    case 4:
                        var ipv6 = new byte[16];
                        await stream.ReadExactlyAsync(ipv6, token);
                        host = new IPAddress(ipv6).ToString();
                        break;
                    default:
                        await stream.WriteAsync(SocksReply(8), token);
                        return;
                }
                var portBytes = new byte[2];
                await stream.ReadExactlyAsync(portBytes, token);
                var port = (portBytes[0] << 8) | portBytes[1];

                using var connectTimeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                connectTimeout.CancelAfter(TimeSpan.FromSeconds(15));
                using var channel = await _ssh.OpenTcpConnectionAsync(host, port, connectTimeout.Token);
                await stream.WriteAsync(SocksReply(0), token);
                using var relay = CancellationTokenSource.CreateLinkedTokenSource(token);
                var upload = CopyAsync(stream, channel, relay);
                var download = CopyAsync(channel, stream, relay);
                await Task.WhenAny(upload, download);
                await relay.CancelAsync();
                try { await Task.WhenAll(upload, download); } catch (OperationCanceledException) { }
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or SshException)
            {
                _log($"SSH SOCKS clone #{_id + 1} session ended: {ex.Message}");
            }
        }
    }

    private static byte[] SocksReply(byte status) => [5, status, 0, 1, 0, 0, 0, 0, 0, 0];

    private static async Task CopyAsync(Stream source, Stream destination, CancellationTokenSource relay)
    {
        try
        {
            var buffer = new byte[16 * 1024];
            while (true)
            {
                var count = await source.ReadAsync(buffer, relay.Token);
                if (count == 0)
                {
                    await relay.CancelAsync();
                    return;
                }
                await destination.WriteAsync(buffer.AsMemory(0, count), relay.Token);
            }
        }
        catch
        {
            await relay.CancelAsync();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        if (_loop is not null)
        {
            try { await _loop; } catch (OperationCanceledException) { }
        }
        try { await Task.WhenAll(_clients.Values); } catch (Exception) { }
        _stop.Dispose();
    }
}

internal sealed class SocksLoadBalancer(
    IReadOnlyList<CloneSession> clones,
    DnsOverTcpRelay dnsRelay,
    Action<string> log) : IAsyncDisposable
{
    private const int ListenPort = 10808;
    private readonly TcpListener _listener = new(IPAddress.Loopback, ListenPort);
    private readonly CancellationTokenSource _stop = new();
    private readonly SemaphoreSlim _udpAssociations = new(128);
    private int _nextClone;
    private readonly ConcurrentDictionary<int, Task> _clients = new();
    private int _nextClient;
    private Task? _loop;

    public int Port => ListenPort;

    public void Start()
    {
        if (clones.Count == 0)
        {
            throw new InvalidOperationException("Cannot start the SOCKS balancer without an authenticated SSH clone.");
        }
        _listener.Start(256);
        _loop = AcceptAsync(_stop.Token);
        log($"SOCKS5 round-robin listener bound to 127.0.0.1:{ListenPort}.");
    }

    private async Task AcceptAsync(CancellationToken token)
    {
        try
        {
            while (!token.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(token);
                if (_clients.Count >= 2048)
                {
                    client.Dispose();
                    continue;
                }
                var id = Interlocked.Increment(ref _nextClient);
                var task = RelayAsync(client, token);
                _clients[id] = task;
                _ = task.ContinueWith(completed =>
                {
                    _clients.TryRemove(id, out var ignored);
                }, CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch (ObjectDisposedException) when (token.IsCancellationRequested) { }
    }

    private async Task RelayAsync(TcpClient incoming, CancellationToken token)
    {
        using (incoming)
        {
            try
            {
                var stream = incoming.GetStream();
                var greeting = new byte[2];
                await stream.ReadExactlyAsync(greeting, token);
                if (greeting[0] != 5)
                {
                    return;
                }

                var methods = new byte[greeting[1]];
                await stream.ReadExactlyAsync(methods, token);
                if (!methods.Contains((byte)0))
                {
                    await stream.WriteAsync(new byte[] { 5, 0xff }, token);
                    return;
                }
                await stream.WriteAsync(new byte[] { 5, 0 }, token);

                var header = new byte[4];
                await stream.ReadExactlyAsync(header, token);
                if (header[0] != 5 || header[2] != 0)
                {
                    await stream.WriteAsync(SocksReply(1), token);
                    return;
                }

                var encodedAddress = await ReadSocksAddressAsync(stream, header[3], token);
                var portBytes = new byte[2];
                await stream.ReadExactlyAsync(portBytes, token);
                if (header[1] == 3)
                {
                    await UdpAssociateAsync(incoming, stream, token);
                    return;
                }

                if (header[1] != 1)
                {
                    await stream.WriteAsync(SocksReply(7), token);
                    return;
                }

                var request = new byte[4 + encodedAddress.Length + portBytes.Length];
                header.CopyTo(request, 0);
                encodedAddress.CopyTo(request, 4);
                portBytes.CopyTo(request, 4 + encodedAddress.Length);
                await ConnectThroughCloneAsync(stream, request, incoming, token);
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
            {
                if (!token.IsCancellationRequested)
                {
                    log($"SOCKS session ended: {ex.Message}");
                }
            }
        }
    }

    private async Task ConnectThroughCloneAsync(
        NetworkStream clientStream,
        byte[] request,
        TcpClient incoming,
        CancellationToken token)
    {
        var available = clones.Where(clone => clone.IsReady).ToArray();
        if (available.Length == 0)
        {
            await clientStream.WriteAsync(SocksReply(1), token);
            return;
        }

        var start = (int)((uint)Interlocked.Increment(ref _nextClone) % (uint)available.Length);
        for (var attempt = 0; attempt < available.Length; attempt++)
        {
            var clone = available[(start + attempt) % available.Length];
            using var outgoing = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            try
            {
                await outgoing.ConnectAsync(IPAddress.Loopback, clone.SocksPort, token);
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
            {
                if (token.IsCancellationRequested)
                {
                    return;
                }
                log($"Clone #{clone.Id + 1} failed to accept SOCKS session: {ex.Message}");
                continue;
            }

            var outgoingStream = outgoing.GetStream();
            await outgoingStream.WriteAsync(new byte[] { 5, 1, 0 }, token);
            var method = new byte[2];
            await outgoingStream.ReadExactlyAsync(method, token);
            if (method[0] != 5 || method[1] != 0)
            {
                continue;
            }
            await outgoingStream.WriteAsync(request, token);
            var reply = await ReadSocksReplyAsync(outgoingStream, token);
            await clientStream.WriteAsync(reply, token);
            if (reply[1] != 0)
            {
                return;
            }

            log($"SOCKS session assigned to clone #{clone.Id + 1}.");
            try
            {
                await Task.WhenAll(
                    CopyAsync(clientStream, outgoingStream, incoming, outgoing, token),
                    CopyAsync(outgoingStream, clientStream, outgoing, incoming, token));
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
            {
                if (!token.IsCancellationRequested)
                {
                    log($"SOCKS session on clone #{clone.Id + 1} ended: {ex.Message}");
                }
            }
            return;
        }

        await clientStream.WriteAsync(SocksReply(1), token);
    }

    private async Task UdpAssociateAsync(
        TcpClient incoming,
        NetworkStream controlStream,
        CancellationToken token)
    {
        var peer = incoming.Client.RemoteEndPoint as IPEndPoint;
        if (peer is null || !IPAddress.IsLoopback(peer.Address))
        {
            await controlStream.WriteAsync(SocksReply(2), token);
            return;
        }
        if (!_udpAssociations.Wait(0))
        {
            await controlStream.WriteAsync(SocksReply(1), token);
            return;
        }

        using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        using var association = CancellationTokenSource.CreateLinkedTokenSource(token);
        var local = (IPEndPoint)udp.Client.LocalEndPoint!;
        await controlStream.WriteAsync(SocksReply(0, local), token);
        var controlMonitor = MonitorControlConnectionAsync(controlStream, association);
        log("SOCKS5 DNS-only UDP association opened.");
        try
        {
            while (!association.IsCancellationRequested)
            {
                UdpReceiveResult packet;
                try
                {
                    packet = await udp.ReceiveAsync(association.Token);
                }
                catch (OperationCanceledException) when (association.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException) when (association.IsCancellationRequested)
                {
                    break;
                }

                var sourceAddress = packet.RemoteEndPoint.Address;
                if (!IPAddress.IsLoopback(sourceAddress) &&
                    !(sourceAddress.IsIPv4MappedToIPv6 && IPAddress.IsLoopback(sourceAddress.MapToIPv4())))
                {
                    continue;
                }
                if (!TryDecodeUdpPacket(packet.Buffer, out var address, out var port, out var dnsQuery))
                {
                    log("Rejected malformed or fragmented SOCKS5 UDP datagram.");
                    continue;
                }
                if (port != 53)
                {
                    log($"Rejected non-DNS UDP destination port {port}; only DNS port 53 is supported.");
                    continue;
                }

                try
                {
                    var response = await dnsRelay.QueryAsync(dnsQuery, association.Token);
                    var reply = EncodeUdpPacket(address, port, response);
                    await udp.SendAsync(reply, packet.RemoteEndPoint, association.Token);
                }
                catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
                {
                    if (!association.IsCancellationRequested)
                    {
                        log($"SOCKS5 DNS datagram failed: {ex.Message}");
                    }
                }
            }
        }
        finally
        {
            await association.CancelAsync();
            try { await controlMonitor; } catch (OperationCanceledException) { }
            _udpAssociations.Release();
            log("SOCKS5 DNS-only UDP association closed.");
        }
    }

    private static async Task MonitorControlConnectionAsync(
        NetworkStream stream,
        CancellationTokenSource association)
    {
        try
        {
            var probe = new byte[1];
            await stream.ReadAsync(probe, association.Token);
            await association.CancelAsync();
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
            await association.CancelAsync();
        }
    }

    private static async Task<byte[]> ReadSocksAddressAsync(
        Stream stream,
        byte addressType,
        CancellationToken token)
    {
        var prefix = new List<byte> { addressType };
        var length = addressType switch
        {
            1 => 4,
            4 => 16,
            3 => -1,
            _ => 0,
        };
        if (length == 0)
        {
            throw new IOException("SOCKS5 request has an unsupported address type.");
        }
        if (addressType == 3)
        {
            var domainLength = new byte[1];
            await stream.ReadExactlyAsync(domainLength, token);
            if (domainLength[0] == 0)
            {
                throw new IOException("SOCKS5 request has an empty domain name.");
            }
            prefix.Add(domainLength[0]);
            length = domainLength[0];
        }

        var address = new byte[length];
        await stream.ReadExactlyAsync(address, token);
        prefix.AddRange(address);
        return prefix.ToArray();
    }

    private static async Task<byte[]> ReadSocksReplyAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token);
        if (header[0] != 5 || header[2] != 0)
        {
            throw new IOException("Clone returned an invalid SOCKS5 reply.");
        }
        var addressLength = header[3] switch
        {
            1 => 4,
            4 => 16,
            3 => await ReadDomainLengthAsync(stream, token),
            _ => 0,
        };
        if (addressLength == 0)
        {
            throw new IOException("Clone returned an invalid SOCKS5 reply address.");
        }
        var tail = new byte[addressLength + 2];
        await stream.ReadExactlyAsync(tail, token);
        return [.. header, .. tail];
    }

    private static async Task<int> ReadDomainLengthAsync(Stream stream, CancellationToken token)
    {
        var length = new byte[1];
        await stream.ReadExactlyAsync(length, token);
        return length[0];
    }

    private static bool TryDecodeUdpPacket(
        byte[] packet,
        out byte[] address,
        out ushort port,
        out byte[] payload)
    {
        address = [];
        port = 0;
        payload = [];
        if (packet.Length < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0)
        {
            return false;
        }

        var addressType = packet[3];
        var addressLength = addressType switch { 1 => 4, 4 => 16, 3 => -1, _ => 0 };
        if (addressLength == 0)
        {
            return false;
        }
        var addressEnd = 4;
        if (addressType == 3)
        {
            if (packet.Length < 5 || packet[4] == 0)
            {
                return false;
            }
            addressLength = packet[4];
            addressEnd++;
        }
        addressEnd += addressLength;
        if (packet.Length < addressEnd + 2 + 12)
        {
            return false;
        }

        address = packet.AsSpan(3, addressEnd - 3).ToArray();
        port = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(addressEnd, 2));
        payload = packet.AsSpan(addressEnd + 2).ToArray();
        return true;
    }

    private static byte[] EncodeUdpPacket(byte[] address, ushort port, byte[] payload)
    {
        var packet = new byte[3 + address.Length + 2 + payload.Length];
        address.CopyTo(packet, 3);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(3 + address.Length), port);
        payload.CopyTo(packet, 5 + address.Length);
        return packet;
    }

    private static byte[] SocksReply(byte status, IPEndPoint? bound = null)
    {
        var address = bound?.Address.GetAddressBytes() ?? new byte[4];
        var type = address.Length == 4 ? (byte)1 : (byte)4;
        var reply = new byte[4 + address.Length + 2];
        reply[0] = 5;
        reply[1] = status;
        reply[3] = type;
        address.CopyTo(reply, 4);
        BinaryPrimitives.WriteUInt16BigEndian(reply.AsSpan(4 + address.Length), (ushort)(bound?.Port ?? 0));
        return reply;
    }

    private static async Task CopyAsync(Stream source, Stream destination, TcpClient sourceClient, TcpClient destinationClient,
        CancellationToken token)
    {
        var buffer = new byte[16 * 1024];
        try
        {
            while (true)
            {
                var count = await source.ReadAsync(buffer, token);
                if (count == 0)
                {
                    try { destinationClient.Client.Shutdown(SocketShutdown.Send); } catch (SocketException) { }
                    return;
                }
                await destination.WriteAsync(buffer.AsMemory(0, count), token);
            }
        }
        catch
        {
            try { sourceClient.Close(); } catch (SocketException) { }
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        if (_loop is not null)
        {
            try { await _loop; } catch (OperationCanceledException) { }
        }
        try { await Task.WhenAll(_clients.Values); } catch (Exception) { }
        _udpAssociations.Dispose();
        _stop.Dispose();
    }
}
