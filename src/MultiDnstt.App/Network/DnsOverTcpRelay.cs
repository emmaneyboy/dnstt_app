using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace MultiDnstt.App.Network;

internal sealed class DnsOverTcpRelay(int socksPort, string upstreamAddress, Action<string> log) : IAsyncDisposable
{
    public const int ListenPort = 5353;
    private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, ListenPort));
    private readonly CancellationTokenSource _stop = new();
    private readonly ConcurrentDictionary<int, Task> _queries = new();
    private readonly SemaphoreSlim _queryLimit = new(128);
    private int _nextQuery;
    private Task? _loop;

    public void Start()
    {
        _loop = ServeAsync(_stop.Token);
        log($"DNS relay listening on 127.0.0.1:{ListenPort}; upstream DNS is TCP through SOCKS/SSH.");
    }

    private async Task ServeAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            UdpReceiveResult request;
            try
            {
                request = await _udp.ReceiveAsync(token);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            if (_queries.Count >= 128)
            {
                continue;
            }

            var id = Interlocked.Increment(ref _nextQuery);
            var query = AnswerAsync(request, token);
            _queries[id] = query;
            _ = query.ContinueWith(completed =>
            {
                _queries.TryRemove(id, out var ignored);
            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
        }
    }

    private async Task AnswerAsync(UdpReceiveResult request, CancellationToken token)
    {
        try
        {
            var response = await QueryAsync(request.Buffer, token);
            await _udp.SendAsync(response, request.RemoteEndPoint, token);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException)
        {
            if (!token.IsCancellationRequested)
            {
                log($"DNS relay query failed: {ex.Message}");
            }
        }
    }

    public async Task<byte[]> QueryAsync(byte[] query, CancellationToken cancellationToken)
    {
        if (query.Length is < 12 or > 4096)
        {
            throw new IOException("DNS datagram length is outside the supported 12–4096 byte range.");
        }

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeout.CancelAfter(TimeSpan.FromSeconds(12));
        await _queryLimit.WaitAsync(timeout.Token);
        try
        {
            using var connection = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true };
            await connection.ConnectAsync(IPAddress.Loopback, socksPort, timeout.Token);
            var stream = connection.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, timeout.Token);
            var method = new byte[2];
            await stream.ReadExactlyAsync(method, timeout.Token);
            if (method[0] != 5 || method[1] != 0)
            {
                throw new IOException("SOCKS server rejected unauthenticated DNS relay.");
            }

            var address = IPAddress.Parse(upstreamAddress).GetAddressBytes();
            var addressType = address.Length == 4 ? (byte)1 : (byte)4;
            var connect = new byte[4 + address.Length + 2];
            connect[0] = 5;
            connect[1] = 1;
            connect[3] = addressType;
            address.CopyTo(connect, 4);
            BinaryPrimitives.WriteUInt16BigEndian(connect.AsSpan(4 + address.Length), 53);
            await stream.WriteAsync(connect, timeout.Token);
            var replyHeader = new byte[4];
            await stream.ReadExactlyAsync(replyHeader, timeout.Token);
            if (replyHeader[1] != 0 || replyHeader[0] != 5)
            {
                throw new IOException($"SOCKS DNS connection failed with status {replyHeader[1]}.");
            }

            var replyAddressLength = replyHeader[3] switch
            {
                1 => 4,
                4 => 16,
                3 => await ReadDomainLengthAsync(stream, timeout.Token),
                _ => 0,
            };
            if (replyAddressLength == 0)
            {
                throw new IOException("SOCKS DNS connection returned an invalid address type.");
            }
            var replyTail = new byte[replyAddressLength + 2];
            await stream.ReadExactlyAsync(replyTail, timeout.Token);

            var length = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)query.Length));
            await stream.WriteAsync(length, timeout.Token);
            await stream.WriteAsync(query, timeout.Token);
            await stream.ReadExactlyAsync(length, timeout.Token);
            var responseLength = BinaryPrimitives.ReadUInt16BigEndian(length);
            if (responseLength is < 12 or > 4096)
            {
                throw new IOException("DNS-over-TCP response length is outside the supported range.");
            }

            var response = new byte[responseLength];
            await stream.ReadExactlyAsync(response, timeout.Token);
            return response;
        }
        finally
        {
            _queryLimit.Release();
        }
    }

    private static async Task<int> ReadDomainLengthAsync(Stream stream, CancellationToken cancellationToken)
    {
        var length = new byte[1];
        await stream.ReadExactlyAsync(length, cancellationToken);
        return length[0];
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _udp.Dispose();
        if (_loop is not null)
        {
            try { await _loop; } catch (OperationCanceledException) { }
        }
        try { await Task.WhenAll(_queries.Values); } catch (Exception) { }
        _queryLimit.Dispose();
        _stop.Dispose();
    }
}
