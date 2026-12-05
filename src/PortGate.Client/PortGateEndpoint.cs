using System.Net.Security;
using System.Net.Sockets;

namespace PortGate.Client;

/// <summary>TCP endpoint for a PortGate agent, with optional TLS.</summary>
public sealed record PortGateEndpoint(string Host, int Port)
{
    public SslClientAuthenticationOptions? Tls { get; init; }
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(10);

    internal async Task<Stream> ConnectAsync(CancellationToken cancellationToken)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(ConnectTimeout);
            await socket.ConnectAsync(Host, Port, timeout.Token).ConfigureAwait(false);
        }
        catch
        {
            socket.Dispose();
            throw;
        }

        return await OpenStreamAsync(socket,
            Tls is { } tls ? (stream, token) => stream.AuthenticateAsClientAsync(tls, token) : null,
            cancellationToken).ConfigureAwait(false);
    }

    internal static async Task<Stream> OpenStreamAsync(Socket socket, Func<SslStream, CancellationToken, Task>? authenticate,
        CancellationToken cancellationToken)
    {
        Stream? stream = null;
        try
        {
            socket.NoDelay = true;
            stream = new NetworkStream(socket, ownsSocket: true);
            if (authenticate is null)
                return stream;

            var secure = new SslStream(stream);
            stream = secure;
            await authenticate(secure, cancellationToken).ConfigureAwait(false);
            return secure;
        }
        catch
        {
            if (stream is not null)
                await stream.DisposeAsync().ConfigureAwait(false);
            else
                socket.Dispose();
            throw;
        }
    }
}
