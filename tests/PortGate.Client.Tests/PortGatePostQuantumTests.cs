using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Xunit;

namespace PortGate.Client.Tests;

/// <summary>EDC #712, PortGate #3: the post-quantum layer of Link, against an agent written here from the spec (spec/link-v1.md § Post-quantum layer),
/// independent of the SDK's own code, and against the vectors the native agent checks (conformance/link-v1/pq-vectors.txt).</summary>
public sealed class PortGatePostQuantumTests
{
    private static readonly byte[] Label = "portgate-pq/1"u8.ToArray();

    [Fact]
    public void The_spec_derivation_matches_the_shared_vectors()
    {
        var vectors = File.ReadAllLines(Path.Combine(RepositoryRoot(), "conformance", "link-v1", "pq-vectors.txt"))
            .Where(line => line.Length > 0 && line[0] != '#').Select(line => line.Split(' ', 2)).ToDictionary(parts => parts[0], parts => parts[1]);
        var secret = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        var (c2a, a2c) = Derive(secret, Fill(16, 0xAA), Fill(1184, 0x01), Fill(1088, 0x02));
        Assert.Equal(vectors["pq-key-controller-to-agent"], Convert.ToHexStringLower(c2a));
        Assert.Equal(vectors["pq-key-agent-to-controller"], Convert.ToHexStringLower(a2c));
        Assert.Equal(vectors["pq-record-controller-seq1-PortGate"], Convert.ToHexStringLower(Seal(c2a, 0, 1, "PortGate"u8)));
    }

    [Fact]
    public async Task A_dialed_TLS_connection_becomes_hybrid_when_the_agent_offers_it()
    {
        if (!MLKem.IsSupported) return; // Windows 11 24H2+ or OpenSSL 3.5+: nothing to negotiate elsewhere.
        byte[]? openedHello = null, openedHeartbeat = null;
        var protection = await RunAsync(offer: true, PortGatePostQuantumMode.Prefer, async (stream, epoch, token) =>
        {
            var offer = await ReadUnitAsync(stream, token);
            Assert.Equal(LinkType.PqOffer, offer.Type);
            Assert.Equal(1UL, offer.Map()![0UL]);
            var encapsulationKey = Assert.IsType<byte[]>(offer.Map()![1UL]);
            using var key = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, encapsulationKey);
            key.Encapsulate(out var ciphertext, out var secret);
            await WriteUnitAsync(stream, LinkUnit.Control(LinkType.PqAccept, 0, LinkCbor.Map((0, 1UL), (1, ciphertext))), token);
            var (c2a, _) = Derive(secret, epoch, encapsulationKey, ciphertext);
            // Everything the controller sends now is sealed: its Hello (record 0), then a heartbeat (record 1).
            openedHello = await OpenAsync(stream, c2a, 0, token);
            openedHeartbeat = await OpenAsync(stream, c2a, 1, token);
        });
        Assert.Equal(PortGateLinkProtection.Hybrid, protection);
        var decoder = new LinkDecoder();
        var units = new List<LinkUnit>();
        decoder.Feed(openedHello, units);
        decoder.Feed(openedHeartbeat, units);
        Assert.Equal(LinkType.Hello, units[0].Type);
        Assert.Equal("test-controller", units[0].Map()![2UL]);
        Assert.Equal(LinkType.Heartbeat, units[1].Type);
    }

    [Fact]
    public async Task Without_the_offer_prefer_stays_classic_and_require_refuses()
    {
        var protection = await RunAsync(offer: false, PortGatePostQuantumMode.Prefer, async (stream, _, token) =>
        {
            var hello = await ReadUnitAsync(stream, token);
            Assert.Equal(LinkType.Hello, hello.Type); // in the clear of TLS: no layer
        });
        Assert.Equal(PortGateLinkProtection.Classic, protection);

        var refused = await Assert.ThrowsAsync<PortGateException>(() => RunAsync(offer: false, PortGatePostQuantumMode.Require, (_, _, _) => Task.CompletedTask));
        Assert.Equal("PORTGATE-CH-PQ-REQUIRED", refused.Code);
    }

    [Fact]
    public async Task Off_keeps_the_earlier_handshake_even_when_offered()
    {
        var protection = await RunAsync(offer: true, PortGatePostQuantumMode.Off, async (stream, _, token) =>
            Assert.Equal(LinkType.Hello, (await ReadUnitAsync(stream, token)).Type));
        Assert.Equal(PortGateLinkProtection.Classic, protection);
    }

    // The agent of the test: TLS on loopback, Hello (field 6 when it offers the layer) and Capabilities, then the script.
    private static async Task<PortGateLinkProtection> RunAsync(bool offer, PortGatePostQuantumMode mode, Func<Stream, byte[], CancellationToken, Task> script)
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var certificate = Certificate();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var epoch = RandomNumberGenerator.GetBytes(16);
        var agent = Task.Run(async () =>
        {
            using var client = await listener.AcceptTcpClientAsync(timeout.Token);
            await using var tls = new SslStream(client.GetStream());
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = certificate, EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 },
                timeout.Token);
            var hello = LinkCbor.Map((0, 1UL), (1, "agent"), (2, "pq-agent"), (3, epoch), (4, "test"), (5, 65536UL));
            if (offer) hello[6] = 1UL;
            await WriteUnitAsync(tls, LinkUnit.Control(LinkType.Hello, 0, hello), timeout.Token);
            await WriteUnitAsync(tls, LinkUnit.Control(LinkType.Capabilities, 0,
                LinkCbor.Map((0, new List<object?> { LinkCbor.Map((0, "p1"), (1, "i1"), (2, 1UL), (3, 0UL), (4, false), (5, 16384UL)) }))), timeout.Token);
            await script(tls, epoch, timeout.Token);
        });
        var endpoint = new PortGateEndpoint("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port)
        {
            Tls = new SslClientAuthenticationOptions { TargetHost = "localhost", RemoteCertificateValidationCallback = (_, _, _, _) => true }
        };
        var options = new PortGateOptions("test-controller", "p1") { PostQuantum = mode, HeartbeatInterval = TimeSpan.FromMilliseconds(100) };
        try
        {
            await using var channel = await PortGateChannel.ConnectAsync(endpoint, options, timeout.Token);
            await agent;
            return channel.Protection;
        }
        catch
        {
            listener.Stop();
            try { await agent; } catch (Exception) { /* the agent's side ends with the refused connection */ }
            throw;
        }
    }

    private static (byte[] C2A, byte[] A2C) Derive(byte[] secret, byte[] epoch, byte[] encapsulationKey, byte[] ciphertext)
    {
        var salt = SHA256.HashData([.. Label, .. epoch, .. encapsulationKey, .. ciphertext]);
        return (HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Encoding.ASCII.GetBytes("portgate-pq/1 controller->agent")),
            HKDF.DeriveKey(HashAlgorithmName.SHA256, secret, 32, salt, Encoding.ASCII.GetBytes("portgate-pq/1 agent->controller")));
    }

    private static byte[] Aad(byte direction, uint length)
    {
        var aad = new byte[Label.Length + 5];
        Label.CopyTo(aad, 0);
        aad[Label.Length] = direction;
        BinaryPrimitives.WriteUInt32BigEndian(aad.AsSpan(Label.Length + 1), length);
        return aad;
    }

    private static byte[] Nonce(ulong sequence)
    {
        var nonce = new byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), sequence);
        return nonce;
    }

    private static byte[] Seal(byte[] key, byte direction, ulong sequence, ReadOnlySpan<byte> plain)
    {
        var length = (uint)plain.Length + 16;
        var record = new byte[4 + length];
        BinaryPrimitives.WriteUInt32BigEndian(record, length);
        using var aes = new AesGcm(key, 16);
        aes.Encrypt(Nonce(sequence), plain, record.AsSpan(4, plain.Length), record.AsSpan(4 + plain.Length), Aad(direction, length));
        return record;
    }

    private static async Task<byte[]> OpenAsync(Stream stream, byte[] key, ulong sequence, CancellationToken token)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, token);
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        var body = new byte[length];
        await stream.ReadExactlyAsync(body, token);
        var plain = new byte[length - 16];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(Nonce(sequence), body.AsSpan(0, plain.Length), body.AsSpan(plain.Length), plain, Aad(0, length));
        return plain;
    }

    private static async Task<LinkUnit> ReadUnitAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[12];
        await stream.ReadExactlyAsync(header, token);
        var payload = new byte[BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(8))];
        await stream.ReadExactlyAsync(payload, token);
        var units = new List<LinkUnit>();
        new LinkDecoder().Feed([.. header, .. payload], units);
        return Assert.Single(units);
    }

    private static async Task WriteUnitAsync(Stream stream, LinkUnit unit, CancellationToken token)
    {
        await stream.WriteAsync(unit.Encode(), token);
        await stream.FlushAsync(token);
    }

    private static X509Certificate2 Certificate()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddHours(1));
        return X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pfx), null);
    }

    private static byte[] Fill(int size, byte value) => Enumerable.Repeat(value, size).ToArray();

    private static string RepositoryRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
            if (File.Exists(Path.Combine(directory.FullName, "PortGate.slnx"))) return directory.FullName;
        throw new DirectoryNotFoundException("PortGate.slnx");
    }
}
