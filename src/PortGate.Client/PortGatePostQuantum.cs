using System.Buffers.Binary;
using System.Net.Security;
using System.Security.Cryptography;
using System.Text;

namespace PortGate.Client;

/// <summary>Whether a dialed Link connection uses the post-quantum layer (EDC #712, spec/link-v1.md § Post-quantum layer).</summary>
public enum PortGatePostQuantumMode
{
    /// <summary>Never: the connection is protected by TLS alone.</summary>
    Off,
    /// <summary>When the agent offers it and this platform has ML-KEM (Windows 11 24H2 or later, Linux with OpenSSL 3.5 or later); otherwise TLS alone.</summary>
    Prefer,
    /// <summary>Always: a connection where the layer cannot be used is refused with <c>PORTGATE-CH-PQ-REQUIRED</c>.</summary>
    Require
}

/// <summary>The protection a Link connection reached: <see cref="Hybrid"/> when TLS and the post-quantum layer both protect it.</summary>
public enum PortGateLinkProtection
{
    Plain,
    Classic,
    Hybrid
}

/// <summary>The post-quantum layer of Link (EDC #712): ML-KEM-768 agreed inside TLS, then every unit sealed in AES-256-GCM records. Keys come from
/// HKDF-SHA256 of the shared secret, with the SHA-256 of the label, the agent epoch, the encapsulation key and the ciphertext as salt.</summary>
internal static class PostQuantumLayer
{
    public const ulong Suite = 1;
    public const int MaxRecordPlain = 16384, TagBytes = 16;
    public const byte ControllerToAgent = 0, AgentToController = 1;
    private static readonly byte[] Label = "portgate-pq/1"u8.ToArray();

    public static bool Supported => MLKem.IsSupported;

    public static (byte[] ControllerToAgent, byte[] AgentToController) DeriveKeys(ReadOnlySpan<byte> sharedSecret, ReadOnlySpan<byte> epoch,
        ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> ciphertext)
    {
        var transcript = new byte[Label.Length + epoch.Length + encapsulationKey.Length + ciphertext.Length];
        Label.CopyTo(transcript, 0);
        epoch.CopyTo(transcript.AsSpan(Label.Length));
        encapsulationKey.CopyTo(transcript.AsSpan(Label.Length + epoch.Length));
        ciphertext.CopyTo(transcript.AsSpan(Label.Length + epoch.Length + encapsulationKey.Length));
        var salt = SHA256.HashData(transcript);
        var c2a = HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret.ToArray(), 32, salt, Encoding.ASCII.GetBytes("portgate-pq/1 controller->agent"));
        var a2c = HKDF.DeriveKey(HashAlgorithmName.SHA256, sharedSecret.ToArray(), 32, salt, Encoding.ASCII.GetBytes("portgate-pq/1 agent->controller"));
        return (c2a, a2c);
    }

    private static void Nonce(ulong sequence, Span<byte> nonce)
    {
        nonce[..4].Clear();
        BinaryPrimitives.WriteUInt64BigEndian(nonce[4..], sequence);
    }

    private static byte[] Aad(byte direction, uint length)
    {
        var aad = new byte[Label.Length + 5];
        Label.CopyTo(aad, 0);
        aad[Label.Length] = direction;
        BinaryPrimitives.WriteUInt32BigEndian(aad.AsSpan(Label.Length + 1), length);
        return aad;
    }

    /// <summary>A record: the length of ciphertext and tag (4 bytes, big-endian), the ciphertext and the tag.</summary>
    public static byte[] Seal(AesGcm aes, byte direction, ulong sequence, ReadOnlySpan<byte> plain)
    {
        if (plain.Length is 0 or > MaxRecordPlain)
            throw new ArgumentOutOfRangeException(nameof(plain));
        var length = (uint)(plain.Length + TagBytes);
        var record = new byte[4 + length];
        BinaryPrimitives.WriteUInt32BigEndian(record, length);
        Span<byte> nonce = stackalloc byte[12];
        Nonce(sequence, nonce);
        aes.Encrypt(nonce, plain, record.AsSpan(4, plain.Length), record.AsSpan(4 + plain.Length, TagBytes), Aad(direction, length));
        return record;
    }

    /// <summary>Opens a record body (ciphertext and tag) whose header said <paramref name="length"/>; a change is a CryptographicException.</summary>
    public static byte[] Open(AesGcm aes, byte direction, ulong sequence, uint length, ReadOnlySpan<byte> body)
    {
        if (length is <= TagBytes or > MaxRecordPlain + TagBytes || body.Length != length)
            throw new PortGateException("PORTGATE-CH-PQ-RECORD", "post-quantum record out of range");
        var plain = new byte[length - TagBytes];
        Span<byte> nonce = stackalloc byte[12];
        Nonce(sequence, nonce);
        aes.Decrypt(nonce, body[..plain.Length], body[plain.Length..], plain, Aad(direction, length));
        return plain;
    }

    /// <summary>Asks the agent for the layer: reads its Hello (it speaks first on a dialed connection), and when it offers the suite and this platform has
    /// ML-KEM, sends PqOffer, waits for PqAccept and returns the sealed stream. Returns the inner stream unchanged when the layer is not used.</summary>
    public static async Task<(Stream Stream, PortGateLinkProtection Protection)> NegotiateAsync(Stream stream, LinkDecoder decoder, List<LinkUnit> units,
        PortGatePostQuantumMode mode, Func<Stream, LinkDecoder, List<LinkUnit>, LinkType, CancellationToken, Task<LinkUnit>> receive,
        Func<Stream, LinkUnit, CancellationToken, Task> write, CancellationToken cancellationToken)
    {
        var protection = stream is SslStream ? PortGateLinkProtection.Classic : PortGateLinkProtection.Plain;
        if (mode == PortGatePostQuantumMode.Off)
            return (stream, protection);
        var hello = await receive(stream, decoder, units, LinkType.Hello, cancellationToken).ConfigureAwait(false);
        // Put it back: the channel reads it as before.
        units.Insert(0, hello);
        var map = hello.Map();
        var offered = protection == PortGateLinkProtection.Classic && map?.GetValueOrDefault(6UL) as ulong? == Suite;
        if (!offered || !Supported)
        {
            if (mode == PortGatePostQuantumMode.Require)
                throw new PortGateException("PORTGATE-CH-PQ-REQUIRED", !offered
                    ? "the agent does not offer the post-quantum layer on this connection"
                    : "this platform has no ML-KEM (Windows 11 24H2 or later, or OpenSSL 3.5 or later)");
            return (stream, protection);
        }
        var epoch = map?.GetValueOrDefault(3UL) as byte[] ?? [];
        using var key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        var encapsulationKey = key.ExportEncapsulationKey();
        await write(stream, LinkUnit.Control(LinkType.PqOffer, 0, LinkCbor.Map((0, Suite), (1, encapsulationKey))), cancellationToken).ConfigureAwait(false);
        var accept = await receive(stream, decoder, units, LinkType.PqAccept, cancellationToken).ConfigureAwait(false);
        if (accept.Map()?.GetValueOrDefault(0UL) as ulong? != Suite || accept.Map()?.GetValueOrDefault(1UL) is not byte[] { Length: 1088 } ciphertext)
            throw new PortGateException("PORTGATE-CH-PQ-BAD-ACCEPT", "the agent answered with another suite or a malformed ciphertext");
        var secret = key.Decapsulate(ciphertext);
        try
        {
            var (c2a, a2c) = DeriveKeys(secret, epoch, encapsulationKey, ciphertext);
            // Whatever the agent sent after PqAccept is already sealed: the layer reads it first.
            return (new PostQuantumStream(stream, c2a, a2c, decoder.TakeBuffered()), PortGateLinkProtection.Hybrid);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }
}

/// <summary>The controller side of the post-quantum layer: seals what it writes (direction 0) and opens what it reads (direction 1). Owns the inner
/// stream. Writes are serialized by the channel; reads come from its single read loop.</summary>
internal sealed class PostQuantumStream : Stream
{
    private readonly Stream _inner;
    private readonly AesGcm _send, _receive;
    private readonly List<byte> _wire;
    private byte[] _plain = [];
    private int _plainOffset;
    private ulong _sent, _received;

    public PostQuantumStream(Stream inner, byte[] sendKey, byte[] receiveKey, byte[] alreadyRead)
    {
        _inner = inner;
        _send = new AesGcm(sendKey, PostQuantumLayer.TagBytes);
        _receive = new AesGcm(receiveKey, PostQuantumLayer.TagBytes);
        CryptographicOperations.ZeroMemory(sendKey);
        CryptographicOperations.ZeroMemory(receiveKey);
        _wire = [.. alreadyRead];
    }

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
    public override void SetLength(long value) => throw new NotSupportedException();
    public override void Flush() => _inner.Flush();
    public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

    public override int Read(byte[] buffer, int offset, int count) => ReadAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        var chunk = new byte[16 * 1024];
        while (true)
        {
            if (_plainOffset < _plain.Length)
            {
                var take = Math.Min(buffer.Length, _plain.Length - _plainOffset);
                _plain.AsMemory(_plainOffset, take).CopyTo(buffer);
                _plainOffset += take;
                return take;
            }
            if (_wire.Count >= 4)
            {
                var header = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(_wire);
                var length = BinaryPrimitives.ReadUInt32BigEndian(header);
                if (length is <= PostQuantumLayer.TagBytes or > PostQuantumLayer.MaxRecordPlain + PostQuantumLayer.TagBytes)
                    throw new PortGateException("PORTGATE-CH-PQ-RECORD", "post-quantum record out of range");
                if (_wire.Count >= 4 + length)
                {
                    if (_received == ulong.MaxValue)
                        throw new PortGateException("PORTGATE-CH-PQ-RECORD", "post-quantum sequence exhausted");
                    _plain = PostQuantumLayer.Open(_receive, PostQuantumLayer.AgentToController, _received++, length, header.Slice(4, (int)length));
                    _plainOffset = 0;
                    _wire.RemoveRange(0, 4 + (int)length);
                    continue;
                }
            }
            var count = await _inner.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
            if (count == 0)
                return 0;
            _wire.AddRange(chunk.AsSpan(0, count));
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count) => WriteAsync(buffer.AsMemory(offset, count)).AsTask().GetAwaiter().GetResult();

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        for (var offset = 0; offset < buffer.Length;)
        {
            var take = Math.Min(PostQuantumLayer.MaxRecordPlain, buffer.Length - offset);
            if (_sent == ulong.MaxValue)
                throw new PortGateException("PORTGATE-CH-PQ-RECORD", "post-quantum sequence exhausted");
            var record = PostQuantumLayer.Seal(_send, PostQuantumLayer.ControllerToAgent, _sent++, buffer.Span.Slice(offset, take));
            await _inner.WriteAsync(record, cancellationToken).ConfigureAwait(false);
            offset += take;
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _send.Dispose();
            _receive.Dispose();
            _inner.Dispose();
        }
        base.Dispose(disposing);
    }

    public override async ValueTask DisposeAsync()
    {
        _send.Dispose();
        _receive.Dispose();
        await _inner.DisposeAsync().ConfigureAwait(false);
        await base.DisposeAsync().ConfigureAwait(false);
    }
}
