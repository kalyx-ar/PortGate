using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using Xunit;

namespace PortGate.Client.Tests;

public sealed class PortGateLatencyTests
{
    [Fact]
    public async Task Measures_round_trips_after_identifying_as_a_controller()
    {
        var result = await RunAsync(async (stream, token) =>
        {
            await AnnounceAsync(stream, supported: true, token);
            var hello = await ReadAsync(stream, token);
            Assert.Equal(LinkType.Hello, hello.Type);
            Assert.Equal("test-controller", hello.Map()![2UL]);

            for (ulong id = 1; id <= 4; id++)
            {
                await AssertProbeAsync(stream, id, token);
                await ReplyAsync(stream, id, token);
            }
        }, samples: 4);

        Assert.Equal(0, result.TimedOut);
        var ordered = result.RoundTrips.Select(rtt => Assert.IsType<TimeSpan>(rtt)).Order().ToArray();
        Assert.Equal(ordered[0], result.Min);
        Assert.Equal((ordered[1] + ordered[2]) / 2, result.Median);
        Assert.Equal(ordered[^1], result.P95);
        Assert.Equal(ordered[^1], result.Max);
    }

    [Fact]
    public async Task A_late_reply_cannot_complete_the_next_sample()
    {
        var result = await RunAsync(async (stream, token) =>
        {
            await AnnounceAsync(stream, supported: true, token);
            Assert.Equal(LinkType.Hello, (await ReadAsync(stream, token)).Type);
            await AssertProbeAsync(stream, 1, token);
            await AssertProbeAsync(stream, 2, token);
            await ReplyAsync(stream, 1, token);

            await AssertProbeAsync(stream, 3, token);
            await ReplyAsync(stream, 3, token);
        }, samples: 3, timeout: TimeSpan.FromMilliseconds(500));

        Assert.Equal(2, result.TimedOut);
        Assert.Null(result.RoundTrips[0]);
        Assert.Null(result.RoundTrips[1]);
        Assert.Equal(result.RoundTrips[2], result.Min);
        Assert.Equal(result.Min, result.P95);
    }

    [Fact]
    public async Task All_timeouts_have_no_latency_statistics()
    {
        var result = await RunAsync(async (stream, token) =>
        {
            await AnnounceAsync(stream, supported: true, token);
            await ReadAsync(stream, token);
            await AssertProbeAsync(stream, 1, token);
            Assert.Equal(0, await stream.ReadAsync(new byte[1], token));
        }, samples: 1, timeout: TimeSpan.FromMilliseconds(500));

        Assert.Equal(1, result.TimedOut);
        Assert.Null(Assert.Single(result.RoundTrips));
        Assert.Null(result.Median);
        Assert.Null(result.P95);
    }

    [Fact]
    public async Task A_legacy_agent_is_reported_as_unsupported_and_receives_no_probe()
    {
        var failure = await Assert.ThrowsAsync<PortGateException>(() => RunAsync(async (stream, token) =>
        {
            await AnnounceAsync(stream, supported: false, token);
            Assert.Equal(0, await stream.ReadAsync(new byte[1], token));
        }, samples: 1));

        Assert.Equal("PORTGATE-LATENCY-UNSUPPORTED", failure.Code);
    }

    [Fact]
    public async Task Controller_refusals_are_not_counted_as_timeouts()
    {
        var failure = await Assert.ThrowsAsync<PortGateException>(() => RunAsync(async (stream, token) =>
        {
            await AnnounceAsync(stream, supported: true, token);
            await ReadAsync(stream, token);
            await AssertProbeAsync(stream, 1, token);
            await WriteAsync(stream, LinkType.Error, LinkCbor.Map((0, "PORTGATE-IDENTITY-MISMATCH")), token);
        }, samples: 1));

        Assert.Equal("PORTGATE-IDENTITY-MISMATCH", failure.Code);
    }

    [Fact]
    public async Task Caller_cancellation_interrupts_an_outstanding_sample()
    {
        using var cancellation = new CancellationTokenSource();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => RunAsync(async (stream, token) =>
        {
            await AnnounceAsync(stream, supported: true, token);
            await ReadAsync(stream, token);
            await AssertProbeAsync(stream, 1, token);
            await cancellation.CancelAsync();
            Assert.Equal(0, await stream.ReadAsync(new byte[1], token));
        }, samples: 1, cancellationToken: cancellation.Token));
    }

    [Theory]
    [InlineData(PortGateLatencyMode.Quick, 3, 0)]
    [InlineData(PortGateLatencyMode.Extended, 40, 9000)]
    public async Task Presets_use_their_sample_count_and_duration(PortGateLatencyMode mode, int expected, int minimumMs)
    {
        var clock = Stopwatch.StartNew();
        var result = await RunAsync(async (stream, token) =>
        {
            await AnnounceAsync(stream, supported: true, token);
            await ReadAsync(stream, token);
            for (ulong id = 1; id <= (ulong)expected; id++)
            {
                await AssertProbeAsync(stream, id, token);
                await ReplyAsync(stream, id, token);
            }
        }, (endpoint, token) => PortGateLatency.MeasureAsync(endpoint, "test-controller", mode, token));

        Assert.Equal(expected, result.RoundTrips.Count);
        Assert.Equal(0, result.TimedOut);
        Assert.True(clock.ElapsedMilliseconds >= minimumMs);
    }

    private static async Task<PortGateLatencyReport> RunAsync(Func<NetworkStream, CancellationToken, Task> script, int samples,
        TimeSpan? timeout = null, CancellationToken cancellationToken = default)
    {
        return await RunAsync(script, (endpoint, token) =>
            PortGateLatency.MeasureAsync(endpoint, "test-controller", samples, timeout, cancellationToken: token), cancellationToken);
    }

    private static async Task<PortGateLatencyReport> RunAsync(Func<NetworkStream, CancellationToken, Task> script,
        Func<PortGateEndpoint, CancellationToken, Task<PortGateLatencyReport>> measure, CancellationToken cancellationToken = default)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var testDeadline = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(testDeadline.Token, cancellationToken);
        var server = ServeAsync();
        var report = measure(new("127.0.0.1", ((IPEndPoint)listener.LocalEndpoint).Port), linked.Token);

        await Task.WhenAll(report, server);
        return await report;

        async Task ServeAsync()
        {
            using var client = await listener.AcceptTcpClientAsync(testDeadline.Token);
            await script(client.GetStream(), testDeadline.Token);
        }
    }

    private static async Task AnnounceAsync(Stream stream, bool supported, CancellationToken token)
    {
        await WriteAsync(stream, LinkType.Hello, LinkCbor.Map((0, 1UL), (1, "agent"), (2, "test-agent")), token);
        var capabilities = LinkCbor.Map((0, new List<object?>()));
        if (supported)
            capabilities[2] = true;
        await WriteAsync(stream, LinkType.Capabilities, capabilities, token);
    }

    private static Task ReplyAsync(Stream stream, ulong id, CancellationToken token) =>
        WriteAsync(stream, LinkType.LatencyReply, LinkCbor.Map((0, id)), token);

    private static Task WriteAsync(Stream stream, LinkType type, SortedDictionary<ulong, object?> payload, CancellationToken token) =>
        stream.WriteAsync(LinkUnit.Control(type, 0, payload).Encode(), token).AsTask();

    private static async Task AssertProbeAsync(Stream stream, ulong id, CancellationToken token)
    {
        var probe = await ReadAsync(stream, token);
        Assert.Equal(LinkType.LatencyProbe, probe.Type);
        Assert.Equal(0, probe.Channel);
        Assert.Equal(id, probe.Map()![0UL]);
    }

    private static async Task<LinkUnit> ReadAsync(Stream stream, CancellationToken token)
    {
        var header = new byte[LinkUnit.HeaderSize];
        await stream.ReadExactlyAsync(header, token);
        var channel = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(6));
        var flags = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(4));
        var bytes = new byte[BinaryPrimitives.ReadUInt32BigEndian(header.AsSpan(8))];
        await stream.ReadExactlyAsync(bytes, token);
        return new((LinkType)header[3], flags, channel, bytes);
    }
}
