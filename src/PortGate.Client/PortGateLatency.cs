using System.Diagnostics;

namespace PortGate.Client;

public enum PortGateLatencyMode
{
    Quick,
    Extended,
}

public sealed class PortGateLatencyReport
{
    internal PortGateLatencyReport(TimeSpan?[] roundTrips)
    {
        RoundTrips = Array.AsReadOnly(roundTrips);
        var successful = roundTrips.OfType<TimeSpan>().Order().ToArray();
        TimedOut = roundTrips.Length - successful.Length;
        if (successful.Length == 0)
            return;

        Min = successful[0];
        Max = successful[^1];
        var middle = successful.Length / 2;
        Median = successful.Length % 2 == 0 ? (successful[middle - 1] + successful[middle]) / 2 : successful[middle];
        P95 = successful[(int)Math.Ceiling(successful.Length * 0.95) - 1];
    }

    /// <summary>Round trips in send order. A null entry means the reply timed out.</summary>
    public IReadOnlyList<TimeSpan?> RoundTrips { get; }
    public int TimedOut { get; }
    public TimeSpan? Min { get; }
    public TimeSpan? Median { get; }
    public TimeSpan? P95 { get; }
    public TimeSpan? Max { get; }
}

public static class PortGateLatency
{
    /// <summary>Runs the quick preflight or the extended series of spaced samples.</summary>
    public static Task<PortGateLatencyReport> MeasureAsync(PortGateEndpoint agent, string controllerId,
        PortGateLatencyMode mode = PortGateLatencyMode.Quick, CancellationToken cancellationToken = default) => mode switch
    {
        PortGateLatencyMode.Quick => MeasureAsync(agent, controllerId, 3, TimeSpan.FromMilliseconds(500), cancellationToken: cancellationToken),
        PortGateLatencyMode.Extended => MeasureAsync(agent, controllerId, 40, TimeSpan.FromSeconds(2), TimeSpan.FromMilliseconds(250), cancellationToken),
        _ => throw new ArgumentOutOfRangeException(nameof(mode)),
    };
    /// <summary>Measures Link round trips on a dedicated connection, including transport and agent processing time.</summary>
    /// <remarks>TCP/TLS setup is outside the samples. The probe uses the control channel after the controller sends its Link Hello.</remarks>
    public static async Task<PortGateLatencyReport> MeasureAsync(PortGateEndpoint agent, string controllerId,
        int samples, TimeSpan? sampleTimeout = null, TimeSpan? sampleInterval = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(agent);
        ArgumentException.ThrowIfNullOrWhiteSpace(controllerId);
        ArgumentOutOfRangeException.ThrowIfLessThan(samples, 1);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(samples, 100);
        var timeout = sampleTimeout ?? TimeSpan.FromSeconds(2);
        if (timeout <= TimeSpan.Zero || timeout > TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(sampleTimeout), "Sample timeout must be positive and at most 30 seconds.");

        var interval = sampleInterval ?? TimeSpan.Zero;
        if (interval < TimeSpan.Zero || interval > TimeSpan.FromSeconds(30))
            throw new ArgumentOutOfRangeException(nameof(sampleInterval), "Sample interval must be between zero and 30 seconds.");

        using var connectionDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        connectionDeadline.CancelAfter(agent.ConnectTimeout);
        var stream = await agent.ConnectAsync(connectionDeadline.Token).ConfigureAwait(false);
        await using (stream.ConfigureAwait(false))
        {
            var decoder = new LinkDecoder();
            var units = new List<LinkUnit>();
            await PortGateChannel.ReceiveAsync(stream, decoder, units, LinkType.Hello, connectionDeadline.Token).ConfigureAwait(false);
            var capabilities = await PortGateChannel.ReceiveAsync(stream, decoder, units, LinkType.Capabilities, connectionDeadline.Token).ConfigureAwait(false);
            if (capabilities.Map()?.GetValueOrDefault(2UL) is not true)
                throw new PortGateException("PORTGATE-LATENCY-UNSUPPORTED", "the agent does not advertise a Link latency probe");

            await PortGateChannel.WriteAsync(stream, LinkUnit.Control(LinkType.Hello, 0, LinkCbor.Map((0, 1UL), (1, "controller"), (2, controllerId))),
                connectionDeadline.Token).ConfigureAwait(false);
            return await SampleAsync(stream, decoder, units, samples, timeout, interval, cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task<PortGateLatencyReport> SampleAsync(Stream stream, LinkDecoder decoder, List<LinkUnit> units,
        int samples, TimeSpan timeout, TimeSpan interval, CancellationToken cancellationToken)
    {
        var buffer = new byte[4096];
        var roundTrips = new TimeSpan?[samples];
        for (var sample = 0; sample < samples; sample++)
        {
            if (sample > 0 && interval > TimeSpan.Zero)
                await Task.Delay(interval, cancellationToken).ConfigureAwait(false);

            var id = (ulong)(sample + 1);
            var probe = LinkUnit.Control(LinkType.LatencyProbe, 0, LinkCbor.Map((0, id)));
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(timeout);
            var started = Stopwatch.GetTimestamp();
            try
            {
                await PortGateChannel.WriteAsync(stream, probe, deadline.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested)
            {
                throw new PortGateException("PORTGATE-LATENCY-SEND-TIMEOUT", "timed out sending the probe");
            }

            try
            {
                await WaitForReplyAsync(stream, decoder, units, buffer, id, deadline.Token).ConfigureAwait(false);
                roundTrips[sample] = Stopwatch.GetElapsedTime(started);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && deadline.IsCancellationRequested)
            {
                // A late reply remains distinguishable by its request id.
            }
        }

        cancellationToken.ThrowIfCancellationRequested();
        return new(roundTrips);
    }

    private static async Task WaitForReplyAsync(Stream stream, LinkDecoder decoder, List<LinkUnit> units, byte[] buffer,
        ulong id, CancellationToken cancellationToken)
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var received = false;
            foreach (var unit in units)
            {
                if (unit.Type == LinkType.Error && unit.Channel == 0)
                    throw new PortGateException(unit.Map()?.GetValueOrDefault(0UL) as string ?? "PORTGATE-CH-AGENT-ERROR", "agent rejected the latency probe");
                if (unit.Type == LinkType.LatencyReply && unit.Channel == 0 && unit.Map()?.GetValueOrDefault(0UL) is ulong replyId && replyId == id)
                    received = true;
            }

            units.Clear();
            if (received)
                return;
            var count = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (count == 0)
                throw new IOException("Agent closed the connection during the latency probe.");
            if (decoder.Feed(buffer.AsSpan(0, count), units) != LinkDecodeError.None)
                throw new PortGateException("PORTGATE-CH-BAD-UNIT", decoder.Error.ToString());
        }
    }
}
