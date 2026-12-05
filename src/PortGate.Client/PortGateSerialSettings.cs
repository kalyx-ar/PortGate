namespace PortGate.Client;

public enum PortGateParity { None, Odd, Even, Mark, Space }

public enum PortGateStopBits { One = 1, Two = 2 }

public enum PortGateFlowControl { None, RtsCts, XonXoff }

/// <summary>Line settings of a serial device controlled by the agent.</summary>
public sealed record PortGateSerialSettings(
    int BaudRate = 9600,
    int DataBits = 8,
    PortGateParity Parity = PortGateParity.None,
    PortGateStopBits StopBits = PortGateStopBits.One,
    PortGateFlowControl FlowControl = PortGateFlowControl.None)
{
    public bool Dtr { get; init; } = true;
    public bool Rts { get; init; } = true;
}

/// <summary>Device map of the agent configuration (spec/admin-v1.md) ↔ <see cref="PortGateSerialSettings"/>.</summary>
internal static class PortGateDevices
{
    public static PortGateSerialSettings? Serial(SortedDictionary<ulong, object?>? device)
    {
        if (device is null || (device.GetValueOrDefault(0UL) as ulong?) != 0)
            return null;
        return new PortGateSerialSettings(
            (int)(device.GetValueOrDefault(2UL) as ulong? ?? 9600),
            (int)(device.GetValueOrDefault(3UL) as ulong? ?? 8),
            (PortGateParity)(device.GetValueOrDefault(4UL) as ulong? ?? 0),
            (device.GetValueOrDefault(5UL) as ulong?) == 2 ? PortGateStopBits.Two : PortGateStopBits.One,
            (PortGateFlowControl)(device.GetValueOrDefault(6UL) as ulong? ?? 0))
        {
            Dtr = device.GetValueOrDefault(9UL) is not false,
            Rts = device.GetValueOrDefault(10UL) is not false,
        };
    }

    /// <summary>Writes <paramref name="settings"/> into a serial device map, keeping its path.</summary>
    public static void Apply(SortedDictionary<ulong, object?> device, PortGateSerialSettings settings)
    {
        device[2] = (ulong)settings.BaudRate;
        device[3] = (ulong)settings.DataBits;
        device[4] = (ulong)settings.Parity;
        device[5] = (ulong)settings.StopBits;
        device[6] = (ulong)settings.FlowControl;
        device[9] = settings.Dtr;
        device[10] = settings.Rts;
    }
}
