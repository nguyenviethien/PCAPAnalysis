using System.Collections.ObjectModel;
using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Reflection;
using PacketDotNet;
using SharpPcap;
using SharpPcap.LibPcap;

namespace WiresharkPackageAnalyzer;

public sealed class PcapFieldMapper
{
    private const int MaxPackets = 100_000;

    public CaptureLoadResult Load(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("Nhap duong dan file .pcap/.pcapng.", nameof(filePath));
        }

        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException("Khong tim thay file PCAP.", filePath);
        }

        var packets = new ObservableCollection<PacketSummaryRow>();
        long totalBytes = 0;

        using var reader = new CaptureFileReaderDevice(filePath);
        reader.Open();

        PacketCapture packetCapture;
        var number = 0;
        while (reader.GetNextPacket(out packetCapture) == GetPacketStatus.PacketRead)
        {
            number++;
            if (number > MaxPackets)
            {
                break;
            }

            var row = MapPacket(number, packetCapture);
            totalBytes += row.Length;
            packets.Add(row);
        }

        return new CaptureLoadResult
        {
            FilePath = filePath,
            PacketCount = packets.Count,
            TotalBytes = totalBytes,
            Packets = packets,
        };
    }

    private static PacketSummaryRow MapPacket(int number, PacketCapture packetCapture)
    {
        var capture = packetCapture.GetPacket();
        var data = packetCapture.Data.ToArray();
        var fields = new ObservableCollection<FieldMappingRow>
        {
            Field("Frame", "Number", number),
            Field("Frame", "Timestamp", capture.Timeval.Date.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss.ffffff", CultureInfo.InvariantCulture)),
            Field("Frame", "Length", $"{data.Length} bytes"),
            Field("Frame", "OriginalPacketLength", $"{capture.PacketLength} bytes"),
            Field("Frame", "LinkLayerType", capture.LinkLayerType),
        };

        Packet? parsedPacket = null;
        try
        {
            parsedPacket = Packet.ParsePacket(capture.LinkLayerType, data);
        }
        catch (Exception exc)
        {
            fields.Add(Field("Parser", "Error", exc.Message));
        }

        var protocols = new List<string>();
        if (parsedPacket is not null)
        {
            foreach (var layer in EnumerateLayers(parsedPacket))
            {
                protocols.Add(CleanLayerName(layer.GetType().Name));
                AddLayerFields(fields, layer);
            }
        }

        fields.Add(Field("Raw", "HexPreview", HexPreview(data, 256), data.Length > 256 ? "First 256 bytes" : "Full packet"));
        fields.Add(Field("Raw", "AsciiPreview", AsciiPreview(data, 256), data.Length > 256 ? "First 256 bytes" : "Full packet"));

        var endpoint = EndpointSummary(parsedPacket);
        return new PacketSummaryRow
        {
            Number = number,
            Timestamp = capture.Timeval.Date.ToLocalTime().ToString("HH:mm:ss.ffffff", CultureInfo.InvariantCulture),
            Protocols = protocols.Count == 0 ? capture.LinkLayerType.ToString() : string.Join(" / ", protocols.Distinct()),
            Source = endpoint.Source,
            Destination = endpoint.Destination,
            Length = data.Length,
            Summary = parsedPacket?.ToString() ?? "Unparsed packet",
            Fields = fields,
        };
    }

    private static IEnumerable<Packet> EnumerateLayers(Packet packet)
    {
        for (var current = packet; current is not null; current = current.PayloadPacket)
        {
            yield return current;
        }
    }

    private static void AddLayerFields(Collection<FieldMappingRow> rows, Packet packet)
    {
        var layerName = CleanLayerName(packet.GetType().Name);
        rows.Add(Field(layerName, "HeaderLength", $"{packet.HeaderData?.Length ?? 0} bytes"));
        rows.Add(Field(layerName, "PayloadLength", $"{packet.PayloadData?.Length ?? 0} bytes"));

        var properties = packet.GetType()
            .GetProperties(BindingFlags.Instance | BindingFlags.Public)
            .Where(item => item.GetIndexParameters().Length == 0)
            .OrderBy(item => item.Name, StringComparer.Ordinal);

        foreach (var property in properties)
        {
            if (property.Name is nameof(Packet.ParentPacket) or nameof(Packet.PayloadPacket))
            {
                continue;
            }

            object? value;
            try
            {
                value = property.GetValue(packet);
            }
            catch
            {
                continue;
            }

            if (!TryFormatValue(value, out var displayValue, out var notes))
            {
                continue;
            }

            rows.Add(Field(layerName, property.Name, displayValue, notes));
        }
    }

    private static (string Source, string Destination) EndpointSummary(Packet? packet)
    {
        if (packet is null)
        {
            return ("-", "-");
        }

        var ip = packet.Extract<IPPacket>();
        var tcp = packet.Extract<TcpPacket>();
        var udp = packet.Extract<UdpPacket>();
        var ethernet = packet.Extract<EthernetPacket>();

        if (ip is not null && tcp is not null)
        {
            return ($"{ip.SourceAddress}:{tcp.SourcePort}", $"{ip.DestinationAddress}:{tcp.DestinationPort}");
        }

        if (ip is not null && udp is not null)
        {
            return ($"{ip.SourceAddress}:{udp.SourcePort}", $"{ip.DestinationAddress}:{udp.DestinationPort}");
        }

        if (ip is not null)
        {
            return (ip.SourceAddress.ToString(), ip.DestinationAddress.ToString());
        }

        if (ethernet is not null)
        {
            return (ethernet.SourceHardwareAddress.ToString(), ethernet.DestinationHardwareAddress.ToString());
        }

        return ("-", "-");
    }

    private static bool TryFormatValue(object? value, out string displayValue, out string notes)
    {
        notes = "";

        switch (value)
        {
            case null:
                displayValue = "";
                return true;
            case string text:
                displayValue = text;
                return true;
            case byte[] bytes:
                displayValue = HexPreview(bytes, 96);
                notes = $"{bytes.Length} bytes";
                return true;
            case ReadOnlyMemory<byte> memory:
                displayValue = HexPreview(memory.ToArray(), 96);
                notes = $"{memory.Length} bytes";
                return true;
            case IPAddress address:
                displayValue = address.ToString();
                return true;
            case PhysicalAddress address:
                displayValue = address.ToString();
                return true;
            case Enum enumValue:
                displayValue = $"{enumValue} ({Convert.ToInt64(enumValue, CultureInfo.InvariantCulture)})";
                return true;
            case bool or byte or sbyte or short or ushort or int or uint or long or ulong or float or double or decimal:
                displayValue = Convert.ToString(value, CultureInfo.InvariantCulture) ?? "";
                return true;
            case DateTime dateTime:
                displayValue = dateTime.ToString("O", CultureInfo.InvariantCulture);
                return true;
            default:
                var type = value.GetType();
                if (type.IsValueType)
                {
                    displayValue = value.ToString() ?? "";
                    return true;
                }

                displayValue = "";
                return false;
        }
    }

    private static FieldMappingRow Field(string layer, string field, object? value, string notes = "") =>
        new()
        {
            Layer = layer,
            Field = field,
            Value = Convert.ToString(value, CultureInfo.InvariantCulture) ?? "",
            Notes = notes,
        };

    private static string CleanLayerName(string typeName) =>
        typeName.EndsWith("Packet", StringComparison.Ordinal) ? typeName[..^6] : typeName;

    private static string HexPreview(byte[] bytes, int limit)
    {
        var length = Math.Min(bytes.Length, limit);
        return string.Join(" ", bytes.Take(length).Select(item => item.ToString("X2", CultureInfo.InvariantCulture)))
            + (bytes.Length > limit ? " ..." : "");
    }

    private static string AsciiPreview(byte[] bytes, int limit)
    {
        var length = Math.Min(bytes.Length, limit);
        var chars = bytes.Take(length).Select(item => item is >= 32 and <= 126 ? (char)item : '.');
        return new string(chars.ToArray()) + (bytes.Length > limit ? " ..." : "");
    }
}
