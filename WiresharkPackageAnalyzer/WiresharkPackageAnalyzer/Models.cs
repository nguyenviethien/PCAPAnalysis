using System.Collections.ObjectModel;

namespace WiresharkPackageAnalyzer;

public sealed class PacketSummaryRow
{
    public int Number { get; init; }
    public string Timestamp { get; init; } = "";
    public string Protocols { get; init; } = "";
    public string Source { get; init; } = "";
    public string Destination { get; init; } = "";
    public int Length { get; init; }
    public string Summary { get; init; } = "";
    public ObservableCollection<FieldMappingRow> Fields { get; init; } = new();
}

public sealed class FieldMappingRow
{
    public string Layer { get; init; } = "";
    public string Field { get; init; } = "";
    public string Value { get; init; } = "";
    public string Notes { get; init; } = "";
}

public sealed class CaptureLoadResult
{
    public string FilePath { get; init; } = "";
    public int PacketCount { get; init; }
    public long TotalBytes { get; init; }
    public ObservableCollection<PacketSummaryRow> Packets { get; init; } = new();
}
