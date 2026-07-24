using System.Collections.ObjectModel;
using Windows.Storage.Pickers;

namespace WiresharkPackageAnalyzer;

public sealed partial class MainPage : Page
{
    private readonly PcapFieldMapper mapper = new();

    public MainPage()
    {
        InitializeComponent();
    }

    public string DefaultCapturePath { get; } = "";

    public ObservableCollection<PacketSummaryRow> Packets { get; } = new();

    public ObservableCollection<FieldMappingRow> SelectedFields { get; } = new();

    private async void BrowseButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var picker = new FileOpenPicker
            {
                SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
            };
            picker.FileTypeFilter.Add(".pcap");
            picker.FileTypeFilter.Add(".pcapng");
            picker.FileTypeFilter.Add(".cap");

            var file = await picker.PickSingleFileAsync();
            if (file is null)
            {
                return;
            }

            FilePathBox.Text = file.Path;
            await LoadCaptureAsync(file.Path);
        }
        catch (Exception exc)
        {
            SetStatus($"Khong mo duoc file picker: {exc.Message}");
        }
    }

    private async void LoadButton_Click(object sender, RoutedEventArgs e)
    {
        var filePath = FilePathBox.Text?.Trim().Trim('"') ?? "";
        await LoadCaptureAsync(filePath);
    }

    private async Task LoadCaptureAsync(string filePath)
    {
        SetStatus("Dang load capture...");
        Packets.Clear();
        SelectedFields.Clear();
        SelectedPacketText.Text = "Chon packet de xem field mapping";
        FileNameText.Text = "-";
        PacketCountText.Text = "0";
        TotalBytesText.Text = "0";

        try
        {
            var result = await Task.Run(() => mapper.Load(filePath));
            foreach (var packet in result.Packets)
            {
                Packets.Add(packet);
            }

            FileNameText.Text = Path.GetFileName(result.FilePath);
            PacketCountText.Text = result.PacketCount.ToString("N0");
            TotalBytesText.Text = result.TotalBytes.ToString("N0");
            SetStatus($"Loaded {result.PacketCount:N0} packet. Chon mot dong ben trai de xem field mapping.");

            if (Packets.Count > 0)
            {
                PacketsList.SelectedIndex = 0;
            }
        }
        catch (Exception exc)
        {
            SetStatus(exc.Message);
        }
    }

    private void PacketsList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (PacketsList.SelectedItem is not PacketSummaryRow packet)
        {
            return;
        }

        SelectedFields.Clear();
        foreach (var field in packet.Fields)
        {
            SelectedFields.Add(field);
        }

        SelectedPacketText.Text = $"Packet #{packet.Number} - {packet.Protocols}";
        SetStatus($"{packet.Source} -> {packet.Destination} | {packet.Length:N0} bytes");
    }

    private void SetStatus(string message)
    {
        StatusText.Text = message;
    }
}
