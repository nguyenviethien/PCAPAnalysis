# WiresharkPackageAnalyzer

Uno Platform desktop app for inspecting `.pcap`, `.pcapng`, and `.cap` files.

## Run

```powershell
cd D:\2026\POC\WiresharkPackageAnalyzer
dotnet restore
dotnet run --project .\WiresharkPackageAnalyzer\WiresharkPackageAnalyzer.csproj -f net9.0-desktop
```

## Usage

1. Click `Browse...` and select a `.pcap`, `.pcapng`, or `.cap` file, or enter a full capture path manually.
2. Click `Load PCAP` if you entered the path manually. Browse loads the selected file immediately.
3. Select a packet in the left table.
4. Review the mapped field list on the right.

The mapper reads the capture with SharpPcap and parses protocol layers with PacketDotNet. It maps frame metadata, parsed packet layer properties, raw hex preview, and ASCII preview.
