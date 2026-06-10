# PCAP Integrity Analyzer

Web app upload file `.pcap` / `.pcapng` và phân tích các dấu hiệu corruption thường gặp trên luồng UDP/RTP.

Sau mỗi lần phân tích, app tự sinh:

- `generated_reports/<name>_analysis.txt`: report dạng bảng, song ngữ Việt/Anh
- `generated_reports/<name>_analysis_vi.pdf`: report PDF tiếng Việt
- `generated_reports/<name>_analysis_en.pdf`: report PDF tiếng Anh

Các file này đều có link tải trực tiếp từ UI.

Các nhóm phân tích chính:

- UDP checksum good/bad/other
- Main UDP flows theo frame count và dung lượng
- Destination IP bất thường so với dominant flow
- UDP destination port bất thường so với dominant flow
- RTP clean loss sau khi lọc packet nghi ngờ corrupt
- Suspicious RTP sequence jumps
- RTP SSRC variants

## Run

```powershell
python -m pip install -r requirements.txt
python app.py
```

Mở `http://127.0.0.1:5000`

## Notes

- Rule hiện tại là heuristic, không thay thế hoàn toàn Wireshark expert analysis.
- RTP loss chỉ tính trên dominant SSRC và loại packet checksum bad.
- Sequence jumps quá lớn được đánh dấu là suspicious jumps, không cộng thẳng vào network loss.
- Với file rất lớn, `rdpcap` sẽ tốn RAM vì đọc toàn bộ capture vào memory.
