from __future__ import annotations

import os
import tempfile
from pathlib import Path

from flask import Flask, flash, redirect, render_template, request, send_from_directory, url_for
from werkzeug.utils import secure_filename

from analyzer import analyze_pcap, build_pdf_report, build_text_report


BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "generated_reports"
UPLOAD_EXTENSIONS = {".pcap", ".pcapng", ".cap"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "pcap-analysis-dev")
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024 * 1024

REPORTS_DIR.mkdir(exist_ok=True)


@app.get("/")
def index():
    return render_template("index.html", report=None)


@app.get("/reports/<path:filename>")
def download_report(filename: str):
    return send_from_directory(REPORTS_DIR, filename, as_attachment=True)


@app.post("/analyze")
def analyze():
    uploaded = request.files.get("pcap_file")
    if not uploaded or not uploaded.filename:
        flash("Hãy chọn file PCAP trước khi phân tích.")
        return redirect(url_for("index"))

    ext = Path(uploaded.filename).suffix.lower()
    if ext not in UPLOAD_EXTENSIONS:
        flash("Chỉ hỗ trợ file .pcap, .pcapng hoặc .cap.")
        return redirect(url_for("index"))

    filename = secure_filename(uploaded.filename)
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as temp_file:
            uploaded.save(temp_file)
            temp_path = Path(temp_file.name)

        report = analyze_pcap(temp_path, original_name=filename)
        save_report_artifacts(report)
        return render_template("index.html", report=report)
    except Exception as exc:
        flash(f"Phân tích thất bại: {exc}")
        return redirect(url_for("index"))
    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink(missing_ok=True)


def save_report_artifacts(report: dict) -> None:
    safe_stem = Path(report["file_name"]).stem or "pcap_report"
    safe_name = secure_filename(safe_stem) or "pcap_report"

    txt_name = f"{safe_name}_analysis.txt"
    (REPORTS_DIR / txt_name).write_text(build_text_report(report), encoding="utf-8")

    pdf_vi_name = f"{safe_name}_analysis_vi.pdf"
    pdf_en_name = f"{safe_name}_analysis_en.pdf"
    build_pdf_report(report, REPORTS_DIR / pdf_vi_name, language="vi")
    build_pdf_report(report, REPORTS_DIR / pdf_en_name, language="en")

    report["txt_report_name"] = txt_name
    report["txt_report_url"] = url_for("download_report", filename=txt_name)
    report["pdf_vi_name"] = pdf_vi_name
    report["pdf_vi_url"] = url_for("download_report", filename=pdf_vi_name)
    report["pdf_en_name"] = pdf_en_name
    report["pdf_en_url"] = url_for("download_report", filename=pdf_en_name)


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
