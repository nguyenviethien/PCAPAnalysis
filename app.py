from __future__ import annotations

import os
from pathlib import Path
from uuid import uuid4

from flask import abort, Flask, flash, jsonify, redirect, render_template, request, send_from_directory, url_for
from werkzeug.utils import secure_filename

from analyzer import analyze_pcap, build_packet_page, build_pdf_report, build_text_report


BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "generated_reports"
UPLOADS_DIR = REPORTS_DIR / "uploads"
UPLOAD_EXTENSIONS = {".pcap", ".pcapng", ".cap"}

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "pcap-analysis-dev")
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024 * 1024

REPORTS_DIR.mkdir(exist_ok=True)
UPLOADS_DIR.mkdir(exist_ok=True)


@app.get("/")
def index():
    return render_template("index.html", report=None)


@app.get("/reports/<path:filename>")
def download_report(filename: str):
    return send_from_directory(REPORTS_DIR, filename, as_attachment=True)


@app.get("/pcap/<token>/packets")
def packet_viewer(token: str):
    pcap_path = find_uploaded_pcap(token)
    if pcap_path is None:
        abort(404)
    return render_template(
        "packet_viewer.html",
        file_name=uploaded_display_name(pcap_path, token),
        packet_viewer={
            "token": token,
            "page_size": 30,
            "packets_url": url_for("packet_page", token=token),
        },
    )


@app.get("/api/pcap/<token>/packets")
def packet_page(token: str):
    pcap_path = find_uploaded_pcap(token)
    if pcap_path is None:
        abort(404)

    offset = parse_int_arg("offset", default=0, minimum=0)
    limit = parse_int_arg("limit", default=30, minimum=1, maximum=30)
    return jsonify(build_packet_page(pcap_path, offset=offset, limit=limit))


@app.post("/analyze")
def analyze():
    uploaded = request.files.get("pcap_file")
    if not uploaded or not uploaded.filename:
        flash("Hay chon file PCAP truoc khi phan tich.")
        return redirect(url_for("index"))

    ext = Path(uploaded.filename).suffix.lower()
    if ext not in UPLOAD_EXTENSIONS:
        flash("Chi ho tro file .pcap, .pcapng hoac .cap.")
        return redirect(url_for("index"))

    filename = secure_filename(uploaded.filename)
    try:
        token = uuid4().hex
        stored_path = UPLOADS_DIR / f"{token}_{filename}"
        uploaded.save(stored_path)

        report = analyze_pcap(stored_path, original_name=filename)
        save_report_artifacts(report)
        report["packet_viewer"] = {
            "token": token,
            "page_size": 30,
            "packets_url": url_for("packet_page", token=token),
            "viewer_url": url_for("packet_viewer", token=token),
        }
        return render_template("index.html", report=report)
    except Exception as exc:
        flash(f"Phan tich that bai: {exc}")
        return redirect(url_for("index"))


def parse_int_arg(name: str, default: int, minimum: int, maximum: int | None = None) -> int:
    raw_value = request.args.get(name, str(default))
    try:
        value = int(raw_value)
    except ValueError:
        abort(400, description=f"{name} must be an integer")
    if value < minimum or (maximum is not None and value > maximum):
        abort(400, description=f"{name} is out of range")
    return value


def find_uploaded_pcap(token: str) -> Path | None:
    if not token.isalnum():
        return None
    matches = list(UPLOADS_DIR.glob(f"{token}_*"))
    if not matches:
        return None
    path = matches[0].resolve()
    uploads_root = UPLOADS_DIR.resolve()
    if uploads_root not in path.parents or path.suffix.lower() not in UPLOAD_EXTENSIONS:
        return None
    return path


def uploaded_display_name(path: Path, token: str) -> str:
    prefix = f"{token}_"
    return path.name[len(prefix) :] if path.name.startswith(prefix) else path.name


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
    debug = os.environ.get("FLASK_DEBUG") == "1"
    app.run(debug=debug, host="0.0.0.0", port=5000)
