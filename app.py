import os
import json
import subprocess
import tempfile
import hashlib
import struct
from datetime import datetime
from pathlib import Path

from flask import Flask, render_template, request, jsonify, send_file
from werkzeug.utils import secure_filename
from PIL import Image, ExifTags
from PIL.ExifTags import Base as ExifBase, GPSTAGS

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 500 * 1024 * 1024  # 500MB
app.config["UPLOAD_FOLDER"] = tempfile.gettempdir()

ALLOWED_EXTENSIONS = {
    "jpg", "jpeg", "png", "gif", "bmp", "tiff", "tif",
    "webp", "heic", "heif", "ico", "jp2", "j2k",
    "mov", "mp4", "avi", "mkv", "webm", "m4v", "3gp",
    "raw", "cr2", "nef", "arw", "dng", "orf", "rw2",
    "pdf", "svg", "psd", "ai", "eps",
}

def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def get_file_hashes(filepath):
    hashes = {}
    for algo in ("md5", "sha1", "sha256"):
        h = hashlib.new(algo)
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        hashes[algo] = h.hexdigest()
    return hashes


def get_file_signature(filepath):
    signatures = {
        b"\xff\xd8\xff": ("JPEG", "image/jpeg"),
        b"\x89PNG\r\n\x1a\n": ("PNG", "image/png"),
        b"GIF87a": ("GIF", "image/gif"),
        b"GIF89a": ("GIF", "image/gif"),
        b"BM": ("BMP", "image/bmp"),
        b"II*\x00": ("TIFF (LE)", "image/tiff"),
        b"MM\x00*": ("TIFF (BE)", "image/tiff"),
        b"RIFF": ("RIFF/WEBP/AVI", "application/octet-stream"),
        b"\x00\x00\x00\x18ftyp": ("MP4/MOV", "video/mp4"),
        b"\x00\x00\x00\x14ftyp": ("MP4/MOV", "video/mp4"),
        b"\x1aE\xdf\xa3": ("MKV/WEBM", "video/x-matroska"),
        b"ftyp": ("MP4/MOV/3GP", "video/mp4"),
        b"%PDF": ("PDF", "application/pdf"),
        b"8BPS": ("PSD", "image/vnd.adobe.photoshop"),
    }
    try:
        with open(filepath, "rb") as f:
            header = f.read(16)
        for sig, (name, mime) in signatures.items():
            if header.startswith(sig):
                return {"detected_type": name, "detected_mime": mime}
        if header[4:8] == b"ftyp":
            return {"detected_type": "ISO Base Media (MP4/MOV/3GP)", "detected_mime": "video/mp4"}
        return {"detected_type": "Unknown", "detected_mime": "application/octet-stream"}
    except Exception as e:
        return {"detected_type": "Error", "detected_mime": str(e)}


def _convert_gps_to_decimal(gps_data):
    def _to_float(values):
        if not values:
            return None
        d, m, s = values
        return float(d) + float(m) / 60.0 + float(s) / 3600.0

    lat = _to_float(gps_data.get("GPSLatitude"))
    lon = _to_float(gps_data.get("GPSLongitude"))
    if lat is None or lon is None:
        return None, None

    if gps_data.get("GPSLatitudeRef", "N") == "S":
        lat = -lat
    if gps_data.get("GPSLongitudeRef", "E") == "W":
        lon = -lon

    return round(lat, 6), round(lon, 6)


def extract_pil_exif(filepath):
    results = {}
    try:
        img = Image.open(filepath)
        results["image_size"] = f"{img.width}x{img.height}"
        results["image_mode"] = img.mode
        results["image_format"] = img.format

        exif_raw = img.getexif()
        if not exif_raw:
            return results

        for tag_id, value in exif_raw.items():
            tag_name = ExifTags.TAGS.get(tag_id, f"Unknown_0x{tag_id:04X}")
            if isinstance(value, bytes):
                try:
                    value = value.decode("utf-8", errors="replace").rstrip("\x00")
                except Exception:
                    value = value.hex()
            results[tag_name] = str(value)

        gps_data = {}
        gps_info = exif_raw.get_ifd(ExifBase.GPSInfo)
        if gps_info:
            for tag_id, value in gps_info.items():
                tag_name = GPSTAGS.get(tag_id, f"GPS_0x{tag_id:04X}")
                gps_data[tag_name] = value

            lat, lon = _convert_gps_to_decimal(gps_data)
            if lat is not None:
                results["GPS_Decimal_Latitude"] = lat
                results["GPS_Decimal_Longitude"] = lon
                results["GPS_GoogleMaps"] = f"https://maps.google.com/?q={lat},{lon}"
                results["GPS_OpenStreetMap"] = f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}"

        return results
    except Exception as e:
        results["PIL_Error"] = str(e)
        return results


def extract_exiftool(filepath):
    try:
        result = subprocess.run(
            ["exiftool", "-j", "-g", "-a", "-u", "-G", filepath],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0 and result.stdout.strip():
            data = json.loads(result.stdout)
            return data[0] if data else {}
        return {"exiftool_error": result.stderr.strip()}
    except FileNotFoundError:
        return {"exiftool_available": False}
    except subprocess.TimeoutExpired:
        return {"exiftool_error": "Timeout expired"}
    except json.JSONDecodeError:
        return {"exiftool_error": "Failed to parse output", "raw": result.stdout[:500]}
    except Exception as e:
        return {"exiftool_error": str(e)}


def extract_ffprobe(filepath):
    try:
        result = subprocess.run(
            ["ffprobe", "-v", "quiet", "-print_format", "json",
             "-show_format", "-show_streams", filepath],
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0 and result.stdout.strip():
            return json.loads(result.stdout)
        return {"ffprobe_error": result.stderr.strip()}
    except FileNotFoundError:
        return {"ffprobe_available": False}
    except subprocess.TimeoutExpired:
        return {"ffprobe_error": "Timeout expired"}
    except Exception as e:
        return {"ffprobe_error": str(e)}


def forensic_analysis(metadata, filepath, ext):
    findings = []
    risk_score = 0

    # Check for metadata stripping / missing EXIF
    exif_keys = ["Make", "Model", "DateTimeOriginal", "Software", "GPSInfo"]
    missing = [k for k in exif_keys if k not in metadata and not any(k.lower() in mk.lower() for mk in metadata)]
    if len(missing) >= 3:
        findings.append({
            "severity": "medium",
            "category": "Metadata Anomaly",
            "detail": f"Missing common EXIF fields: {', '.join(missing)}. Possible metadata stripping."
        })
        risk_score += 10

    # Check for editing software traces
    software_fields = ["Software", "ProcessingSoftware", "CreatorTool"]
    for sf in software_fields:
        val = metadata.get(sf, "")
        if val and any(tool in val.lower() for tool in ["photoshop", "lightroom", "gimp", "affinity", "pixelmator", "capture one"]):
            findings.append({
                "severity": "info",
                "category": "Edit History",
                "detail": f"Image processed with: {val}"
            })
            risk_score += 5

    # Check for timestamp inconsistencies
    date_fields = ["DateTimeOriginal", "DateTimeDigitized", "DateTime", "ModifyDate", "CreateDate", "FileModifyDate"]
    dates = {}
    for df in date_fields:
        if df in metadata:
            dates[df] = metadata[df]
    if len(dates) >= 2:
        unique_dates = set(str(v)[:19] for v in dates.values())
        if len(unique_dates) > 1:
            findings.append({
                "severity": "medium",
                "category": "Timestamp Discrepancy",
                "detail": f"Multiple conflicting timestamps found: {dates}"
            })
            risk_score += 15

    # Check file extension vs magic bytes
    sig = get_file_signature(filepath)
    expected_mime_map = {
        "jpg": "image/jpeg", "jpeg": "image/jpeg",
        "png": "image/png", "gif": "image/gif",
        "bmp": "image/bmp", "tiff": "image/tiff", "tif": "image/tiff",
        "webp": "image/webp", "mov": "video/quicktime",
        "mp4": "video/mp4", "avi": "video/x-msvideo",
    }
    expected = expected_mime_map.get(ext.lower(), None)
    if expected and sig["detected_mime"] != expected and sig["detected_mime"] != "application/octet-stream":
        findings.append({
            "severity": "high",
            "category": "Extension Mismatch",
            "detail": f"File extension .{ext} suggests {expected}, but magic bytes indicate {sig['detected_mime']} ({sig['detected_type']}). Possible file extension spoofing."
        })
        risk_score += 25

    # Check GPS presence (privacy concern)
    if "GPS_Decimal_Latitude" in metadata or "GPSLatitude" in metadata:
        findings.append({
            "severity": "info",
            "category": "Geolocation Present",
            "detail": "GPS coordinates embedded in file. Privacy risk if shared publicly."
        })
        risk_score += 5

    # Check for thumbnail/embedded preview
    if "ThumbnailImage" in metadata or "PreviewImage" in metadata:
        findings.append({
            "severity": "info",
            "category": "Embedded Preview",
            "detail": "File contains embedded thumbnail/preview image. May reveal original unedited version."
        })
        risk_score += 10

    risk_score = min(risk_score, 100)
    risk_level = "Low" if risk_score < 20 else ("Medium" if risk_score < 50 else "High")

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "findings": findings,
        "total_findings": len(findings),
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/analyze", methods=["POST"])
def analyze():
    if "file" not in request.files:
        return jsonify({"error": "No file provided"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "No file selected"}), 400

    if not allowed_file(file.filename):
        return jsonify({"error": f"File type not supported. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}"}), 400

    filename = secure_filename(file.filename)
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], f"forensicexif_{os.getpid()}_{filename}")
    file.save(filepath)

    try:
        ext = filename.rsplit(".", 1)[1].lower() if "." in filename else ""
        file_stat = os.stat(filepath)

        response = {
            "filename": filename,
            "extension": ext,
            "file_size": file_stat.st_size,
            "file_size_human": _human_size(file_stat.st_size),
            "mtime": datetime.fromtimestamp(file_stat.st_mtime).isoformat(),
            "ctime": datetime.fromtimestamp(file_stat.st_ctime).isoformat(),
            "atime": datetime.fromtimestamp(file_stat.st_atime).isoformat(),
            "hashes": get_file_hashes(filepath),
            "magic_bytes": get_file_signature(filepath),
        }

        # PIL EXIF extraction
        pil_data = extract_pil_exif(filepath)
        response["pil_metadata"] = pil_data

        # ExifTool extraction (if available)
        exiftool_data = extract_exiftool(filepath)
        response["exiftool_metadata"] = exiftool_data

        # FFprobe for video files
        video_exts = {"mov", "mp4", "avi", "mkv", "webm", "m4v", "3gp"}
        if ext in video_exts:
            ffprobe_data = extract_ffprobe(filepath)
            response["ffprobe_metadata"] = ffprobe_data

        # Merge all metadata for forensic analysis
        merged_meta = {}
        merged_meta.update(pil_data)
        if isinstance(exiftool_data, dict) and "exiftool_error" not in exiftool_data:
            merged_meta.update(exiftool_data)
        if ext in video_exts and isinstance(response.get("ffprobe_metadata"), dict):
            merged_meta.update(response.get("ffprobe_metadata", {}))

        response["forensic"] = forensic_analysis(merged_meta, filepath, ext)

        return jsonify(response)

    except Exception as e:
        return jsonify({"error": str(e)}), 500
    finally:
        try:
            os.remove(filepath)
        except OSError:
            pass


@app.route("/export", methods=["POST"])
def export_report():
    data = request.get_json()
    if not data:
        return jsonify({"error": "No data provided"}), 400

    export_format = request.args.get("format", "json")
    report = {
        "report_generated": datetime.utcnow().isoformat() + "Z",
        "tool": "ForensicEXIF v1.0.0",
        "data": data,
    }

    if export_format == "json":
        return jsonify(report)

    return jsonify({"error": f"Unsupported format: {export_format}"}), 400


def _human_size(size):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} PB"


if __name__ == "__main__":
    print("""
    ╔══════════════════════════════════════════════╗
    ║            ForensicEXIF v1.0.0               ║
    ║     Digital Forensic Metadata Analyzer       ║
    ║                                              ║
    ║  Open http://127.0.0.1:8080 in your browser  ║
    ╚══════════════════════════════════════════════╝
    """)
    app.run(debug=True, host="127.0.0.1", port=8080)
