# 🔍 ForensicEXIF

**Digital Forensic Metadata Analyzer** — A powerful, open-source web application for extracting and analyzing metadata, EXIF data, and hidden information from image, video, and document files for forensic investigation purposes.

![License](https://img.shields.io/badge/license-MIT-blue)
![Python](https://img.shields.io/badge/python-3.9+-blue)
![Flask](https://img.shields.io/badge/flask-3.0+-green)

---

## Features

- **Comprehensive Metadata Extraction** — Extracts EXIF, XMP, IPTC, GPS, and maker-note data using PIL and ExifTool
- **Multi-Format Support** — JPEG, PNG, TIFF, HEIC, GIF, BMP, WebP, RAW (CR2, NEF, ARW, DNG), MOV, MP4, AVI, MKV, PDF, PSD, and more
- **Forensic Risk Assessment** — Automated scoring and analysis for metadata anomalies, edit traces, timestamp discrepancies, and extension spoofing
- **GPS Geolocation** — Interactive map (Leaflet/OpenStreetMap) with coordinates, altitude, and direct Google Maps links
- **Cryptographic Hashes** — MD5, SHA-1, and SHA-256 file hashes for integrity verification and chain-of-custody
- **Magic Byte Detection** — Verifies file signatures against claimed extensions to detect spoofing
- **Video Stream Analysis** — FFprobe integration for codec, bitrate, duration, and stream metadata
- **Export Reports** — Download full forensic reports as JSON
- **Privacy-First** — All processing happens locally; no data is ever uploaded
- **Modern Dark UI** — Clean, responsive interface built with TailwindCSS

## Screenshots

> Add screenshots here after running the application.

## Quick Start

### Prerequisites

- Python 3.9+
- pip

### Optional (for enhanced analysis)

- **[ExifTool](https://exiftool.org)** — For deep metadata extraction (recommended)
  ```bash
  # macOS
  brew install exiftool

  # Linux (Debian/Ubuntu)
  sudo apt install exiftool

  # Windows — Download from https://exiftool.org
  ```

- **[FFmpeg/FFprobe](https://ffmpeg.org)** — For video file analysis
  ```bash
  # macOS
  brew install ffmpeg

  # Linux (Debian/Ubuntu)
  sudo apt install ffmpeg
  ```

### Installation

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/forensicexif.git
cd forensicexif

# Create a virtual environment
python3 -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run the application
python app.py
```

Open **http://127.0.0.1:5000** in your browser.

## Usage

1. **Upload a file** — Drag & drop or click to browse for an image, video, or document
2. **Review metadata** — Browse extracted fields in the Metadata tab
3. **Check risk assessment** — Review the forensic risk score and findings
4. **View GPS location** — If geolocation data exists, see it on the interactive map
5. **Verify integrity** — Check cryptographic hashes in the Hashes tab
6. **Export report** — Download a complete JSON report for documentation

## Supported File Types

| Category | Extensions |
|----------|-----------|
| **Images** | `.jpg`, `.jpeg`, `.png`, `.gif`, `.bmp`, `.tiff`, `.tif`, `.webp`, `.heic`, `.heif`, `.ico`, `.jp2` |
| **RAW** | `.raw`, `.cr2`, `.nef`, `.arw`, `.dng`, `.orf`, `.rw2` |
| **Video** | `.mov`, `.mp4`, `.avi`, `.mkv`, `.webm`, `.m4v`, `.3gp` |
| **Documents** | `.pdf`, `.svg`, `.psd`, `.ai`, `.eps` |

## Forensic Analysis Indicators

The tool automatically checks for:

- **Metadata Stripping** — Missing EXIF fields that should normally be present
- **Edit History** — Traces of Photoshop, Lightroom, GIMP, and other editing software
- **Timestamp Discrepancies** — Conflicting creation/modification dates
- **Extension Mismatch** — File signature (magic bytes) vs. claimed extension
- **Geolocation Exposure** — Embedded GPS coordinates (privacy risk)
- **Embedded Previews** — Thumbnail images that may reveal original unedited versions

## Tech Stack

| Layer | Technology |
|-------|-----------|
| **Backend** | Python, Flask |
| **EXIF Parsing** | Pillow (PIL), ExifTool (optional) |
| **Video Analysis** | FFprobe (optional) |
| **Frontend** | HTML5, TailwindCSS, Vanilla JavaScript |
| **Maps** | Leaflet.js + OpenStreetMap |
| **Icons** | Font Awesome 6 |

## Project Structure

```
forensicexif/
├── app.py                  # Flask backend & metadata extraction
├── requirements.txt        # Python dependencies
├── README.md               # Documentation
├── .gitignore
├── templates/
│   └── index.html          # Main web interface
└── static/
    ├── css/
    │   └── style.css       # Custom styles
    └── js/
        └── app.js          # Frontend logic
```

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

MIT License — see [LICENSE](LICENSE) file for details.

## Disclaimer

This tool is intended for legitimate forensic analysis, security research, and educational purposes only. Always ensure you have proper authorization before analyzing files that do not belong to you. The authors assume no liability for misuse.

---

**Built with ❤️ for the digital forensics and security research community.**
