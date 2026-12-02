# DIGITAL GHOST

**Advanced Digital Forensics & Security Analysis Platform**

DIGITAL GHOST is a digital forensics and static artifact inspection platform designed to analyze PDF documents and image files for structural anomalies, embedded active content, revision tampering, metadata indicators, extracted text threats, and basic steganographic statistics.

It provides both a **web-based forensic workstation UI** served over HTTP (`server.py`) and an **interactive CLI scanner** (`main.py`).

---

## Features

### Web Forensic Workstation (`server.py` + `templates/` + `static/`)
- **Graphite + Champagne Gold Forensic UI**: Minimalist dark workstation layout built with semantic HTML5, CSS3, and vanilla JavaScript (zero external CDN dependencies).
- **Overview Dashboard**: Real-time session KPIs (total scanned, high/medium/low-risk breakdown), severity distribution bar, category breakdown chart, and recent scan activity table.
- **File Scanner Workspace**: Drag-and-drop and file browser upload with client-side extension validation (`.pdf`, `.png`, `.jpg`, `.jpeg`, `.bmp`, `.webp`, `.tiff`), client-side SHA-256 calculation via Web Crypto API, live scan execution status, risk gauge, filterable findings explorer with expandable evidence panels, and dedicated breakdown cards across all 10 forensic analysis stages.
- **Analysis History**: Searchable and filterable local session history (`localStorage`) with one-click re-inspection and report generation.
- **Security Reports**: Printable forensic report view including file metadata, risk assessment, severity breakdown, category breakdown, full findings & evidence ledger, raw backend JSON payload viewer, clipboard copy, and JSON report download.
- **Responsive Design**: Adapts cleanly across desktop, laptop, tablet, and mobile viewports with a slide-over navigation drawer and stacked mobile tables.

### Forensic Analysis Engine (`main.py`)
1. **PDF Structure Analysis** — Validates `%PDF-` header, `obj`/`endobj` and `stream`/`endstream` parity, `%%EOF` & `startxref` markers, and detects `/JavaScript`, `/JS`, `/EmbeddedFile`, `/Filespec`, `/Launch`, `/OpenAction`, `/AA`, `/AcroForm`, `/XFA`, `/RichMedia`, `/SubmitForm`, and `/GoToR` indicators.
2. **PDF Revision Analysis** — Detects multiple `%%EOF`, `/Prev`, and `startxref` indicators, trailing bytes after the final `%%EOF`, and inspects objects inside later revisions for suspicious features.
3. **PDF XRef Revision Mapping** — Parses classic XRef tables and XRef stream candidates, validates `startxref` byte offsets, walks `/Prev` chains, and detects revision chain loops.
4. **PDF Metadata Analysis** — Flags suspicious keywords in document metadata, checks `/CreationDate` vs `/ModDate` mismatches, and identifies `/Producer` and `/Creator` fields.
5. **PDF Encryption Analysis** — Checks whether a PDF is encrypted or password-protected without attempting password bypass or cracking.
6. **Text Analysis** — Scans text extracted from PDFs or image OCR for URLs, email addresses, Base64 candidates, and encryption-related keywords.
7. **Image Metadata Analysis** — Inspects image format, dimensions, color mode, and EXIF metadata presence via Pillow.
8. **OCR Analysis** — Extracts text from images using Tesseract (`pytesseract`) when available and runs extracted text through Text Analysis.
9. **File Structure Analysis** — Checks JPEG EOI (`0xFFD9`) and marker segments (`SOF0`, `SOF1`, `SOF2`, `DHT`, `DQT`, `DRI`, `SOS`) and PNG `IEND` chunk boundaries for trailing appended bytes.
10. **Steganography Analysis** — Computes statistical indicators including unique RGB pixel ratio, LSB 1-bit ratio, and average RGB channel values.

---

## Project Structure

```text
Digital-Ghost/
├── api/
│   └── index.py            # Vercel Python serverless entrypoint
├── main.py                 # Core forensic scanning engine & CLI tool
├── server.py               # Local HTTP server exposing UI & POST /api/scan
├── vercel.json             # Vercel serverless routing & bundle config
├── requirements.txt        # Python dependencies
├── templates/
│   └── index.html          # Forensic workstation HTML shell & views
└── static/
    ├── css/
    │   └── style.css       # Graphite + Champagne Gold design system
    └── js/
        └── app.js          # Frontend state, API integration & UI rendering
```

---

## Requirements

- **Python 3.10+** (tested on Python 3.14)
- Python packages listed in `requirements.txt`:
  - `pypdf==6.19.0`
  - `pillow==12.3.0`
  - `pytesseract==0.3.13`
  - `packaging==26.3`
- **Optional (for Image OCR)**: [Tesseract OCR](https://github.com/tesseract-ocr/tesseract) installed in `PATH` or at:
  - `C:\Program Files\Tesseract-OCR\tesseract.exe`
  - `C:\Program Files (x86)\Tesseract-OCR\tesseract.exe`

---

## Installation & Usage

### 1. Clone the repository
```bash
git clone https://github.com/MD-FARHAN06/Digital-Ghost.git
cd Digital-Ghost
```

### 2. Set up a virtual environment & install dependencies
```bash
python -m venv .venv
```

On Windows (PowerShell):
```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

On macOS / Linux:
```bash
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Run the Web Workstation
```bash
python server.py
```
Open your browser and navigate to:
```text
http://127.0.0.1:5000
```

### 4. Run the CLI Scanner (Optional)
```bash
python main.py
```
Enter the path to a supported `.pdf`, `.png`, `.jpg`, `.jpeg`, `.bmp`, `.webp`, or `.tiff` file when prompted.

---

## Deploying on Vercel

DIGITAL GHOST is configured for Vercel Python Serverless Functions via [api/index.py](api/index.py) and [vercel.json](vercel.json).

### Option A: Import from GitHub
1. Visit **[vercel.com/new](https://vercel.com/new)** and sign in with your GitHub account.
2. Import **`MD-FARHAN06/Digital-Ghost`**.
3. Keep the default settings (Vercel detects `vercel.json` and `requirements.txt` automatically) and click **Deploy**.

### Option B: Deploy via Vercel CLI
```bash
npm i -g vercel
vercel --prod
```

### Vercel Runtime Notes
- **Request size limit**: Vercel Serverless Functions enforce a **4.5 MB** request body limit; keep uploaded PDF/image payloads under 4.5 MB when hosted on Vercel.
- **Temporary storage**: `api/index.py` writes uploaded payloads to the OS `/tmp` directory and removes them immediately after analysis.
- **OCR availability**: The `tesseract` binary is not pre-installed in Vercel's default Python runtime; image scans still complete all metadata, structure, JPEG marker, and steganography checks, while OCR reports `OCR analysis failed.` gracefully.

---

## Risk Scoring & Severity Model

Each finding generated by `main.py` contributes risk points that map to a finding severity and overall file risk level:

| Finding Points | Finding Severity |
|---|---|
| `>= 5` | `CRITICAL` |
| `4` | `HIGH` |
| `2 - 3` | `WARNING` |
| `1` | `NOTICE` |
| `0` | `INFO` |

| Total Risk Score | Overall File Risk Level |
|---|---|
| `>= 8` | `HIGH` |
| `4 - 7` | `MEDIUM` |
| `< 4` | `LOW` |

---

## API Endpoint

### `POST /api/scan`
Accepts `multipart/form-data` with a `file` field and returns a JSON report from `run_analysis_dict`:

```json
{
  "file_name": "document.pdf",
  "file_size": 237299,
  "file_extension": ".pdf",
  "risk_score": 2,
  "risk_level": "LOW",
  "risk_description": "No major suspicious indicators were detected by the current analysis.",
  "findings": [
    {
      "message": "PDF is not encrypted.",
      "points": 0,
      "severity": "INFO",
      "source": "PDF Encryption Analysis",
      "confidence": "LOW",
      "category": "Encryption",
      "evidence": "PDF is not encrypted."
    }
  ],
  "breakdown": {
    "critical": 0,
    "high": 0,
    "warning": 0,
    "notice": 2,
    "info": 17,
    "total": 19
  },
  "categories": {
    "Encryption": [...],
    "Metadata": [...],
    "Text Analysis": [...],
    "PDF Structure": [...]
  }
}
```

---

## Developer

**Mohammed Farhan** — GitHub: [@MD-FARHAN06](https://github.com/MD-FARHAN06)
