import base64
import hashlib
import io
import math
import re
from pathlib import Path

import numpy as np
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from PIL import Image
from pypdf import PdfReader

app = FastAPI(title="StegoGuard Forensics")
app.mount("/static", StaticFiles(directory="static"), name="static")

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB limit

PDF_RISK_PATTERNS = {
    b"/JavaScript": ("High", "Contains embedded JavaScript"),
    b"/JS": ("High", "Contains /JS script reference"),
    b"/OpenAction": ("High", "Auto-executes an action when opened"),
    b"/AA": ("Medium", "Contains Additional Actions (/AA) trigger"),
    b"/Launch": ("High", "Attempts to launch an external program"),
    b"/EmbeddedFile": ("Medium", "Contains an embedded file inside the PDF"),
    b"/RichMedia": ("Medium", "Contains RichMedia/Flash content"),
}


def calculate_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = np.bincount(np.frombuffer(data, dtype=np.uint8), minlength=256)
    probs = counts[counts > 0] / len(data)
    return float(-np.sum(probs * np.log2(probs)))


def analyze_image(raw: bytes, filename: str) -> dict:
    findings = []
    risk_score = 0
    ext = Path(filename).suffix.lower()

    # 1. Trailing data after EOF marker (classic file-hiding trick)
    trailing_bytes = 0
    if ext in (".jpg", ".jpeg"):
        eof_idx = raw.rfind(b"\xff\xd9")
        if eof_idx != -1 and eof_idx + 2 < len(raw):
            trailing_bytes = len(raw) - (eof_idx + 2)
    elif ext == ".png":
        iend_idx = raw.rfind(b"IEND")
        if iend_idx != -1 and iend_idx + 8 < len(raw):
            trailing_bytes = len(raw) - (iend_idx + 8)

    if trailing_bytes > 0:
        risk_score += 45
        findings.append({
            "severity": "High",
            "title": "Trailing Data Detected",
            "detail": f"Found {trailing_bytes} extra bytes appended after the image EOF marker."
        })

    # 2. Load image & inspect metadata + LSB bit-plane
    img = Image.open(io.BytesIO(raw))
    exif_data = img.getexif()
    if exif_data and len(exif_data) > 0:
        findings.append({
            "severity": "Low",
            "title": "EXIF Metadata Present",
            "detail": f"Contains {len(exif_data)} EXIF tag(s). Check for camera/GPS leaks."
        })

    rgb = img.convert("RGB")
    arr = np.array(rgb)

    # Extract Least Significant Bit (LSB) plane and amplify to 0 or 255 for visual preview
    lsb_plane = (arr & 1) * 255
    lsb_bytes = (arr & 1).flatten().tobytes()
    lsb_ratio = float(np.mean(arr & 1))

    # Perfectly balanced 0/1 distribution in LSB can indicate hidden encrypted/compressed data
    if 0.495 <= lsb_ratio <= 0.505 and ext == ".png":
        risk_score += 30
        findings.append({
            "severity": "Medium",
            "title": "Uniform LSB Distribution",
            "detail": f"LSB bit ratio is {lsb_ratio:.4f} (close to 0.5000), which can indicate hidden LSB payload."
        })
    else:
        findings.append({
            "severity": "Clean",
            "title": "LSB Statistical Check",
            "detail": f"LSB bit ratio is {lsb_ratio:.4f}."
        })

    # Generate side-by-side preview images as base64
    def to_b64_png(pil_img: Image.Image) -> str:
        buf = io.BytesIO()
        pil_img.save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()

    lsb_img = Image.fromarray(lsb_plane.astype(np.uint8))

    return {
        "file_type": "Image",
        "dimensions": f"{img.width} x {img.height}",
        "entropy": round(calculate_entropy(raw), 3),
        "risk_score": min(risk_score, 100),
        "original_preview": to_b64_png(rgb.copy()),
        "lsb_preview": to_b64_png(lsb_img),
        "findings": findings,
    }


def analyze_pdf(raw: bytes) -> dict:
    findings = []
    risk_score = 0

    # 1. Static keyword scan on raw PDF bytes
    for keyword, (severity, desc) in PDF_RISK_PATTERNS.items():
        count = raw.count(keyword)
        if count > 0:
            risk_score += 30 if severity == "High" else 15
            findings.append({
                "severity": severity,
                "title": f"Keyword {keyword.decode()}",
                "detail": f"{desc} ({count} occurrence(s))."
            })

    # 2. Extract URLs safely
    urls = list(set(re.findall(rb"https?://[^\s\)\]>\"']+", raw)))[:15]
    if urls:
        decoded_urls = [u.decode("utf-8", errors="ignore") for u in urls]
        findings.append({
            "severity": "Low",
            "title": f"Embedded URLs ({len(decoded_urls)})",
            "detail": ", ".join(decoded_urls[:5]) + ("..." if len(decoded_urls) > 5 else "")
        })

    # 3. Safe page count / metadata read
    pages = 0
    try:
        reader = PdfReader(io.BytesIO(raw))
        pages = len(reader.pages)
    except Exception:
        findings.append({
            "severity": "Medium",
            "title": "Malformed PDF Structure",
            "detail": "pypdf could not parse the document structure cleanly."
        })
        risk_score += 20

    if not findings:
        findings.append({
            "severity": "Clean",
            "title": "No Suspicious PDF Objects",
            "detail": "No scripts, launch actions, or embedded files detected."
        })

    return {
        "file_type": "PDF",
        "pages": pages,
        "entropy": round(calculate_entropy(raw), 3),
        "risk_score": min(risk_score, 100),
        "findings": findings,
    }


@app.get("/")
def serve_ui():
    return FileResponse("static/index.html")


@app.post("/api/analyze")
async def analyze_file(file: UploadFile = File(...)):
    raw = await file.read()
    if len(raw) > MAX_FILE_SIZE:
        raise HTTPException(status_code=400, detail="File exceeds 10 MB limit.")

    filename = file.filename or "uploaded_file"
    ext = Path(filename).suffix.lower()
    sha256 = hashlib.sha256(raw).hexdigest()

    if ext in (".png", ".jpg", ".jpeg", ".bmp"):
        result = analyze_image(raw, filename)
    elif ext == ".pdf":
        result = analyze_pdf(raw)
    else:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload a .png, .jpg, .bmp, or .pdf file."
        )

    score = result["risk_score"]
    verdict = "High Risk" if score >= 60 else ("Suspicious" if score >= 25 else "Clean")

    return {
        "filename": filename,
        "size_kb": round(len(raw) / 1024, 2),
        "sha256": sha256,
        "verdict": verdict,
        **result,
    }