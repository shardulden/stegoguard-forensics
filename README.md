# StegoGuard Forensics

A lightweight, static **Steganography & Hidden-Payload Detector** for Images (.png, .jpg, .bmp) and PDFs (.pdf), built with **Python (FastAPI)** and a **Neumorphic (Soft UI)** dashboard featuring Light Clay and Dark Matte modes.

> **Safe by Design:** All files are analyzed statically in memory; no uploaded file is ever executed.

## Key Features
- **5-Tier Harm Assessment Engine:** Scores files from Safe to Critical Threat with plain-English impact and recommended actions.
- **Image Forensics:** Trailing-byte carving after IEND/FFD9 markers (ZIP/PE header checks), EXIF metadata inspection, entropy scoring, and an interactive Before/After LSB Bit-Plane wipe slider.
- **Static PDF Analysis:** Detects high-risk tags (/JavaScript, /OpenAction, /Launch, /EmbeddedFile), auto-executing script chains, obfuscation functions (eval, unescape), and embedded URLs.
- **One-Click Safe Samples:** Built-in mock endpoints to test hidden-payload PNGs and suspicious PDFs safely.

## Quick Start

    git clone https://github.com/shardulden/stegoguard-forensics.git
    cd stegoguard-forensics
    python -m venv venv
    .\venv\Scripts\Activate.ps1
    pip install -r requirements.txt
    uvicorn main:app --reload

Open http://localhost:8000 in your browser (http://localhost:8000/docs for Swagger API docs).

## Run with Docker

    docker build -t stegoguard-forensics .
    docker run -p 8000:8000 stegoguard-forensics

## License
Distributed under the [MIT License](LICENSE).
