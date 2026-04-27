# Metadata Trojan Checker

A defensive document triage tool for PDFs and Microsoft Office files.

The project reads documents as raw data and looks for risky metadata, active-content markers, embedded objects, macros, external relationships, and legacy Office indicators. It does not execute document content and should be treated as a first-pass scanner, not a malware verdict engine.

## Project Layout

```txt
backend/
  main.py                 FastAPI upload API
  scan_cli.py             Python CLI scanner
  app/scanner.py          File type detection and scanner routing
  app/scanners/pdf.py     PDF metadata and marker checks
  app/scanners/office.py  Modern Office Open XML checks
  app/scanners/ole.py     Legacy Office string triage
  tools/make_samples.py   Harmless canary sample generator

frontend/
  app/page.tsx            Next.js upload UI and report view
  app/globals.css         UI styling
```

The older Node.js CLI remains in `src/` as a reference implementation.

## What It Detects

PDF checks:

- Metadata fields such as title, author, creator, producer, and dates
- JavaScript markers
- Open actions and additional actions
- Launch actions
- Embedded files
- Rich media
- AcroForm and XFA form markers
- URI and submit-form actions
- Compressed object stream markers

Modern Office checks for `.docx`, `.docm`, `.xlsx`, `.xlsm`, `.pptx`, and `.pptm`:

- Core/app metadata in `docProps`
- VBA macro projects through `vbaProject.bin`
- Embedded objects and OLE parts
- Binary parts inside the package
- ActiveX references
- External relationships
- Attached template references

Legacy Office checks for `.doc`, `.xls`, and `.ppt`:

- OLE compound document header
- Static strings commonly associated with macros and automation
- Macro/event markers such as `VBA`, `AutoOpen`, and `Document_Open`
- Automation/execution markers such as `CreateObject`, `Shell`, `powershell`, and `cmd.exe`

## Risk Model

Findings are scored by severity:

```txt
critical  40 points
high      25 points
medium    10 points
low        3 points
info       0 points
```

The final score is capped at 100 and mapped to:

```txt
clean     0
low       1-14
medium    15-39
high      40-69
critical  70-100
```

This is intentionally conservative. A document can be flagged because it contains a risky feature that is legitimate in context.

## Backend Setup

From the repository root:

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --host 127.0.0.1 --port 8000 --reload
```

The API will run at:

```txt
http://127.0.0.1:8000
```

Health check:

```bash
curl http://127.0.0.1:8000/health
```

## Frontend Setup

Open another terminal:

```bash
cd frontend
npm install
npm run dev -- --hostname 127.0.0.1 --port 3000
```

Open:

```txt
http://127.0.0.1:3000
```

The frontend posts uploads to `http://127.0.0.1:8000/scan` by default. To point it at a different backend, set:

```bash
NEXT_PUBLIC_API_URL=http://127.0.0.1:8000 npm run dev
```

## Python CLI Usage

The backend can also run without the web UI:

```bash
cd backend
PYTHONPATH=. python3 scan_cli.py path/to/file.pdf
PYTHONPATH=. python3 scan_cli.py path/to/documents
PYTHONPATH=. python3 scan_cli.py path/to/file.docm --json
```

## Safe Test Samples

Generate harmless canary files:

```bash
cd backend
python3 tools/make_samples.py
PYTHONPATH=. python3 scan_cli.py samples
```

This creates:

```txt
backend/samples/clean.pdf
backend/samples/suspicious-canary.pdf
backend/samples/suspicious-canary.docm
backend/samples/legacy-canary.doc
```

These files are designed to trigger the scanner without containing a real payload, exploit, or working macro.

## Tests

Backend tests:

```bash
cd backend
PYTHONPATH=. python3 -m unittest discover -s tests
```

Frontend build:

```bash
cd frontend
npm run build
```

Frontend dependency audit:

```bash
cd frontend
npm audit
```

## Limitations

This tool is a static triage scanner. It can produce false positives and false negatives.

Expected false positives:

- PDF JavaScript used for normal form validation
- PDF open actions used for page layout or zoom behavior
- Legitimate PDF attachments
- Business Office macros
- Normal external links or templates
- Common compressed PDF object streams

Known limitations:

- PDF parsing is marker-based, not a full PDF object graph parser
- Office macro source is not extracted or decompiled
- Legacy OLE support is string triage, not full compound-file parsing
- No sandbox detonation
- No YARA integration
- No file reputation or threat-intelligence lookup
- No cryptographic allowlist or baseline comparison

## Defensive Context

Documents are container formats. A file can look like a normal PDF, DOCX, XLSX, or PPTX while also carrying extra streams, attachments, scripts, external references, macros, or malformed parser inputs.

Most document exploitation relies on either active content or parser bugs. A parser reads attacker-controlled bytes from the document and may mishandle bounds, types, object lifetime, decompression, or references. This project stays on the defensive side by identifying risky document features without opening the file in Word, Excel, PowerPoint, or a PDF reader.

## Roadmap Ideas

- Add YARA rule support
- Add deeper PDF object parsing
- Extract and display Office macro metadata
- Add allowlists for trusted domains, authors, producers, and file hashes
- Add entropy checks for packed or obfuscated streams
- Add report export as JSON and PDF
- Add batch scanning from the web UI
- Add Docker Compose for one-command local startup
