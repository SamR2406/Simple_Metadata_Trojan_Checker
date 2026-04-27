import re

from app.models import finding

PDF_INDICATORS = [
    ("/JavaScript", "high", "PDF JavaScript", "JavaScript action marker present"),
    ("/JS", "high", "PDF JavaScript shorthand", "JS action marker present"),
    ("/OpenAction", "medium", "Open action", "Document defines an action when opened"),
    ("/AA", "medium", "Additional actions", "Object-level automatic action marker present"),
    ("/Launch", "critical", "Launch action", "Document may attempt to launch an external program or file"),
    ("/EmbeddedFile", "high", "Embedded file", "Document contains or references an embedded file stream"),
    ("/RichMedia", "high", "Rich media", "Document contains rich media content"),
    ("/AcroForm", "medium", "Interactive form", "Document contains an interactive form"),
    ("/XFA", "high", "XFA form", "Document contains XML Forms Architecture content"),
    ("/ObjStm", "low", "Object streams", "Compressed object streams can hide content from naive scanners"),
    ("/URI", "low", "URI action", "Document contains URI action markers"),
    ("/SubmitForm", "medium", "Submit form action", "Document may submit form data externally"),
]


def scan_pdf(data: bytes) -> dict:
    text = data.decode("latin1", errors="ignore")
    findings = []
    metadata = extract_pdf_metadata(text)

    for token, severity, name, detail in PDF_INDICATORS:
        count = text.count(token)
        if count:
            findings.append(finding(severity, name, f"{detail}; occurrences: {count}"))

    if "%%EOF" not in text:
        findings.append(finding("medium", "Missing EOF marker", "PDF does not contain the expected EOF marker"))

    if "xref" not in text:
        findings.append(
            finding("low", "No xref table marker", "PDF lacks a plain xref marker; it may use streams or be malformed")
        )

    return {"metadata": metadata, "findings": findings}


def extract_pdf_metadata(text: str) -> dict[str, str]:
    metadata = {}
    for key in ("Title", "Author", "Subject", "Creator", "Producer", "CreationDate", "ModDate"):
        match = re.search(rf"/{key}\s*\(([^)]{{0,500}})\)", text)
        if match:
            metadata[key] = clean_pdf_string(match.group(1))
    return metadata


def clean_pdf_string(value: str) -> str:
    return re.sub(r"\s+", " ", value.replace(r"\)", ")").replace(r"\(", "(")).strip()
