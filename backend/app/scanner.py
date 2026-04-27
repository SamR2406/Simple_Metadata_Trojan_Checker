from pathlib import Path
from typing import Any

from app.models import empty_result, finding
from app.scanners.office import scan_office
from app.scanners.ole import scan_ole
from app.scanners.pdf import scan_pdf
from app.score import score_findings


OOXML_EXTENSIONS = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm"}
OLE_EXTENSIONS = {".doc", ".xls", ".ppt", ".dot", ".xlt", ".pot"}


def scan_bytes(data: bytes, filename: str = "upload") -> dict[str, Any]:
    file_type = detect_type(data, filename)
    result = empty_result(filename, file_type)

    try:
        if file_type == "pdf":
            scanned = scan_pdf(data)
        elif file_type == "office-open-xml":
            scanned = scan_office(data)
        elif file_type == "office-ole":
            scanned = scan_ole(data)
        else:
            scanned = {
                "metadata": {},
                "findings": [
                    finding(
                        "info",
                        "Unsupported file type",
                        f"Skipping {Path(filename).suffix or 'unknown extension'}",
                    )
                ],
            }

        result["metadata"] = scanned.get("metadata", {})
        result["findings"] = scanned.get("findings", [])
    except Exception as exc:
        result["errors"].append(str(exc))

    scored = score_findings(result["findings"])
    result["score"] = scored["score"]
    result["risk"] = scored["risk"]
    return result


def scan_path(path: str | Path) -> dict[str, Any]:
    file_path = Path(path)
    return scan_bytes(file_path.read_bytes(), file_path.name)


def detect_type(data: bytes, filename: str) -> str:
    suffix = Path(filename).suffix.lower()
    if data.startswith(b"%PDF-"):
        return "pdf"
    if suffix in OOXML_EXTENSIONS or data.startswith(b"PK\x03\x04"):
        return "office-open-xml"
    if suffix in OLE_EXTENSIONS or data.startswith(bytes.fromhex("d0cf11e0a1b11ae1")):
        return "office-ole"
    return "unsupported"
