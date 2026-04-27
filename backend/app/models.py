from typing import Any, Literal

Risk = Literal["clean", "low", "medium", "high", "critical", "unknown"]
Severity = Literal["info", "low", "medium", "high", "critical"]


def finding(severity: Severity, name: str, detail: str) -> dict[str, str]:
    return {"severity": severity, "name": name, "detail": detail}


def empty_result(filename: str, file_type: str) -> dict[str, Any]:
    return {
        "file": filename,
        "type": file_type,
        "score": 0,
        "risk": "unknown",
        "metadata": {},
        "findings": [],
        "errors": [],
    }
