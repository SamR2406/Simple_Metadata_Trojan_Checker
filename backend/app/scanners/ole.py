from app.models import finding

OLE_INDICATORS = [
    ("VBA", "critical", "VBA marker", "Legacy Office file contains a VBA marker"),
    ("Macros", "high", "Macro storage marker", "Legacy Office file contains a macro storage marker"),
    ("Attribut", "medium", "VBA attribute text", "VBA source often contains Attribute records"),
    ("AutoOpen", "critical", "AutoOpen marker", "Document contains an automatic-open macro name"),
    ("Document_Open", "critical", "Document_Open marker", "Document contains an automatic-open macro event name"),
    ("Shell", "high", "Shell marker", "Document contains text associated with shell execution"),
    ("CreateObject", "high", "CreateObject marker", "Document contains text associated with COM automation"),
    ("http://", "medium", "HTTP URL", "Document contains an HTTP URL string"),
    ("https://", "medium", "HTTPS URL", "Document contains an HTTPS URL string"),
    ("powershell", "high", "PowerShell marker", "Document contains a PowerShell string"),
    ("cmd.exe", "high", "Command shell marker", "Document contains a command shell string"),
]


def scan_ole(data: bytes) -> dict:
    latin = data.decode("latin1", errors="ignore")
    utf16 = data.decode("utf-16le", errors="ignore")
    findings = [
        finding(
            "info",
            "Legacy Office container",
            "OLE compound documents are complex binary containers; use this result as triage",
        )
    ]

    for token, severity, name, detail in OLE_INDICATORS:
        count = count_token(latin, token) + count_token(utf16, token)
        if count:
            findings.append(finding(severity, name, f"{detail}; occurrences: {count}"))

    return {"metadata": {}, "findings": findings}


def count_token(text: str, token: str) -> int:
    return text.lower().count(token.lower())
