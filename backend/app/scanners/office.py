from io import BytesIO
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile

from app.models import finding


def scan_office(data: bytes) -> dict:
    findings = []
    metadata = {}

    try:
        with ZipFile(BytesIO(data)) as package:
            names = package.namelist()
            read_metadata(package, metadata, findings)
            scan_names(names, findings)
            scan_relationships(package, names, findings)
            scan_content_types(package, findings)
    except BadZipFile:
        findings.append(finding("medium", "Invalid ZIP package", "Office Open XML files should be valid ZIP packages"))

    return {"metadata": metadata, "findings": findings}


def read_metadata(package: ZipFile, metadata: dict[str, str], findings: list[dict[str, str]]) -> None:
    for name in ("docProps/core.xml", "docProps/app.xml"):
        if name not in package.namelist():
            continue
        try:
            root = ElementTree.fromstring(package.read(name))
            flatten_xml(root, metadata)
        except ElementTree.ParseError as exc:
            findings.append(finding("low", "Unreadable metadata XML", f"{name}: {exc}"))


def flatten_xml(node: ElementTree.Element, metadata: dict[str, str], prefix: str = "") -> None:
    tag = strip_namespace(node.tag)
    next_prefix = f"{prefix}.{tag}" if prefix else tag
    text = (node.text or "").strip()

    if text and len(node) == 0:
        metadata[next_prefix] = text

    for child in node:
        flatten_xml(child, metadata, next_prefix)


def scan_names(names: list[str], findings: list[dict[str, str]]) -> None:
    for name in names:
        lower = name.lower()

        if lower.endswith("vbaproject.bin"):
            findings.append(finding("critical", "VBA macro project", f"{name} is present"))

        if "/embeddings/" in lower or "oleobject" in lower:
            findings.append(finding("high", "Embedded object", f"{name} may contain an embedded payload or OLE object"))

        if lower.endswith(".bin") and not lower.endswith("vbaproject.bin"):
            findings.append(finding("medium", "Binary part", f"{name} is a binary stream inside the document package"))

        if "activex" in lower:
            findings.append(finding("high", "ActiveX content", f"{name} references ActiveX content"))


def scan_relationships(package: ZipFile, names: list[str], findings: list[dict[str, str]]) -> None:
    for name in [item for item in names if item.endswith(".rels")]:
        try:
            root = ElementTree.fromstring(package.read(name))
        except ElementTree.ParseError as exc:
            findings.append(finding("low", "Unreadable relationship XML", f"{name}: {exc}"))
            continue

        for relationship in root:
            target = relationship.attrib.get("Target", "")
            rel_type = relationship.attrib.get("Type", "")
            mode = relationship.attrib.get("TargetMode", "")
            rel_type_lower = rel_type.lower()

            if mode.lower() == "external" or target.lower().startswith(("http://", "https://", "file:")):
                severity = "critical" if "attachedtemplate" in rel_type_lower else "high"
                findings.append(finding(severity, "External relationship", f"{name} points to {target or 'an external target'}"))

            if "attachedtemplate" in rel_type_lower:
                findings.append(finding("critical", "Attached template", f"{name} references an attached template target"))


def scan_content_types(package: ZipFile, findings: list[dict[str, str]]) -> None:
    if "[Content_Types].xml" not in package.namelist():
        return

    xml = package.read("[Content_Types].xml").decode("utf-8", errors="ignore").lower()
    risky_types = [
        ("vba", "Macro content type", "Package declares macro-related content"),
        ("oleobject", "OLE content type", "Package declares OLE object content"),
        ("activex", "ActiveX content type", "Package declares ActiveX content"),
    ]

    for needle, name, detail in risky_types:
        if needle in xml:
            findings.append(finding("high", name, detail))


def strip_namespace(tag: str) -> str:
    return tag.split("}", 1)[-1] if "}" in tag else tag
