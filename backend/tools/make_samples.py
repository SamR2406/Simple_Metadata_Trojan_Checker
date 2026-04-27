from io import BytesIO
from pathlib import Path
from zipfile import ZipFile


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "samples"


def main() -> None:
    SAMPLES.mkdir(exist_ok=True)
    make_clean_pdf(SAMPLES / "clean.pdf")
    make_suspicious_pdf(SAMPLES / "suspicious-canary.pdf")
    make_suspicious_docm(SAMPLES / "suspicious-canary.docm")
    make_legacy_doc_canary(SAMPLES / "legacy-canary.doc")

    print(f"Created samples in {SAMPLES}")


def make_clean_pdf(path: Path) -> None:
    path.write_bytes(
        b"""%PDF-1.7
1 0 obj
<< /Title (Clean Report) /Author (Training Lab) >>
endobj
xref
%%EOF
"""
    )


def make_suspicious_pdf(path: Path) -> None:
    # This is intentionally inert. It contains scanner canary strings, not working JavaScript or an exploit.
    path.write_bytes(
        b"""%PDF-1.7
1 0 obj
<<
  /Title (Suspicious Canary)
  /Author (Training Lab)
  /OpenAction 2 0 R
  /JavaScript 3 0 R
  /EmbeddedFile 4 0 R
  /URI (https://example.invalid/canary)
>>
endobj
xref
%%EOF
"""
    )


def make_suspicious_docm(path: Path) -> None:
    stream = BytesIO()
    with ZipFile(stream, "w") as package:
        package.writestr(
            "[Content_Types].xml",
            """<Types>
  <Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>
  <Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
  <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
  <Override PartName="/word/activeX/activeX1.xml" ContentType="application/vnd.ms-office.activeX+xml"/>
</Types>""",
        )
        package.writestr(
            "docProps/core.xml",
            """<cp:coreProperties xmlns:cp="x" xmlns:dc="x">
  <dc:title>Suspicious Canary</dc:title>
  <dc:creator>Training Lab</dc:creator>
</cp:coreProperties>""",
        )
        package.writestr(
            "word/document.xml",
            """<w:document xmlns:w="x"><w:body><w:p><w:r><w:t>Harmless scanner canary.</w:t></w:r></w:p></w:body></w:document>""",
        )
        package.writestr(
            "word/_rels/settings.xml.rels",
            """<Relationships>
  <Relationship Id="rId1"
    Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate"
    TargetMode="External"
    Target="https://example.invalid/canary-template.dotm"/>
</Relationships>""",
        )
        package.writestr("word/vbaProject.bin", b"CANARY ONLY: not a valid macro project")
        package.writestr("word/embeddings/oleObject1.bin", b"CANARY ONLY: not an OLE payload")

    path.write_bytes(stream.getvalue())


def make_legacy_doc_canary(path: Path) -> None:
    header = bytes.fromhex("d0cf11e0a1b11ae1")
    markers = "VBA Document_Open CreateObject powershell CANARY ONLY".encode("utf-16le")
    path.write_bytes(header + markers)


if __name__ == "__main__":
    main()
