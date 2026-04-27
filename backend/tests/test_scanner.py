from io import BytesIO
import unittest
from zipfile import ZipFile

from app.scanner import scan_bytes


class ScannerTests(unittest.TestCase):
    def test_flags_active_pdf_indicators_and_metadata(self):
        data = b"""%PDF-1.7
1 0 obj
<< /Title (Quarterly Report) /Author (Analyst) /OpenAction 2 0 R /JavaScript 3 0 R /EmbeddedFile 4 0 R >>
endobj
xref
%%EOF"""

        result = scan_bytes(data, "sample.pdf")

        self.assertEqual(result["type"], "pdf")
        self.assertEqual(result["metadata"]["Title"], "Quarterly Report")
        self.assertTrue(any(item["name"] == "PDF JavaScript" for item in result["findings"]))
        self.assertTrue(any(item["name"] == "Embedded file" for item in result["findings"]))
        self.assertEqual(result["risk"], "high")


    def test_flags_office_macros_embedded_objects_and_external_relationships(self):
        stream = BytesIO()
        with ZipFile(stream, "w") as package:
            package.writestr(
                "[Content_Types].xml",
                """<Types>
              <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
              <Override PartName="/word/activeX/activeX1.xml" ContentType="application/vnd.ms-office.activeX+xml"/>
            </Types>""",
            )
            package.writestr(
                "docProps/core.xml",
                """<cp:coreProperties xmlns:cp="x" xmlns:dc="x">
              <dc:title>Plan</dc:title><dc:creator>Sam</dc:creator>
            </cp:coreProperties>""",
            )
            package.writestr(
                "word/_rels/settings.xml.rels",
                """<Relationships>
              <Relationship Id="rId1"
                Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate"
                TargetMode="External"
                Target="https://example.invalid/template.dotm"/>
            </Relationships>""",
            )
            package.writestr("word/vbaProject.bin", b"\x01\x02\x03")
            package.writestr("word/embeddings/oleObject1.bin", b"\x04\x05\x06")

        result = scan_bytes(stream.getvalue(), "sample.docm")

        self.assertEqual(result["type"], "office-open-xml")
        self.assertEqual(result["metadata"]["coreProperties.title"], "Plan")
        self.assertTrue(any(item["name"] == "VBA macro project" for item in result["findings"]))
        self.assertTrue(any(item["name"] == "External relationship" for item in result["findings"]))
        self.assertEqual(result["risk"], "critical")


    def test_triages_legacy_ole_office_files_with_macro_markers(self):
        data = bytes.fromhex("d0cf11e0a1b11ae1") + "VBA Document_Open CreateObject powershell".encode("utf-16le")

        result = scan_bytes(data, "sample.doc")

        self.assertEqual(result["type"], "office-ole")
        self.assertTrue(any(item["name"] == "Document_Open marker" for item in result["findings"]))
        self.assertTrue(any(item["name"] == "PowerShell marker" for item in result["findings"]))
        self.assertEqual(result["risk"], "critical")


if __name__ == "__main__":
    unittest.main()
