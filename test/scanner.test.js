import { mkdtemp, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import JSZip from 'jszip';
import { scanFile } from '../src/scanner.js';

test('flags active PDF indicators and extracts metadata', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'meta-horse-'));
  const file = path.join(dir, 'sample.pdf');
  await writeFile(
    file,
    `%PDF-1.7
1 0 obj
<< /Title (Quarterly Report) /Author (Analyst) /OpenAction 2 0 R /JavaScript 3 0 R /EmbeddedFile 4 0 R >>
endobj
xref
%%EOF`
  );

  const result = await scanFile(file);

  assert.equal(result.type, 'pdf');
  assert.equal(result.metadata.Title, 'Quarterly Report');
  assert.equal(result.metadata.Author, 'Analyst');
  assert(result.findings.some((finding) => finding.name === 'PDF JavaScript'));
  assert(result.findings.some((finding) => finding.name === 'Embedded file'));
  assert.equal(result.risk, 'high');
});

test('flags Office macros, embedded objects, and external relationships', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'meta-horse-'));
  const file = path.join(dir, 'sample.docm');
  const zip = new JSZip();

  zip.file(
    '[Content_Types].xml',
    `<Types>
      <Override PartName="/word/vbaProject.bin" ContentType="application/vnd.ms-office.vbaProject"/>
      <Override PartName="/word/activeX/activeX1.xml" ContentType="application/vnd.ms-office.activeX+xml"/>
    </Types>`
  );
  zip.file(
    'docProps/core.xml',
    `<cp:coreProperties xmlns:cp="x" xmlns:dc="x"><dc:title>Plan</dc:title><dc:creator>Sam</dc:creator></cp:coreProperties>`
  );
  zip.file(
    'word/_rels/settings.xml.rels',
    `<Relationships>
      <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate" TargetMode="External" Target="https://example.invalid/template.dotm"/>
    </Relationships>`
  );
  zip.file('word/vbaProject.bin', Buffer.from([1, 2, 3]));
  zip.file('word/embeddings/oleObject1.bin', Buffer.from([4, 5, 6]));

  await writeFile(file, await zip.generateAsync({ type: 'nodebuffer' }));

  const result = await scanFile(file);

  assert.equal(result.type, 'office-open-xml');
  assert.equal(result.metadata['coreProperties.title'], 'Plan');
  assert(result.findings.some((finding) => finding.name === 'VBA macro project'));
  assert(result.findings.some((finding) => finding.name === 'External relationship'));
  assert(result.findings.some((finding) => finding.name === 'Attached template'));
  assert.equal(result.risk, 'critical');
});

test('triages legacy OLE Office files with macro markers', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'meta-horse-'));
  const file = path.join(dir, 'sample.doc');
  const header = Buffer.from('d0cf11e0a1b11ae1', 'hex');
  const body = Buffer.from('VBA Document_Open CreateObject powershell', 'utf16le');

  await writeFile(file, Buffer.concat([header, body]));

  const result = await scanFile(file);

  assert.equal(result.type, 'office-ole');
  assert(result.findings.some((finding) => finding.name === 'Document_Open marker'));
  assert(result.findings.some((finding) => finding.name === 'PowerShell marker'));
  assert.equal(result.risk, 'critical');
});
