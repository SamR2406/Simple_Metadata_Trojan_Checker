const PDF_INDICATORS = [
  { token: '/JavaScript', severity: 'high', name: 'PDF JavaScript', detail: 'JavaScript action marker present' },
  { token: '/JS', severity: 'high', name: 'PDF JavaScript shorthand', detail: 'JS action marker present' },
  { token: '/OpenAction', severity: 'medium', name: 'Open action', detail: 'Document defines an action when opened' },
  { token: '/AA', severity: 'medium', name: 'Additional actions', detail: 'Object-level automatic action marker present' },
  { token: '/Launch', severity: 'critical', name: 'Launch action', detail: 'Document may attempt to launch an external program or file' },
  { token: '/EmbeddedFile', severity: 'high', name: 'Embedded file', detail: 'Document contains or references an embedded file stream' },
  { token: '/RichMedia', severity: 'high', name: 'Rich media', detail: 'Document contains rich media content' },
  { token: '/AcroForm', severity: 'medium', name: 'Interactive form', detail: 'Document contains an interactive form' },
  { token: '/XFA', severity: 'high', name: 'XFA form', detail: 'Document contains XML Forms Architecture content' },
  { token: '/ObjStm', severity: 'low', name: 'Object streams', detail: 'Compressed object streams can hide content from naive scanners' },
  { token: '/URI', severity: 'low', name: 'URI action', detail: 'Document contains URI action markers' },
  { token: '/SubmitForm', severity: 'medium', name: 'Submit form action', detail: 'Document may submit form data externally' }
];

export function scanPdf(buffer) {
  const text = buffer.toString('latin1');
  const findings = [];
  const metadata = extractPdfMetadata(text);

  for (const indicator of PDF_INDICATORS) {
    const count = countToken(text, indicator.token);
    if (count > 0) {
      findings.push({
        severity: indicator.severity,
        name: indicator.name,
        detail: `${indicator.detail}; occurrences: ${count}`
      });
    }
  }

  if (!text.includes('%%EOF')) {
    findings.push({
      severity: 'medium',
      name: 'Missing EOF marker',
      detail: 'PDF does not contain the expected EOF marker'
    });
  }

  if (countToken(text, 'xref') === 0) {
    findings.push({
      severity: 'low',
      name: 'No xref table marker',
      detail: 'PDF lacks a plain xref marker; it may use streams or be malformed'
    });
  }

  return { metadata, findings };
}

function extractPdfMetadata(text) {
  const keys = ['Title', 'Author', 'Subject', 'Creator', 'Producer', 'CreationDate', 'ModDate'];
  const metadata = {};

  for (const key of keys) {
    const match = text.match(new RegExp(`/${key}\\s*\\(([^)]{0,500})\\)`));
    if (match) {
      metadata[key] = cleanPdfString(match[1]);
    }
  }

  return metadata;
}

function cleanPdfString(value) {
  return value.replaceAll('\\)', ')').replaceAll('\\(', '(').replace(/\s+/g, ' ').trim();
}

function countToken(text, token) {
  let count = 0;
  let offset = 0;
  while (true) {
    const index = text.indexOf(token, offset);
    if (index === -1) return count;
    count += 1;
    offset = index + token.length;
  }
}
