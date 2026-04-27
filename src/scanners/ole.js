const OLE_INDICATORS = [
  { token: 'VBA', severity: 'critical', name: 'VBA marker', detail: 'Legacy Office file contains a VBA marker' },
  { token: 'Macros', severity: 'high', name: 'Macro storage marker', detail: 'Legacy Office file contains a macro storage marker' },
  { token: 'Attribut', severity: 'medium', name: 'VBA attribute text', detail: 'VBA source often contains Attribute records' },
  { token: 'AutoOpen', severity: 'critical', name: 'AutoOpen marker', detail: 'Document contains an automatic-open macro name' },
  { token: 'Document_Open', severity: 'critical', name: 'Document_Open marker', detail: 'Document contains an automatic-open macro event name' },
  { token: 'Shell', severity: 'high', name: 'Shell marker', detail: 'Document contains text associated with shell execution' },
  { token: 'CreateObject', severity: 'high', name: 'CreateObject marker', detail: 'Document contains text associated with COM automation' },
  { token: 'http://', severity: 'medium', name: 'HTTP URL', detail: 'Document contains an HTTP URL string' },
  { token: 'https://', severity: 'medium', name: 'HTTPS URL', detail: 'Document contains an HTTPS URL string' },
  { token: 'powershell', severity: 'high', name: 'PowerShell marker', detail: 'Document contains a PowerShell string' },
  { token: 'cmd.exe', severity: 'high', name: 'Command shell marker', detail: 'Document contains a command shell string' }
];

export function scanOle(buffer) {
  const latin = buffer.toString('latin1');
  const utf16 = buffer.toString('utf16le');
  const findings = [
    {
      severity: 'info',
      name: 'Legacy Office container',
      detail: 'OLE compound documents are complex binary containers; use this result as triage'
    }
  ];

  for (const indicator of OLE_INDICATORS) {
    const count = countToken(latin, indicator.token) + countToken(utf16, indicator.token);
    if (count > 0) {
      findings.push({
        severity: indicator.severity,
        name: indicator.name,
        detail: `${indicator.detail}; occurrences: ${count}`
      });
    }
  }

  return { metadata: {}, findings };
}

function countToken(text, token) {
  const lowerText = text.toLowerCase();
  const lowerToken = token.toLowerCase();
  let count = 0;
  let offset = 0;
  while (true) {
    const index = lowerText.indexOf(lowerToken, offset);
    if (index === -1) return count;
    count += 1;
    offset = index + lowerToken.length;
  }
}
