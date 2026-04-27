import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { scanOffice } from './scanners/office.js';
import { scanOle } from './scanners/ole.js';
import { scanPdf } from './scanners/pdf.js';
import { scoreFindings } from './score.js';

export async function scanFile(file) {
  const buffer = await readFile(file);
  const type = detectType(file, buffer);
  const result = {
    file,
    type,
    score: 0,
    risk: 'unknown',
    metadata: {},
    findings: [],
    errors: []
  };

  try {
    if (type === 'pdf') {
      Object.assign(result, scanPdf(buffer));
    } else if (type === 'office-open-xml') {
      Object.assign(result, await scanOffice(buffer));
    } else if (type === 'office-ole') {
      Object.assign(result, scanOle(buffer));
    } else {
      result.findings.push({
        severity: 'info',
        name: 'Unsupported file type',
        detail: `Skipping ${path.extname(file) || 'unknown extension'}`
      });
    }
  } catch (error) {
    result.errors.push(error.message);
  }

  const scored = scoreFindings(result.findings);
  result.score = scored.score;
  result.risk = scored.risk;
  return result;
}

function detectType(file, buffer) {
  const ext = path.extname(file).toLowerCase();
  if (buffer.subarray(0, 5).toString('ascii') === '%PDF-') {
    return 'pdf';
  }
  if (
    ['.docx', '.docm', '.xlsx', '.xlsm', '.pptx', '.pptm'].includes(ext) ||
    buffer.subarray(0, 4).toString('hex') === '504b0304'
  ) {
    return 'office-open-xml';
  }
  if (
    ['.doc', '.xls', '.ppt', '.dot', '.xlt', '.pot'].includes(ext) ||
    buffer.subarray(0, 8).toString('hex') === 'd0cf11e0a1b11ae1'
  ) {
    return 'office-ole';
  }
  return 'unsupported';
}
