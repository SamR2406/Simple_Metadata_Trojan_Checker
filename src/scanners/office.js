import JSZip from 'jszip';
import { XMLParser } from 'fast-xml-parser';

const parser = new XMLParser({
  ignoreAttributes: false,
  attributeNamePrefix: '@_',
  removeNSPrefix: true
});

export async function scanOffice(buffer) {
  const zip = await JSZip.loadAsync(buffer);
  const names = Object.keys(zip.files);
  const findings = [];
  const metadata = {};

  await readMetadata(zip, metadata, findings);
  scanNames(names, findings);
  await scanRelationships(zip, names, findings);
  await scanContentTypes(zip, findings);

  return { metadata, findings };
}

async function readMetadata(zip, metadata, findings) {
  await readXmlMetadata(zip, 'docProps/core.xml', metadata, findings);
  await readXmlMetadata(zip, 'docProps/app.xml', metadata, findings);
}

async function readXmlMetadata(zip, name, metadata, findings) {
  const file = zip.file(name);
  if (!file) return;

  try {
    const xml = await file.async('text');
    flattenMetadata(parser.parse(xml), metadata);
  } catch (error) {
    findings.push({
      severity: 'low',
      name: 'Unreadable metadata XML',
      detail: `${name}: ${error.message}`
    });
  }
}

function flattenMetadata(value, metadata, prefix = '') {
  if (!value || typeof value !== 'object') return;

  for (const [key, child] of Object.entries(value)) {
    if (key.startsWith('@_')) continue;
    const nextPrefix = prefix ? `${prefix}.${key}` : key;
    if (typeof child === 'string' || typeof child === 'number' || typeof child === 'boolean') {
      metadata[nextPrefix] = String(child);
    } else {
      flattenMetadata(child, metadata, nextPrefix);
    }
  }
}

function scanNames(names, findings) {
  for (const name of names) {
    const lower = name.toLowerCase();

    if (lower.endsWith('vbaproject.bin')) {
      findings.push({
        severity: 'critical',
        name: 'VBA macro project',
        detail: `${name} is present`
      });
    }

    if (lower.includes('/embeddings/') || lower.includes('oleobject')) {
      findings.push({
        severity: 'high',
        name: 'Embedded object',
        detail: `${name} may contain an embedded payload or OLE object`
      });
    }

    if (lower.endsWith('.bin') && !lower.endsWith('vbaproject.bin')) {
      findings.push({
        severity: 'medium',
        name: 'Binary part',
        detail: `${name} is a binary stream inside the document package`
      });
    }

    if (lower.includes('activex')) {
      findings.push({
        severity: 'high',
        name: 'ActiveX content',
        detail: `${name} references ActiveX content`
      });
    }
  }
}

async function scanRelationships(zip, names, findings) {
  const relationshipNames = names.filter((name) => name.endsWith('.rels'));

  for (const name of relationshipNames) {
    const xml = await zip.file(name).async('text');
    let parsed;
    try {
      parsed = parser.parse(xml);
    } catch (error) {
      findings.push({
        severity: 'low',
        name: 'Unreadable relationship XML',
        detail: `${name}: ${error.message}`
      });
      continue;
    }

    const relationships = normalizeArray(parsed?.Relationships?.Relationship);
    for (const relationship of relationships) {
      const target = String(relationship['@_Target'] ?? '');
      const type = String(relationship['@_Type'] ?? '');
      const mode = String(relationship['@_TargetMode'] ?? '');

      if (mode.toLowerCase() === 'external' || /^https?:\/\//i.test(target) || /^file:/i.test(target)) {
        findings.push({
          severity: type.toLowerCase().includes('attachedtemplate') ? 'critical' : 'high',
          name: 'External relationship',
          detail: `${name} points to ${target || 'an external target'}`
        });
      }

      if (type.toLowerCase().includes('attachedtemplate')) {
        findings.push({
          severity: 'critical',
          name: 'Attached template',
          detail: `${name} references an attached template target`
        });
      }
    }
  }
}

async function scanContentTypes(zip, findings) {
  const file = zip.file('[Content_Types].xml');
  if (!file) return;

  const xml = await file.async('text');
  const lower = xml.toLowerCase();
  const riskyTypes = [
    ['vba', 'Macro content type', 'Package declares macro-related content'],
    ['oleobject', 'OLE content type', 'Package declares OLE object content'],
    ['activex', 'ActiveX content type', 'Package declares ActiveX content']
  ];

  for (const [needle, name, detail] of riskyTypes) {
    if (lower.includes(needle)) {
      findings.push({ severity: 'high', name, detail });
    }
  }
}

function normalizeArray(value) {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}
