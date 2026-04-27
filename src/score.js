const WEIGHTS = {
  critical: 40,
  high: 25,
  medium: 10,
  low: 3,
  info: 0
};

export function scoreFindings(findings) {
  const score = Math.min(
    100,
    findings.reduce((total, finding) => total + (WEIGHTS[finding.severity] ?? 0), 0)
  );

  if (score >= 70) return { score, risk: 'critical' };
  if (score >= 40) return { score, risk: 'high' };
  if (score >= 15) return { score, risk: 'medium' };
  if (score > 0) return { score, risk: 'low' };
  return { score, risk: 'clean' };
}
