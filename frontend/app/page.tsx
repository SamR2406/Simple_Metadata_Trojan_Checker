"use client";

import { ChangeEvent, FormEvent, useState } from "react";
import { FileSearch, Loader2, Upload } from "lucide-react";

type Finding = {
  severity: "info" | "low" | "medium" | "high" | "critical";
  name: string;
  detail: string;
};

type ScanResult = {
  file: string;
  type: string;
  score: number;
  risk: "clean" | "low" | "medium" | "high" | "critical" | "unknown";
  metadata: Record<string, string>;
  findings: Finding[];
  errors: string[];
};

const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000";

export default function Home() {
  const [file, setFile] = useState<File | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function scan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!file) return;

    setLoading(true);
    setError("");
    setResult(null);

    const body = new FormData();
    body.append("file", file);

    try {
      const response = await fetch(`${API_URL}/scan`, {
        method: "POST",
        body
      });

      if (!response.ok) {
        const payload = await response.json().catch(() => null);
        throw new Error(payload?.detail ?? `Scan failed with HTTP ${response.status}`);
      }

      setResult(await response.json());
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : "Scan failed");
    } finally {
      setLoading(false);
    }
  }

  function selectFile(event: ChangeEvent<HTMLInputElement>) {
    setFile(event.target.files?.[0] ?? null);
    setResult(null);
    setError("");
  }

  return (
    <main className="shell">
      <div className="workspace">
        <section className="panel">
          <h1 className="title">Metadata Trojan Checker</h1>
          <p className="copy">
            Upload a PDF or Office document. The Python backend reads the file as bytes and checks for metadata,
            embedded content, macros, external relationships, and active document features.
          </p>

          <form onSubmit={scan}>
            <label className="drop">
              <input
                type="file"
                accept=".pdf,.doc,.docx,.docm,.xls,.xlsx,.xlsm,.ppt,.pptx,.pptm,.dot,.xlt,.pot"
                onChange={selectFile}
              />
              <span>
                <Upload size={34} strokeWidth={1.8} />
                <strong>{file ? file.name : "Choose a document"}</strong>
                <span>PDF, Word, Excel, PowerPoint, old or new formats</span>
              </span>
            </label>

            <button className="button" disabled={!file || loading} type="submit">
              {loading ? <Loader2 size={18} className="spin" /> : <FileSearch size={18} />}
              {loading ? "Scanning" : "Scan file"}
            </button>
          </form>

          {error && <div className="error">{error}</div>}
        </section>

        <section className="panel">
          {result ? <Report result={result} /> : <EmptyState />}
        </section>
      </div>
    </main>
  );
}

function EmptyState() {
  return (
    <div className="empty">
      <div>
        <FileSearch size={42} strokeWidth={1.6} />
        <p>Scan results will appear here.</p>
      </div>
    </div>
  );
}

function Report({ result }: { result: ScanResult }) {
  const metadata = Object.entries(result.metadata);

  return (
    <>
      <div className="summary">
        <div className="metric">
          <span>Risk</span>
          <strong className={`risk-${result.risk}`}>{result.risk}</strong>
        </div>
        <div className="metric">
          <span>Score</span>
          <strong>{result.score}</strong>
        </div>
        <div className="metric">
          <span>Type</span>
          <strong>{result.type}</strong>
        </div>
      </div>

      <h2 className="section-title">Metadata</h2>
      {metadata.length > 0 ? (
        <table className="table">
          <thead>
            <tr>
              <th>Key</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>
            {metadata.map(([key, value]) => (
              <tr key={key}>
                <td>{key}</td>
                <td>{value}</td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p className="copy">No metadata fields were extracted.</p>
      )}

      <h2 className="section-title">Findings</h2>
      {result.findings.length > 0 ? (
        result.findings.map((finding, index) => (
          <div className="finding" key={`${finding.name}-${index}`}>
            <span className={`badge risk-${finding.severity}`}>{finding.severity}</span>
            <div>
              <strong>{finding.name}</strong>
              <p className="copy">{finding.detail}</p>
            </div>
          </div>
        ))
      ) : (
        <p className="copy">No suspicious indicators were found.</p>
      )}

      {result.errors.length > 0 && (
        <>
          <h2 className="section-title">Errors</h2>
          {result.errors.map((item) => (
            <p className="error" key={item}>
              {item}
            </p>
          ))}
        </>
      )}
    </>
  );
}
