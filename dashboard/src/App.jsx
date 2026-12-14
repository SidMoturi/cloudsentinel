import { useState, useEffect } from "react";

const API = "http://localhost:8000";

export default function App() {
  const [data, setData] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState(null);

  // Load any existing results on mount (may be empty until first scan).
  useEffect(() => {
    fetch(`${API}/findings`)
      .then((r) => r.json())
      .then((d) => { if (d.summary) setData(d); })
      .catch(() => {}); // backend not up yet is fine; the scan button reports it
  }, []);

  async function runScan() {
    setScanning(true);
    setError(null);
    try {
      const res = await fetch(`${API}/scan`, { method: "POST" });
      if (!res.ok) throw new Error(`Scan failed (${res.status})`);
      setData(await res.json());
    } catch (e) {
      setError("Could not reach the scanner. Is the API running on port 8000?");
    } finally {
      setScanning(false);
    }
  }

  const summary = data?.summary;

  return (
    <div className="shell">
      <header className="masthead">
        <div className="wordmark">Cloud<span className="tick">Sentinel</span></div>
        <div className="meta">
          {data?.account_id ? <>account {data.account_id}<br /></> : null}
          {data?.scanned_at ? `scanned ${new Date(data.scanned_at).toLocaleString()}` : "no scan yet"}
        </div>
      </header>

      <div className="scanbar">
        <button className="scan-btn" onClick={runScan} disabled={scanning}>
          {scanning ? "Scanning…" : "Run scan"}
        </button>
        <span className="scan-status">
          {scanning
            ? "Collecting resources and evaluating policies"
            : error
            ? error
            : summary
            ? `${summary.resources_scanned} resources · ${summary.policies_evaluated} policies`
            : "Run a scan to evaluate this account"}
        </span>
      </div>

      {summary && data.not_checked?.length > 0 ? <NotChecked items={data.not_checked} /> : null}

      {summary ? <Console summary={summary} isComplete={!data.not_checked?.length} /> : null}

      {summary && data.attack_paths && data.attack_paths.length > 0 ? (
        <>
          <div className="section-label alert">Attack paths · toxic combinations</div>
          <div className="paths">
            {data.attack_paths.map((p, i) => (
              <AttackPath key={i} path={p} />
            ))}
          </div>
        </>
      ) : null}

      {summary ? (
        <>
          <div className="section-label">Findings · ranked by risk</div>
          {data.findings.length === 0 ? (
            <div className="findings">
              <div className="empty">
                <div className="empty-title">No violations found</div>
                <div className="empty-sub">
                  {data.not_checked?.length > 0
                    ? "But part of the account couldn't be checked, so this isn't an all-clear."
                    : "Every policy was evaluated and nothing was flagged in this account."}
                </div>
              </div>
            </div>
          ) : (
            <div className="findings">
              {data.findings.map((f) => (
                <FindingRow key={f.finding_id} f={f} />
              ))}
            </div>
          )}
        </>
      ) : (
        <div className="findings">
          <div className="empty">
            <div className="empty-title">Console standing by</div>
            <div className="empty-sub">Run a scan to see your account's security posture.</div>
          </div>
        </div>
      )}
    </div>
  );
}

function AttackPath({ path }) {
  return (
    <div className="path">
      <div className="path-chain">
        {path.steps.map((s, i) => (
          <span key={i} className="path-step-wrap">
            <span className={`path-step ${s.kind}`}>{s.name}</span>
            {i < path.steps.length - 1 ? <span className="path-arrow">→</span> : null}
          </span>
        ))}
      </div>
      <div className="path-summary">{path.summary}</div>
    </div>
  );
}

function NotChecked({ items }) {
  return (
    <details className="not-checked">
      <summary>
        Not a complete scan: {items.length} {items.length === 1 ? "thing" : "things"} couldn't be checked
      </summary>
      <ul>
        {items.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
    </details>
  );
}

function Console({ summary, isComplete }) {
  const { posture, severity_counts } = summary;
  return (
    <div className="console">
      <div className="readout">
        <div className="readout-label">Posture{isComplete ? "" : " (incomplete)"}</div>
        <div>
          <span className="readout-score">{posture.score}</span>
          <span className="readout-scale">/100</span>
        </div>
        <div className="readout-breakdown">
          {posture.breakdown.map((b, i) => (
            <span key={i}>{b}</span>
          ))}
        </div>
      </div>
      <div className="tiles">
        <Tile cls="crit" label="Critical" value={severity_counts.critical} />
        <Tile cls="high" label="High" value={severity_counts.high} />
        <Tile cls="med" label="Medium" value={severity_counts.medium} />
        <Tile cls="low" label="Low" value={severity_counts.low} />
      </div>
    </div>
  );
}

function Tile({ cls, label, value }) {
  return (
    <div className={`tile ${cls}`}>
      <div className="tile-label">{label}</div>
      <div className="tile-value">{value}</div>
    </div>
  );
}

function FindingRow({ f }) {
  const [open, setOpen] = useState(false);
  return (
    <div className={`finding ${f.severity} ${open ? "open" : ""}`}>
      <div className="finding-head" onClick={() => setOpen(!open)}>
        <div className="score-chip">{f.risk_score}</div>
        <div className="sev-tag">{f.severity}</div>
        <div>
          <div className="finding-policy">{f.policy_id}</div>
          <div className="finding-resource">
            {f.grouped
              ? `${f.resource_count} resources affected`
              : f.resource_id}
          </div>
        </div>
        <div className="chev">▶</div>
      </div>
      {open ? (
        <div className="finding-detail">
          <div className="detail-row">
            <div className="detail-label">{f.title}</div>
            <div className="detail-body">{f.description}</div>
          </div>
          {f.remediation ? (
            <div className="detail-row">
              <div className="detail-label">How to fix it</div>
              <div className="detail-body">{f.remediation}</div>
            </div>
          ) : null}
          <div className="detail-row">
            <div className="detail-label">Risk score {f.risk_score}/10 — how it was derived</div>
            <div className="breakdown-pills">
              {f.risk_breakdown.map((b, i) => (
                <span className="pill" key={i}>{b}</span>
              ))}
            </div>
          </div>
          {f.grouped ? (
            <div className="detail-row">
              <div className="detail-label">Affected resources ({f.resource_count})</div>
              <div className="grouped-resources">
                {f.grouped_resource_ids.map((rid, i) => (
                  <span className="grouped-resource" key={i}>{rid}</span>
                ))}
              </div>
            </div>
          ) : null}
          {f.mission_context ? (
            <div className="detail-row">
              <div className="detail-context">{f.mission_context}</div>
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
