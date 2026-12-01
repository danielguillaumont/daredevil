import { useEffect, useState } from "react";
import { SENSE_LABEL, SIMULATED_LABEL, loadVerdict, type Case, type CaseFile } from "../api";

const STATE_ICON: Record<CaseFile["senses"][number]["state"], string> = {
  silent: "silent",
  degraded: "degraded",
  active: "active",
  unknown: "unknown",
};

interface Props {
  caseData: Case;
  onClose: () => void;
}

type Load = { kind: "loading" } | { kind: "ready"; file: CaseFile } | { kind: "error"; message: string };

export function CaseView({ caseData, onClose }: Props) {
  const [load, setLoad] = useState<Load>({ kind: "loading" });

  useEffect(() => {
    let alive = true;
    loadVerdict(caseData.case_id)
      .then((file) => alive && setLoad({ kind: "ready", file }))
      .catch((err: unknown) => alive && setLoad({ kind: "error", message: String(err) }));
    return () => {
      alive = false;
    };
  }, [caseData.case_id]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const file = load.kind === "ready" ? load.file : null;
  return (
    <div className="case-overlay" role="dialog" aria-modal="true" aria-label={`Case ${caseData.case_id}`}>
      <article className="case" data-testid="case-view">
        <header className="case-head">
          <div>
            <p className="eyebrow">
              Case {caseData.case_id} · {caseData.host_id} · <span className={`sev sev-${caseData.severity}`}>{caseData.severity}</span>
            </p>
            <h1>{file?.headline ?? "Writing the case file…"}</h1>
          </div>
          <button className="close" onClick={onClose} aria-label="Close case">
            ✕
          </button>
        </header>
        {file?.simulated && <p className="sim-banner">{SIMULATED_LABEL}</p>}
        {load.kind === "error" && <p className="error">Verdict failed: {load.message}</p>}

        <div className="case-grid">
          <section>
            <h2>Verdict</h2>
            {file ? (
              <>
                <p className="summary">{file.summary}</p>
                <p className="muted">
                  Confidence {Math.round(file.confidence * 100)}% · ATT&CK {file.attack.join(", ")} · by {file.generated_by}
                </p>
                <h3>Senses</h3>
                <ul className="sense-states">
                  {file.senses.map((s) => (
                    <li key={s.sense} className={`state-${s.state}`}>
                      <span className="dot" />
                      <span>
                        <strong>{SENSE_LABEL[s.sense]}</strong> <span className="state">{STATE_ICON[s.state]}</span>
                      </span>
                      <small>{s.detail}</small>
                    </li>
                  ))}
                </ul>
                <h3>Recommended containment</h3>
                <p className="muted">Recommendations only. Verdict never runs a response action.</p>
                <ol className="containment">
                  {file.containment.map((c) => (
                    <li key={c}>{c}</li>
                  ))}
                </ol>
                {file.next_queries.length > 0 && (
                  <>
                    <h3>Next queries</h3>
                    {file.next_queries.map((q) => (
                      <pre key={q}>
                        <code>{q}</code>
                      </pre>
                    ))}
                  </>
                )}
              </>
            ) : (
              <p className="muted">Loading…</p>
            )}
          </section>
          <section>
            <h2>Timeline (UTC)</h2>
            <ol className="case-timeline">
              {caseData.timeline.map((e, i) => (
                <li key={`${e.time}-${i}`} className={e.source.startsWith("DD-") ? "finding" : "evidence"}>
                  <time>{e.time.slice(11, 19)}</time>
                  <span className="src">{e.source}</span>
                  <span>{e.description}</span>
                </li>
              ))}
            </ol>
            <h3>Findings</h3>
            <ul className="findings">
              {caseData.findings.map((f) => (
                <li key={f.finding_id} className={`sev-${f.severity}`}>
                  <strong>
                    {f.detection_id} {f.title}
                  </strong>{" "}
                  <span className="sev">{f.severity}</span>
                  <small>{f.summary}</small>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </article>
    </div>
  );
}
