import { SENSE_LABEL, hhmm, type HostFrame, type Mark, type RadarHost } from "../api";

const STATUS_LINE: Record<HostFrame["status"], string> = {
  ok: "All six senses report at their normal rate.",
  asleep: "Every sense went quiet together: a sleeping or powered-off machine. No alert.",
  alert: "A detection has been raised on this host.",
  blinded:
    "The EDR is silent while other senses still see the host working. Treat it as blinded and act through network and identity controls.",
};

interface HostPanelProps {
  host: RadarHost;
  frame: HostFrame | undefined;
  /** Cases already raised at the current replay time. */
  caseIds: string[];
  onOpenCase: (caseId: string) => void;
}

export function HostPanel({ host, frame, caseIds, onOpenCase }: HostPanelProps) {
  const status = frame?.status ?? host.status;
  const cells = frame?.cells ?? host.cells;
  return (
    <section className={`panel host-panel status-${status}`} data-testid="host-panel">
      <header>
        <h2>{host.host_id}</h2>
        <span className={`pill status-${status}`}>{status}</span>
      </header>
      <p className="muted">
        {host.kind} · {host.ips.join(", ") || "no IP"} · {host.fqdn ?? ""}
      </p>
      <p>{STATUS_LINE[status]}</p>
      <ul className="senses">
        {cells.map((cell) => {
          const expected = cell.expected ?? 0;
          const ratio = expected > 0 ? Math.min(cell.count / expected, 1.5) : cell.count > 0 ? 1 : 0;
          return (
            <li key={cell.sense} className={`light-${cell.light}`}>
              <span className="dot" />
              <span className="name">{SENSE_LABEL[cell.sense]}</span>
              <span className="bar">
                <span style={{ width: `${(ratio / 1.5) * 100}%` }} />
              </span>
              <span className="num">
                {cell.count}
                {cell.expected !== null && <small> / ~{Math.round(cell.expected)}</small>}
              </span>
            </li>
          );
        })}
      </ul>
      {caseIds.length > 0 && (
        <div className="cases">
          {caseIds.map((id) => (
            <button key={id} className="case-button" onClick={() => onOpenCase(id)} data-testid="open-case">
              Open case {id} →
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

interface FeedProps {
  marks: Mark[];
  now: string | undefined;
  onOpenCase: (caseId: string) => void;
}

export function EventFeed({ marks, now, onOpenCase }: FeedProps) {
  const visible = now ? marks.filter((m) => m.t <= now) : marks;
  return (
    <section className="panel feed" data-testid="feed">
      <header>
        <h2>Detections</h2>
        <span className="muted">{visible.length} so far</span>
      </header>
      {visible.length === 0 ? (
        <p className="muted">Quiet. Silence alone is not an alert: only silence that the other senses contradict.</p>
      ) : (
        <ol>
          {[...visible].reverse().map((m) => (
            <li key={m.finding_id} className={`sev-${m.severity}`}>
              <time>{hhmm(m.t)}</time>
              <span className="det">{m.detection_id}</span>
              <span className="title">
                {m.title}
                <small>{m.host_id}</small>
              </span>
              {m.case_id && (
                <button className="link" onClick={() => m.case_id && onOpenCase(m.case_id)}>
                  case
                </button>
              )}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
