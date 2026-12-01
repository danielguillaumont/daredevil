import { useCallback, useEffect, useMemo, useState } from "react";
import { DEMO_LABEL, SIMULATED_LABEL, SITE_HOME, STATIC_DEMO, hhmm, loadRadar, type RadarData } from "./api";
import { CaseView } from "./components/CaseView";
import { EventFeed, HostPanel } from "./components/Panels";
import { Radar } from "./components/Radar";
import { Timeline } from "./components/Timeline";
import markUrl from "./assets/logo-mark.svg";

const FRAME_MS = 320;
const DEFAULT_START = "12:00";
const STATUS_RANK = { ok: 0, asleep: 1, alert: 2, blinded: 3 } as const;

function frameAt(data: RadarData, time: string | null): number {
  if (!time) return data.frames.length - 1;
  const i = data.frames.findIndex((f) => hhmm(f.t) >= time);
  return i < 0 ? data.frames.length - 1 : i;
}

function caseFromHash(): string | null {
  const match = /^#\/case\/(.+)$/.exec(window.location.hash);
  return match?.[1] ? decodeURIComponent(match[1]) : null;
}

export function App() {
  const [data, setData] = useState<RadarData | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [index, setIndex] = useState(0);
  const [playing, setPlaying] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [caseId, setCaseId] = useState<string | null>(caseFromHash);

  useEffect(() => {
    loadRadar()
      .then((loaded) => {
        const params = new URLSearchParams(window.location.search);
        const autoplay = params.get("play") !== "0";
        setData(loaded);
        setIndex(frameAt(loaded, params.get("t") ?? (autoplay ? DEFAULT_START : null)));
        setPlaying(autoplay);
        const worst = [...loaded.hosts].sort((a, b) => STATUS_RANK[b.status] - STATUS_RANK[a.status])[0];
        setSelected(params.get("host") ?? worst?.host_id ?? null);
      })
      .catch((err: unknown) => setError(String(err)));
  }, []);

  useEffect(() => {
    const onHash = () => setCaseId(caseFromHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    if (!playing || !data) return;
    const timer = window.setInterval(() => {
      setIndex((i) => {
        if (i >= data.frames.length - 1) {
          setPlaying(false);
          return i;
        }
        return i + 1;
      });
    }, FRAME_MS);
    return () => window.clearInterval(timer);
  }, [playing, data]);

  const openCase = useCallback((id: string) => {
    window.location.hash = `#/case/${encodeURIComponent(id)}`;
  }, []);
  const closeCase = useCallback(() => {
    history.pushState("", document.title, window.location.pathname + window.location.search);
    setCaseId(null);
  }, []);

  const frame = data?.frames[index];
  const hostFrames = useMemo(() => frame?.hosts ?? [], [frame]);
  const selectedHost = data?.hosts.find((h) => h.host_id === selected);
  const openCaseData = caseId ? data?.cases.find((c) => c.case_id === caseId) : undefined;
  const now = frame?.t;
  const raisedCases = useMemo(
    () => new Set((data?.marks ?? []).filter((m) => now && m.t <= now && m.case_id).map((m) => m.case_id)),
    [data, now],
  );
  const blinded = hostFrames.filter((h) => h.status === "blinded").map((h) => h.host_id);

  if (error) {
    return (
      <main className="fatal">
        <h1>DAREDEVIL</h1>
        <p>
          Could not {STATIC_DEMO ? "load the demo data" : "reach the Radar API"} ({error}).
        </p>
        <p className="muted">
          {STATIC_DEMO ? (
            <a href={SITE_HOME}>Back to the project page</a>
          ) : (
            <>
              Start it with <code>uv run daredevil serve</code>, then reload.
            </>
          )}
        </p>
      </main>
    );
  }
  if (!data) return <main className="fatal muted">Listening…</main>;

  const { meta, scorecards } = data;
  return (
    <div className={`app${blinded.length ? " alarm" : ""}`}>
      {STATIC_DEMO && <DemoBanner />}
      <header className="top">
        <div className="brand">
          <img className="brand-mark" src={markUrl} alt="" width={44} height={44} />
          <div>
            <h1>
              DARE<span>DEVIL</span>
            </h1>
            <p>Silence is a signal.</p>
          </div>
        </div>
        <div className="status-line" data-testid="status-line">
          {blinded.length > 0 ? (
            <strong className="alarm-text">{blinded.join(", ")} blinded: EDR silent, host still active</strong>
          ) : (
            <span className="muted">{hostFrames.length} hosts · no host blinded</span>
          )}
        </div>
        <div className="badges">
          {meta.simulated && (
            <span className="badge sim" title="Fixture replay, not lab evidence" data-testid="simulated">
              {SIMULATED_LABEL}
            </span>
          )}
          {scorecards.lab && (
            <span className="badge" title={scorecards.lab.label}>
              Kingpin lab: {scorecards.lab.run} of {scorecards.lab.total} run
            </span>
          )}
          {scorecards.simulated && (
            <span className="badge sim-score" title={scorecards.simulated.label}>
              Simulated: {scorecards.simulated.detected}/{scorecards.simulated.total} detected
            </span>
          )}
        </div>
      </header>

      <main className="layout">
        <section className="radar-wrap">
          <Radar hosts={data.hosts} frame={hostFrames} selected={selected} onSelect={setSelected} />
          <Timeline
            frames={data.frames}
            marks={data.marks}
            index={index}
            playing={playing}
            onSeek={(i) => {
              setPlaying(false);
              setIndex(i);
            }}
            onTogglePlay={() => {
              if (index >= data.frames.length - 1) setIndex(frameAt(data, DEFAULT_START));
              setPlaying((p) => !p);
            }}
          />
          <p className="legend">
            <span className="light-green">normal</span>
            <span className="light-amber">below baseline</span>
            <span className="light-red">silenced (explained by a detection)</span>
            <span className="light-grey">quiet / asleep</span>
            <span className="muted">Ring: EDR · Event log · Sysmon · Network · DNS · Identity</span>
          </p>
        </section>
        <aside className="side">
          {selectedHost && (
            <HostPanel
              host={selectedHost}
              frame={hostFrames.find((h) => h.host_id === selectedHost.host_id)}
              caseIds={selectedHost.case_ids.filter((id) => raisedCases.has(id))}
              onOpenCase={openCase}
            />
          )}
          <EventFeed marks={data.marks} now={now} onOpenCase={openCase} />
          <p className="source muted">
            Source: {meta.source} · {meta.window_minutes}-minute windows · v{meta.version}
          </p>
        </aside>
      </main>
      {openCaseData && <CaseView caseData={openCaseData} onClose={closeCase} />}
    </div>
  );
}

function DemoBanner() {
  return (
    <aside className="demo-banner" aria-label="About this demo" data-testid="demo-banner">
      <strong>{DEMO_LABEL}</strong>
      <span>
        A replayed day in a three-host lab, computed by Daredevil's real detection code from generated telemetry. Press ▶ or drag
        the timeline; at 14:45 WIN11-LAB-02 is blinded, then open its case.
      </span>
      <a href={SITE_HOME}>About Daredevil</a>
    </aside>
  );
}
