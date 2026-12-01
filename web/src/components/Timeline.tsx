import { scaleUtc, utcFormat, utcHour } from "d3";
import { useEffect, useMemo, useRef, useState, type PointerEvent } from "react";
import { hhmm, type Frame, type Mark } from "../api";

const H = 76;
const PAD = 24;
const fmt = utcFormat("%H:%M");
const SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"];

interface Props {
  frames: Frame[];
  marks: Mark[];
  index: number;
  playing: boolean;
  onSeek: (index: number) => void;
  onTogglePlay: () => void;
}

export function Timeline({ frames, marks, index, playing, onSeek, onTogglePlay }: Props) {
  const svgRef = useRef<SVGSVGElement>(null);
  const [W, setW] = useState(800);
  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const observer = new ResizeObserver(([entry]) => {
      if (entry) setW(Math.max(Math.round(entry.contentRect.width), 200));
    });
    observer.observe(svg);
    return () => observer.disconnect();
  }, []);
  const first = frames[0];
  const last = frames[frames.length - 1];
  const x = useMemo(() => {
    const start = first ? new Date(first.t) : new Date(0);
    const end = last ? new Date(last.t) : new Date(0);
    return scaleUtc().domain([start, end]).range([PAD, W - PAD]);
  }, [first, last, W]);
  const ticks = useMemo(() => {
    const every3h = utcHour.every(3);
    return every3h ? x.ticks(every3h) : x.ticks(8);
  }, [x]);
  const current = frames[index];
  // Most severe last, so it is drawn on top when marks share a window.
  const ordered = useMemo(
    () => [...marks].sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity)),
    [marks],
  );

  function seekTo(event: PointerEvent<SVGSVGElement>) {
    const svg = svgRef.current;
    if (!svg || frames.length === 0) return;
    const box = svg.getBoundingClientRect();
    const px = event.clientX - box.left;
    const t = x.invert(Math.min(Math.max(px, PAD), W - PAD)).getTime();
    let best = 0;
    frames.forEach((f, i) => {
      const bestFrame = frames[best];
      if (bestFrame && Math.abs(new Date(f.t).getTime() - t) < Math.abs(new Date(bestFrame.t).getTime() - t)) {
        best = i;
      }
    });
    onSeek(best);
  }

  return (
    <div className="timeline">
      <button
        className="play"
        onClick={onTogglePlay}
        aria-label={playing ? "Pause replay" : "Play replay"}
        data-testid="play"
      >
        {playing ? "❚❚" : "▶"}
      </button>
      <div className="clock" data-testid="clock">
        {current ? `${hhmm(current.t)} UTC` : "--:--"}
      </div>
      <svg
        ref={svgRef}
        viewBox={`0 0 ${W} ${H}`}
        className="track"
        role="slider"
        aria-label="Replay position"
        aria-valuemin={0}
        aria-valuemax={Math.max(frames.length - 1, 0)}
        aria-valuenow={index}
        aria-valuetext={current ? `${hhmm(current.t)} UTC` : ""}
        tabIndex={0}
        onPointerDown={(e) => {
          e.currentTarget.setPointerCapture(e.pointerId);
          seekTo(e);
        }}
        onPointerMove={(e) => {
          if (e.buttons === 1) seekTo(e);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowRight") onSeek(Math.min(index + 1, frames.length - 1));
          if (e.key === "ArrowLeft") onSeek(Math.max(index - 1, 0));
        }}
      >
        <line x1={PAD} x2={W - PAD} y1={38} y2={38} className="axis" />
        {current && (
          <rect x={PAD} y={34} width={Math.max(x(new Date(current.t)) - PAD, 0)} height={8} className="elapsed" />
        )}
        {ticks.map((t) => (
          <g key={t.toISOString()} transform={`translate(${x(t)},0)`}>
            <line y1={44} y2={50} className="tick" />
            <text y={66} className="tick-label">
              {fmt(t)}
            </text>
          </g>
        ))}
        {ordered.map((m) => (
          <g key={m.finding_id} transform={`translate(${x(new Date(m.t))},0)`} className={`mark sev-${m.severity}`}>
            <title>{`${hhmm(m.t)} ${m.detection_id} ${m.title} (${m.severity}) on ${m.host_id}`}</title>
            <path d="M-6,8 L6,8 L0,20 Z" />
            <line y1={20} y2={36} />
          </g>
        ))}
        {current && (
          <g transform={`translate(${x(new Date(current.t))},0)`} className="cursor">
            <line y1={4} y2={52} />
            <circle cy={38} r={7} />
          </g>
        )}
      </svg>
    </div>
  );
}
