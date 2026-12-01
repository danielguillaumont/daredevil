import { arc as d3arc, type DefaultArcObject } from "d3";
import { useMemo } from "react";
import { SENSE_LABEL, type HostFrame, type RadarHost } from "../api";

const SIZE = 640;
const C = SIZE / 2;
const ORBIT = 190;
const RINGS = [70, 140, 210, 280];
const NODE_INNER = 34;
const NODE_OUTER = 52;

interface Props {
  hosts: RadarHost[];
  frame: HostFrame[];
  selected: string | null;
  onSelect: (hostId: string) => void;
}

const segment = d3arc<DefaultArcObject>().cornerRadius(2);

function position(index: number, total: number): [number, number] {
  const angle = (index / total) * 2 * Math.PI - Math.PI / 2;
  return [C + ORBIT * Math.cos(angle), C + ORBIT * Math.sin(angle)];
}

const KIND_GLYPH: Record<RadarHost["kind"], string> = {
  workstation: "WS",
  laptop: "LT",
  server: "SRV",
};

const STATUS_TEXT: Record<HostFrame["status"], string> = {
  ok: "all senses normal",
  asleep: "asleep: every sense quiet together",
  alert: "detection raised",
  blinded: "BLINDED: EDR silent, host still active",
};

export function Radar({ hosts, frame, selected, onSelect }: Props) {
  const byHost = useMemo(() => new Map(frame.map((h) => [h.host_id, h])), [frame]);
  const sweepPath = useMemo(
    () =>
      d3arc<DefaultArcObject>()({
        innerRadius: 0,
        outerRadius: RINGS[RINGS.length - 1] ?? 280,
        startAngle: -Math.PI / 5,
        endAngle: 0,
        padAngle: 0,
      }) ?? "",
    [],
  );

  // Three layers: the static scope, the rotating sweep, then the hosts. The sweep is an HTML
  // element so the browser can rotate it on the compositor instead of repainting the SVG.
  const box = `0 0 ${SIZE} ${SIZE}`;
  return (
    <div className="radar-stage">
      <svg className="radar radar-scope" viewBox={box} aria-hidden="true">
        <defs>
          <radialGradient id="radar-bg" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#1c0a0d" />
            <stop offset="70%" stopColor="#0d0d12" />
            <stop offset="100%" stopColor="#09090c" />
          </radialGradient>
        </defs>
        <circle cx={C} cy={C} r={RINGS[RINGS.length - 1]} fill="url(#radar-bg)" />
        {RINGS.map((r) => (
          <circle key={r} cx={C} cy={C} r={r} className="ring" />
        ))}
        <line x1={C} y1={C - 290} x2={C} y2={C + 290} className="crosshair" />
        <line x1={C - 290} y1={C} x2={C + 290} y2={C} className="crosshair" />
      </svg>
      <div className="radar-sweep" aria-hidden="true">
        <svg viewBox={box}>
          <defs>
            <linearGradient id="sweep" x1="0" y1="0" x2="1" y2="0">
              <stop offset="0%" stopColor="#e5202e" stopOpacity="0" />
              <stop offset="100%" stopColor="#e5202e" stopOpacity="0.28" />
            </linearGradient>
          </defs>
          <path d={sweepPath} transform={`translate(${C},${C})`} fill="url(#sweep)" />
          <line x1={C} y1={C} x2={C} y2={C - 280} className="sweep-edge" />
        </svg>
      </div>
      <svg
        className="radar radar-hosts"
        viewBox={box}
        role="img"
        aria-label="Radar of hosts, each with a ring of six telemetry senses"
      >
        <circle cx={C} cy={C} r={5} className="core" />

        {hosts.map((host, i) => {
          const state = byHost.get(host.host_id);
          const status = state?.status ?? "ok";
          const [x, y] = position(i, hosts.length);
          const cells = state?.cells ?? host.cells;
          const step = (2 * Math.PI) / Math.max(cells.length, 1);
          const label = `${host.host_id}: ${STATUS_TEXT[status]}`;
          return (
            <g
              key={host.host_id}
              className={`host status-${status}${selected === host.host_id ? " selected" : ""}`}
              transform={`translate(${x},${y})`}
              role="button"
              tabIndex={0}
              aria-label={label}
              data-host={host.host_id}
              data-status={status}
              onClick={() => onSelect(host.host_id)}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") onSelect(host.host_id);
              }}
            >
              <title>{label}</title>
              {status === "blinded" && <circle r={NODE_OUTER + 6} className="pulse" />}
              {status === "blinded" && <circle r={NODE_OUTER + 6} className="pulse delay" />}
              <circle r={NODE_OUTER + 10} className="halo" />
              {cells.map((cell, k) => (
                <path
                  key={cell.sense}
                  className={`seg light-${cell.light}`}
                  d={
                    segment({
                      innerRadius: NODE_INNER,
                      outerRadius: NODE_OUTER,
                      startAngle: k * step,
                      endAngle: (k + 1) * step,
                      padAngle: 0.06,
                    }) ?? ""
                  }
                >
                  <title>
                    {`${SENSE_LABEL[cell.sense]}: ${cell.count} events` +
                      (cell.expected !== null ? ` (~${Math.round(cell.expected)} expected)` : "")}
                  </title>
                </path>
              ))}
              <circle r={NODE_INNER - 6} className="node" />
              <text className="glyph" dy="0.35em">
                {KIND_GLYPH[host.kind]}
              </text>
              <text className="host-label" y={NODE_OUTER + 26}>
                {host.host_id}
              </text>
              <text className={`host-status status-text-${status}`} y={NODE_OUTER + 42}>
                {status === "blinded" ? "BLINDED" : status}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
