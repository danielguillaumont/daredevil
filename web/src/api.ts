// Types mirror the Pydantic models served by src/daredevil/radar/api.py (read-only GET routes).

export type Sense = "edr" | "eventlog" | "sysmon" | "network" | "dns" | "identity";
export type Light = "green" | "amber" | "red" | "grey";
export type HostStatus = "ok" | "asleep" | "alert" | "blinded";
export type Severity = "info" | "low" | "medium" | "high" | "critical";

export interface SenseCell {
  sense: Sense;
  light: Light;
  count: number;
  expected: number | null;
}

export interface HostFrame {
  host_id: string;
  status: HostStatus;
  cells: SenseCell[];
}

export interface Frame {
  t: string;
  hosts: HostFrame[];
}

export interface Mark {
  t: string;
  host_id: string;
  detection_id: string;
  title: string;
  severity: Severity;
  case_id: string | null;
  finding_id: string;
}

export interface RadarHost {
  host_id: string;
  kind: "workstation" | "laptop" | "server";
  fqdn: string | null;
  ips: string[];
  status: HostStatus;
  max_severity: Severity | null;
  case_ids: string[];
  cells: SenseCell[];
}

export interface Meta {
  source: string;
  simulated: boolean;
  description: string;
  start: string;
  end: string;
  window_minutes: number;
  version: string;
}

export interface TimelineEntry {
  time: string;
  source: string;
  description: string;
  finding_id: string | null;
}

export interface Finding {
  detection_id: string;
  title: string;
  host_id: string;
  severity: Severity;
  confidence: number;
  first_seen: string;
  last_seen: string;
  summary: string;
  attack: string[];
  finding_id: string;
}

export interface Case {
  case_id: string;
  host_id: string;
  severity: Severity;
  attack: string[];
  families: string[];
  first_seen: string;
  last_seen: string;
  findings: Finding[];
  timeline: TimelineEntry[];
}

export interface CaseFileSense {
  sense: Sense;
  state: "silent" | "active" | "degraded" | "unknown";
  detail: string;
}

export interface CaseFile {
  case_id: string;
  host_id: string;
  headline: string;
  summary: string;
  severity: Severity;
  confidence: number;
  timeline: TimelineEntry[];
  senses: CaseFileSense[];
  attack: string[];
  containment: string[];
  next_queries: string[];
  generated_by: string;
  simulated: boolean;
}

export interface Scorecard {
  mode: "lab" | "simulated";
  label: string;
  total: number;
  run: number;
  detected: number;
}

export interface Scorecards {
  lab: Scorecard | null;
  simulated: Scorecard | null;
}

export interface RadarData {
  meta: Meta;
  hosts: RadarHost[];
  frames: Frame[];
  marks: Mark[];
  cases: Case[];
  scorecards: Scorecards;
}

// Static demo build (the project site): the same responses, exported by
// `daredevil export site` to <base>/demo/api/*.json. Otherwise the live API.
export const STATIC_DEMO = import.meta.env.VITE_RADAR_STATIC === "1";
export const SITE_HOME = import.meta.env.BASE_URL;

function route(name: string): string {
  return STATIC_DEMO ? `${import.meta.env.BASE_URL}demo/api/${name}.json` : `/api/${name}`;
}

async function get<T>(path: string): Promise<T> {
  const response = await fetch(path, { headers: { Accept: "application/json" } });
  if (!response.ok) throw new Error(`${path}: HTTP ${response.status}`);
  return (await response.json()) as T;
}

export async function loadRadar(): Promise<RadarData> {
  const [meta, hosts, frames, cases, scorecards] = await Promise.all([
    get<Meta>(route("meta")),
    get<RadarHost[]>(route("hosts")),
    get<{ frames: Frame[]; marks: Mark[] }>(route("frames")),
    get<Case[]>(route("cases")),
    get<Scorecards>(route("scorecard")),
  ]);
  return { meta, hosts, frames: frames.frames, marks: frames.marks, cases, scorecards };
}

export function loadVerdict(caseId: string): Promise<CaseFile> {
  return get<CaseFile>(route(`verdict/${encodeURIComponent(caseId)}`));
}

export const SENSE_LABEL: Record<Sense, string> = {
  edr: "EDR",
  eventlog: "Event log",
  sysmon: "Sysmon",
  network: "Network",
  dns: "DNS",
  identity: "Identity",
};

export const SIMULATED_LABEL = "SIMULATED — fixture replay, not lab evidence";
export const DEMO_LABEL = "Demo — synthetic fixture data";

export function hhmm(iso: string): string {
  return iso.slice(11, 16);
}
