// Thin typed layer over the Tauri commands. The webview never talks HTTP;
// the Rust side holds the daemon session token and forwards /v1 calls.
import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";

export type Json = Record<string, unknown> | unknown[] | string | number | boolean | null;

export interface Status {
  vault_path: string;
  vault_exists: boolean;
  daemon: null | {
    locked: boolean;
    vault_id: string;
    version: string;
    uptime_s: number;
    secrets: number | null;
    idle_lock_minutes: number;
    care?: "relaxed" | "balanced" | "strict";
    /** Lock when the computer sleeps. Missing from a service older than 0.1.10. */
    lock_on_sleep?: boolean;
    /** Lock when the screen is locked. */
    lock_on_session_lock?: boolean;
    /** Whether AI tools may add keys to the vault. */
    mcp_allow_store?: boolean;
    /**
     * Keys kept ready for AI tools: `on` (a locked vault opens when a tool
     * needs a key), `held` (on, but locked until you unlock), `off`, or
     * `unsupported` on this system. Missing from a service older than 0.2.0.
     */
    ready?: "on" | "held" | "off" | "unsupported";
    /** Activity events that could not be written since the service started. */
    audit_lost?: number;
  };
  /** Whether this app has confirmed it is you since the last lock. */
  owner?: boolean;
  app_version: string;
}

export interface SecretMeta {
  secret_id: string;
  name: string;
  kind: string;
  provider: string | null;
  tags: string[];
  upstreams: string[];
  notes: string | null;
  no_scrub: boolean;
  allow_injection: boolean;
  created_at: number;
  updated_at: number;
  value_version: number;
}

export interface HandleView {
  id: string;
  label: string;
  secret: string;
  secret_id: string;
  provider: string | null;
  policy_explanation: string;
  policy: { callers?: string[]; mcp?: boolean; upstreams?: string[] };
  created_at: number;
  expires_at: number | null;
  revoked_at: number | null;
  use_count: number;
  last_used_at: number | null;
  active: boolean;
  remembered: string[];
  // The three fields below are absent on daemons older than 0.1.0.
  canary?: boolean;
  on_anomaly?: AnomalyResponse;
  status?: { state: "normal" } | { state: "throttled"; until: number } | { state: "approval_required" } | { state: "paused" };
  last_anomaly?: { kind: string; detail: string; at: number; response: AnomalyResponse } | null;
  // Absent on daemons older than 0.1.2.
  project?: string | null;
  project_id?: string | null;
}

/** A project: code folders and the secrets they use (daemon 0.1.2+). */
export interface Project {
  id: string;
  name: string;
  paths: string[];
  secrets: { id: string; name: string; provider: string | null }[];
  cap_per_day: number | null;
  requests_today: number;
  handles: number;
  last_used_at: number | null;
  notes: string | null;
  created_at: number;
  updated_at: number;
}

export interface EnvFinding {
  line: number;
  key: string;
  detected: string | null;
  fixable: boolean;
}

export type AnomalyResponse = "alert" | "throttle" | "approve" | "pause" | "lock";

export const RESPONSES: { id: AnomalyResponse; label: string; hint: string }[] = [
  { id: "alert", label: "Alert only", hint: "record it and tell me; nothing else changes" },
  { id: "throttle", label: "Throttle", hint: "a few requests a minute for an hour" },
  { id: "approve", label: "Ask me", hint: "every request needs my approval until I resume it" },
  { id: "pause", label: "Pause", hint: "refuse everything until I resume it" },
  { id: "lock", label: "Lock the vault", hint: "everything stops until I unlock" },
];

export interface HandleCreated extends HandleView {
  handle: string;
  env: Record<string, string>;
  base_url: string | null;
}

export interface Approval {
  id: string;
  kind: "request" | "access";
  label: string;
  secret: string;
  caller: string;
  method: string;
  host: string;
  path: string;
  scope: string;
  remember_key: string | null;
  created_at: number;
  expires_at: number;
  seconds_left: number;
}

export interface AuditEvent {
  seq: number;
  ts: number;
  kind: string;
  body: Record<string, unknown>;
}

export interface Preset {
  id: string;
  display: string;
  upstreams: string[];
  docs: string;
  camouflage: boolean;
  category?: string;
  testable?: boolean;
  /** What the provider calls each part, when its keys come in two parts. */
  pair?: { username: string; secret: string } | null;
  /** Set when every customer has their own host: the owner names theirs. */
  tenant?: { label: string; example: string } | null;
  policies: { id: string; display: string; recommended: boolean; explanation: string }[];
}

export interface DeviceUnlock {
  available: boolean;
  enrolled: boolean;
  methods: { id: string; kind: string; label: string; created_at: number }[];
}

export class ApiError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

function wrap<T>(p: Promise<T>): Promise<T> {
  return p.catch((e: unknown) => {
    const text = typeof e === "string" ? e : (e as Error)?.message ?? String(e);
    const m = /^([a-z_]+): (.*)$/s.exec(text);
    throw m ? new ApiError(m[1], m[2]) : new ApiError("error", text);
  });
}

/**
 * Some actions (revealing a key, approving a request, changing what access
 * may do) need the owner, not just a running app: the daemon answers
 * `owner_required` until the password or Windows Hello confirms it. The Rust
 * side tries Hello by itself; when that is not available, this asks the
 * person for the password through the prompt the App registers, confirms,
 * and runs the action again.
 */
let ownerPrompt: (() => Promise<string | null>) | null = null;

export function setOwnerPrompt(fn: (() => Promise<string | null>) | null): void {
  ownerPrompt = fn;
}

async function withOwner<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== "owner_required" || !ownerPrompt) throw e;
    const password = await ownerPrompt();
    if (password === null) throw e;
    await wrap(invoke<void>("confirm_owner", { password }));
    return await run();
  }
}

export const api = {
  status: () => wrap(invoke<Status>("status")),
  createVault: (password: string) => wrap(invoke<{ vault_id: string; words: string[] }>("create_vault", { password })),
  unlock: (password: string) => wrap(invoke<void>("unlock", { password })),
  /**
   * Lock. With `keepReady`, and keys kept ready for AI tools, only your own
   * view closes; without it everything stops until you unlock.
   */
  lock: (keepReady = false) => wrap(invoke<void>("lock", { keepReady })),
  readyOn: () => api.call<{ ready: NonNullable<Status["daemon"]>["ready"] }>("POST", "/v1/ready"),
  readyOff: () => api.call<{ ready: NonNullable<Status["daemon"]>["ready"] }>("DELETE", "/v1/ready"),
  call: <T = Json>(method: string, path: string, body?: Json) =>
    withOwner(() => wrap(invoke<T>("api", { method, path, body: body ?? null }))),
  secrets: () => api.call<SecretMeta[]>("GET", "/v1/secrets"),
  handles: () => api.call<HandleView[]>("GET", "/v1/handles"),
  approvals: () => api.call<Approval[]>("GET", "/v1/approvals"),
  decide: (id: string, allow: boolean, remember: boolean) =>
    api.call("POST", `/v1/approvals/${id}`, { decision: allow ? "allow" : "deny", remember }),
  auditLatest: (limit: number) =>
    api.call<AuditEvent[]>("GET", `/v1/audit?latest=true&limit=${limit}`),
  presets: () => wrap(invoke<Preset[]>("presets")),
  installMcp: (client: string) => wrap(invoke<string>("install_mcp", { client })),
  /** The AI tools Unseenkey can connect (`all`) and the ones that look installed here (`found`). */
  tools: () => wrap(invoke<{ all: string[]; found: string[] }>("tools")),
  callers: () => api.call<{ name: string; caller: string; last_seen_at: number | null }[]>("GET", "/v1/callers"),
  guardScan: (path: string) => wrap(invoke<EnvFinding[]>("guard_scan", { path })),
  guardFix: (path: string, project?: string) => wrap(invoke<string>("guard_fix", { path, project: project ?? null })),
  restartDaemon: () => wrap(invoke<void>("restart_daemon")),
  /** Save an encrypted copy of the vault to a file that does not exist yet. */
  backupVault: (path: string) => wrap(invoke<void>("backup_vault", { path })),
  /** Open the page for questions, problems and ideas in the browser. */
  openFeedback: () => wrap(invoke<void>("open_feedback")),
  envFiles: (dir: string) => wrap(invoke<string[]>("env_files", { dir })),
  projects: () => api.call<Project[]>("GET", "/v1/projects"),
  projectForDir: (dir: string) => api.call<Project[]>("GET", `/v1/projects?dir=${encodeURIComponent(dir)}`).then((l) => l[0] ?? null),
  createProject: (body: { name?: string; paths?: string[]; secrets?: string[]; cap_per_day?: number }) => api.call<Project>("POST", "/v1/projects", body),
  patchProject: (id: string, body: { name?: string; paths?: string[]; cap_per_day?: number | null; notes?: string }) =>
    api.call<Project>("PATCH", `/v1/projects/${id}`, body),
  deleteProject: (id: string) => api.call("DELETE", `/v1/projects/${id}`),
  attachSecret: (id: string, secret: string) => api.call<Project>("POST", `/v1/projects/${id}/secrets`, { secret }),
  detachSecret: (id: string, secretId: string) => api.call<Project>("DELETE", `/v1/projects/${id}/secrets/${secretId}`),
  deviceStatus: () => wrap(invoke<DeviceUnlock>("device_unlock_status")),
  deviceEnroll: () => withOwner(() => wrap(invoke<string>("device_unlock_enroll"))),
  deviceUnlock: () => wrap(invoke<void>("device_unlock")),
  deviceRemove: () => withOwner(() => wrap(invoke<void>("device_unlock_remove"))),
};

export type DaemonEvent =
  | { event: "unlocked" }
  | { event: "locked"; reason: string }
  | { event: "secret_changed"; id: string; change: string }
  | { event: "project_changed"; id: string; change: string }
  | { event: "revealed"; id: string }
  | { event: "caller_changed"; name: string; change: "registered" | "replaced" | "removed" }
  | { event: "use"; secret: string; label: string; status: number }
  | { event: "egress_blocked"; secret: string; leaked: string[] }
  | { event: "approval_requested"; id: string; label: string; secret: string; caller: string; method: string; path: string; scope: string }
  | { event: "approval_decided"; id: string; allowed: boolean }
  | { event: "anomaly"; id: string; label: string; secret: string; kind: string; detail: string; response: AnomalyResponse };

export function onDaemonEvent(cb: (e: DaemonEvent) => void): Promise<UnlistenFn> {
  return listen<DaemonEvent>("usk://event", (ev) => cb(ev.payload));
}

export function fmtTime(ms: number): string {
  if (!ms) return "";
  return new Date(ms).toLocaleString();
}

export function ago(ms: number | null): string {
  if (!ms) return "never";
  const s = Math.max(0, Math.round((Date.now() - ms) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}

/** Ask the user for a folder (native dialog). `null` when they cancel. */
export async function pickFolder(title: string): Promise<string | null> {
  const { open } = await import("@tauri-apps/plugin-dialog");
  const r = await open({ directory: true, multiple: false, title });
  return typeof r === "string" ? r : null;
}

/** Last part of a folder path, for display and default names. */
export function folderName(path: string): string {
  const parts = path.replace(/[\\/]+$/, "").split(/[\\/]/);
  return parts[parts.length - 1] || path;
}
