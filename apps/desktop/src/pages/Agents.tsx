import { useEffect, useState } from "react";
import { api, ago } from "../api";

const CLIENTS = [
  { id: "claude-code", name: "Claude Code", how: "Adds the server with `claude mcp add` (user scope)." },
  { id: "claude-desktop", name: "Claude Desktop", how: "Writes claude_desktop_config.json." },
  { id: "cursor", name: "Cursor", how: "Writes ~/.cursor/mcp.json." },
  { id: "windsurf", name: "Windsurf", how: "Writes Windsurf's mcp_config.json." },
  { id: "vscode", name: "VS Code", how: "Writes mcp.json in VS Code's user folder." },
  { id: "codex", name: "Codex", how: "Writes ~/.codex/config.toml." },
];

export function Agents() {
  const [callers, setCallers] = useState<{ name: string; caller: string; last_seen_at: number | null }[]>([]);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);

  const load = () => void api.callers().then(setCallers).catch(() => {});
  useEffect(load, []);

  const install = async (id: string) => {
    setBusy(id);
    setMsg(null);
    try {
      setMsg(await api.installMcp(id));
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setBusy(null);
      load();
    }
  };

  return (
    <div className="single">
      <header className="pane-head"><h2>AI tools</h2></header>
      <p>
        Connect the AI tools you use. A connected tool can ask Unseenkey to make requests with your keys, by name. It never receives a key. What
        each tool may do is on the Access page, and you can tighten it or take it away there.
      </p>
      <div className="cards">
        {CLIENTS.map((c) => {
          const registered = callers.find((k) => k.name === c.id);
          return (
            <div key={c.id} className="card static">
              <div className="card-title">{c.name}{registered && <span className="chip ok">connected</span>}</div>
              <div className="muted small">{c.how}</div>
              {registered && <div className="muted small">last seen {ago(registered.last_seen_at)}</div>}
              <div className="actions">
                <button className="primary small" disabled={busy === c.id} onClick={() => void install(c.id)}>
                  {busy === c.id ? "Connecting…" : registered ? "Connect again" : "Connect"}
                </button>
              </div>
            </div>
          );
        })}
      </div>
      {msg && <pre className="snippet">{msg}</pre>}
      <p className="muted small">After connecting, close the tool and open it again, then ask it: “list my Unseenkey secrets”.</p>
    </div>
  );
}
