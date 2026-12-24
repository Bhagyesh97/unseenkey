import { useEffect, useState } from "react";
import { api, type SecretMeta, type Status } from "../api";
import { AddSecret } from "./Secrets";

/** The names people know the tools by. An id not listed here shows as it is. */
const TOOL_NAMES: Record<string, string> = {
  "claude-code": "Claude Code",
  "claude-desktop": "Claude Desktop",
  cursor: "Cursor",
  windsurf: "Windsurf",
  vscode: "VS Code",
  codex: "Codex",
};

type Step = "key" | "tools" | "ready" | "try";

const STEP_TITLES: Record<Step, string> = {
  key: "Add a key",
  tools: "Connect your AI tool",
  ready: "Keep it working",
  try: "Try it",
};

/** Whether the first-run setup was finished or closed for this vault. Only that fact is kept, in the app's own storage. */
export function setupDone(vaultId: string): boolean {
  try {
    return localStorage.getItem(`usk.setup.${vaultId}`) === "done";
  } catch {
    return true;
  }
}

function markDone(vaultId: string) {
  try {
    localStorage.setItem(`usk.setup.${vaultId}`, "done");
  } catch {
    // Without storage the setup is offered again next time; nothing is lost.
  }
}

/**
 * First-run setup: one key in, one AI tool connected, and the first request.
 * Every step can be skipped, and Settings opens it again.
 */
export function Setup({ status, onClose, onChange }: { status: Status; onClose: () => void; onChange: () => Promise<void> }) {
  // The step that keeps keys ready is shown only where it can be turned on.
  const canStayReady = status.daemon?.ready === "off" || status.daemon?.ready === "on";
  const steps: Step[] = canStayReady ? ["key", "tools", "ready", "try"] : ["key", "tools", "try"];
  const [step, setStep] = useState<Step>("key");
  const [keys, setKeys] = useState<SecretMeta[]>([]);
  const [adding, setAdding] = useState(false);
  const [tools, setTools] = useState<{ all: string[]; found: string[] }>({ all: [], found: [] });
  const [connected, setConnected] = useState<string[]>([]);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const loadKeys = () => api.secrets().then(setKeys).catch(() => {});
  const loadConnected = () => api.callers().then((l) => setConnected(l.map((c) => c.name))).catch(() => {});
  useEffect(() => {
    void loadKeys();
    void loadConnected();
    void api.tools().then(setTools).catch(() => {});
  }, []);

  const finish = () => {
    if (status.daemon) markDone(status.daemon.vault_id);
    onClose();
  };
  const next = () => {
    setMsg(null);
    const i = steps.indexOf(step);
    if (i === steps.length - 1) finish();
    else setStep(steps[i + 1]);
  };

  const connect = async (id: string) => {
    setBusy(id);
    setMsg(null);
    try {
      await api.installMcp(id);
      setMsg(`Connected. If ${TOOL_NAMES[id] ?? id} is open, close it and open it again so it notices.`);
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setBusy(null);
      void loadConnected();
    }
  };

  const stayReady = async () => {
    setBusy("ready");
    setMsg(null);
    try {
      await api.readyOn();
      await onChange();
      next();
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setBusy(null);
    }
  };

  const firstKey = keys[0]?.name;
  const prompt = firstKey
    ? `Use my ${firstKey} key through Unseenkey to make one small read-only request, and tell me what came back.`
    : "List my Unseenkey secrets.";
  const others = tools.all.filter((t) => !tools.found.includes(t));
  const toolRow = (id: string) => (
    <li key={id} className="row">
      <div className="row-main">
        <span className="name">{TOOL_NAMES[id] ?? id}</span>
        {connected.includes(id) && <span className="chip ok">connected</span>}
        <span className="grow" />
        <button className={connected.includes(id) ? "small" : "primary small"} disabled={busy !== null} onClick={() => void connect(id)}>
          {busy === id ? "Connecting…" : connected.includes(id) ? "Connect again" : "Connect"}
        </button>
      </div>
    </li>
  );

  return (
    <div className="setup">
      <header className="pane-head">
        <h2>Set up Unseenkey</h2>
        <button className="link" onClick={finish}>Close setup</button>
      </header>
      <ol className="setup-steps">
        {steps.map((s, i) => (
          <li key={s} className={s === step ? "now" : steps.indexOf(step) > i ? "past" : ""}>
            <button className="link" onClick={() => { setMsg(null); setStep(s); }}>{i + 1}. {STEP_TITLES[s]}</button>
          </li>
        ))}
      </ol>

      {step === "key" && (
        adding ? (
          <AddSecret onDone={() => { setAdding(false); void loadKeys(); void onChange(); }} onCancel={() => setAdding(false)} />
        ) : (
          <div className="form">
            <h3>{keys.length ? "Your keys are in the vault" : "Put your first key in the vault"}</h3>
            <p className="muted">
              An API key is the long secret text a service such as OpenAI, Stripe or Supabase gives you. Paste it here once. After that your AI tools
              use it through Unseenkey and never get to read it.
            </p>
            {keys.length > 0 && (
              <ul className="rows">
                {keys.map((k) => (
                  <li key={k.secret_id} className="row"><div className="row-main"><span className="name">{k.name}</span><span className="chip">{k.provider ?? "key"}</span></div></li>
                ))}
              </ul>
            )}
            <div className="actions">
              <button className={keys.length ? "" : "primary"} onClick={() => setAdding(true)}>{keys.length ? "Add another key" : "Add a key"}</button>
              <button className={keys.length ? "primary" : ""} onClick={next}>{keys.length ? "Next" : "Skip for now"}</button>
            </div>
            <p className="muted small">Keys already sitting in a project's <code>.env</code> file? After setup, “Protect a project” on the Projects page moves them into the vault for you.</p>
          </div>
        )
      )}

      {step === "tools" && (
        <div className="form">
          <h3>Which AI tool do you use?</h3>
          <p className="muted">Connecting lets the tool ask Unseenkey to make requests with your keys. It never receives a key, and anything risky, such as deleting or paying, asks you first.</p>
          {tools.found.length > 0 ? (
            <>
              <div className="muted small">Found on this computer</div>
              <ul className="rows">{tools.found.map(toolRow)}</ul>
            </>
          ) : (
            <p className="muted small">None of the tools Unseenkey knows were found on this computer. You can still connect one below, or come back after installing it.</p>
          )}
          {others.length > 0 && (
            <details className="tech">
              <summary>{tools.found.length ? "Other tools" : "All tools"}</summary>
              <ul className="rows">{others.map(toolRow)}</ul>
            </details>
          )}
          {msg && <div className="banner info">{msg}</div>}
          <div className="actions">
            <button className={connected.length ? "primary" : ""} onClick={next}>{connected.length ? "Next" : "Skip for now"}</button>
          </div>
        </div>
      )}

      {step === "ready" && (
        <div className="form">
          <h3>Should your AI tools keep working without you unlocking each time?</h3>
          {status.daemon?.ready === "on" ? (
            <p className="muted">This is already on. Your tools can use keys after a restart without you unlocking first.</p>
          ) : (
            <>
              <p className="muted">
                Normally the vault locks after a while and after every restart, and your tools stop until you type the password. With this on, the vault
                opens by itself when a tool needs a key. The tool still never sees the key, and seeing or changing a key still asks for you.
              </p>
              <p className="muted small">
                <b>What it costs:</b> the key that opens the vault is kept on this computer, protected by your Windows account. A harmful program
                running as you could use it to read your keys. If this computer holds keys that move real money, leave it off.
              </p>
            </>
          )}
          {msg && <div className="banner error">{msg}</div>}
          <div className="actions">
            {status.daemon?.ready === "off" && (
              <button className="primary" disabled={busy !== null} onClick={() => void stayReady()}>{busy === "ready" ? "Turning on…" : "Yes, keep keys ready"}</button>
            )}
            <button onClick={next}>{status.daemon?.ready === "on" ? "Next" : "Not now"}</button>
          </div>
          <p className="muted small">You can change this any time in Settings.</p>
        </div>
      )}

      {step === "try" && (
        <div className="form">
          <h3>Try it</h3>
          {connected.length === 0 || keys.length === 0 ? (
            <p className="muted">
              {keys.length === 0 ? "There is no key in the vault yet" : "No AI tool is connected yet"}, so there is nothing to try. You can go back to that step, or finish and
              do it later from the Keys and AI tools pages.
            </p>
          ) : (
            <>
              <p className="muted">Open {connected.map((c) => TOOL_NAMES[c] ?? c).join(" or ")} (close and reopen it if it was already running) and give it this:</p>
              <pre className="snippet">{prompt}</pre>
              <div className="actions">
                <button onClick={() => { void navigator.clipboard.writeText(prompt).then(() => setCopied(true)).catch(() => {}); }}>{copied ? "Copied" : "Copy"}</button>
              </div>
              <p className="muted small">
                The request shows up on the Activity page, with the tool that made it and the website it went to. The first time a tool uses a key
                for something that changes or deletes data, Unseenkey asks you here before letting it through.
              </p>
            </>
          )}
          <div className="actions">
            <button className="primary" onClick={finish}>Finish</button>
          </div>
        </div>
      )}
    </div>
  );
}
