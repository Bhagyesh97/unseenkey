import { useEffect, useRef, useState } from "react";
import { api, type Status } from "../api";
import icon from "../assets/icon.png";

/// Onboarding (create vault + recovery words) or unlock.
export function Gate({ status, onDone, waiting = 0, onStop }: { status: Status; onDone: () => Promise<void>; waiting?: number; onStop?: () => Promise<void> }) {
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [words, setWords] = useState<string[] | null>(null);
  // Three of the words are asked for before going on: a tick box gets
  // clicked without anything being written down.
  const [quiz, setQuiz] = useState<number[] | null>(null);
  const [answers, setAnswers] = useState<string[]>(["", "", ""]);
  const startQuiz = () => {
    const picks = new Set<number>();
    while (picks.size < 3) picks.add(Math.floor(Math.random() * 24));
    setQuiz([...picks].sort((a, b) => a - b));
    setAnswers(["", "", ""]);
    setErr(null);
  };
  const checkQuiz = () => {
    if (!words || !quiz) return;
    if (quiz.every((n, i) => answers[i].trim().toLowerCase() === words[n])) {
      void onDone();
    } else {
      setQuiz(null);
      setErr("That did not match. Here are the words again; check what you wrote down.");
    }
  };
  const [hello, setHello] = useState<boolean>(false);
  const helloTried = useRef(false);
  const ready = status.daemon?.ready;

  const unlockWithHello = async () => {
    setErr(null);
    setBusy(true);
    try {
      await api.deviceUnlock();
      await onDone();
    } catch (e) {
      const m = (e as Error).message;
      setErr(m.startsWith("the Windows Hello prompt") ? null : m);
    } finally {
      setBusy(false);
    }
  };

  // Offer Windows Hello when it is enrolled; prompt once automatically.
  useEffect(() => {
    if (!status.vault_exists || !status.daemon) return;
    void api
      .deviceStatus()
      .then((d) => {
        const ok = d.available && d.enrolled;
        setHello(ok);
        if (ok && !helloTried.current) {
          helloTried.current = true;
          void unlockWithHello();
        }
      })
      .catch(() => setHello(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status.vault_exists, !!status.daemon]);

  const create = async () => {
    setErr(null);
    if (password.length < 12) return setErr("Use at least 12 characters.");
    if (password !== again) return setErr("Passwords do not match.");
    setBusy(true);
    try {
      const r = await api.createVault(password);
      setWords(r.words);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const unlock = async () => {
    setErr(null);
    setBusy(true);
    try {
      await api.unlock(password);
      setPassword("");
      await onDone();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  if (words && quiz) {
    return (
      <div className="gate">
        <div className="gate-brand"><img src={icon} alt="" /><div><b>Unseenkey</b><span>use keys, never see them</span></div></div>
        <h1>Check your recovery phrase</h1>
        <p>Type these three words from what you wrote down. This makes sure the phrase will work on the day you need it.</p>
        {quiz.map((n, i) => (
          <input
            key={n}
            autoFocus={i === 0}
            spellCheck={false}
            autoComplete="off"
            placeholder={`Word ${n + 1}`}
            value={answers[i]}
            onChange={(e) => setAnswers((a) => a.map((v, j) => (j === i ? e.target.value : v)))}
            onKeyDown={(e) => e.key === "Enter" && checkQuiz()}
          />
        ))}
        <div className="actions">
          <button className="primary" disabled={answers.some((a) => !a.trim())} onClick={checkQuiz}>Continue</button>
          <button onClick={() => setQuiz(null)}>Show the words again</button>
        </div>
      </div>
    );
  }

  if (words) {
    return (
      <div className="gate wide">
        <div className="gate-brand"><img src={icon} alt="" /><div><b>Unseenkey</b><span>use keys, never see them</span></div></div>
        <h1>Your recovery phrase</h1>
        <p>
          Write these 24 words down and keep them offline. They are shown <b>once</b> and never stored. If you forget
          your password, this phrase is the only way back in.
        </p>
        <ol className="words">
          {words.map((w, i) => (
            <li key={i}>{w}</li>
          ))}
        </ol>
        {err && <div className="err">{err}</div>}
        <button className="primary" onClick={startQuiz}>
          I have written them down
        </button>
      </div>
    );
  }

  if (!status.vault_exists) {
    return (
      <div className="gate">
        <div className="gate-brand"><img src={icon} alt="" /><div><b>Unseenkey</b><span>use keys, never see them</span></div></div>
        <h1>Create your vault</h1>
        <p>
          Secrets are encrypted on this computer with a key derived from your password. No account, no telemetry: a key goes only to the provider you call.
          <br />
          <b>The password cannot be reset.</b> You will get a recovery phrase next.
        </p>
        <input type="password" placeholder="Password (12+ characters)" value={password} onChange={(e) => setPassword(e.target.value)} />
        <input type="password" placeholder="Repeat password" value={again} onChange={(e) => setAgain(e.target.value)} onKeyDown={(e) => e.key === "Enter" && void create()} />
        {err && <div className="err">{err}</div>}
        <button className="primary" disabled={busy} onClick={() => void create()}>
          {busy ? "Creating…" : "Create vault"}
        </button>
        <div className="muted small">Vault file: {status.vault_path}</div>
      </div>
    );
  }

  return (
    <div className="gate">
      <div className="gate-brand"><img src={icon} alt="" /><div><b>Unseenkey</b><span>use keys, never see them</span></div></div>
      {ready === "on" ? (
        <>
          <h1>Locked for you</h1>
          <p>
            Your AI tools can still use your keys through Unseenkey, and they never see them. Unlock to see or change anything here.
          </p>
          {waiting > 0 && (
            <div className="banner info">
              {waiting === 1 ? "A tool is waiting for your answer." : `${waiting} requests are waiting for your answer.`} Unlock to allow or refuse.
            </div>
          )}
        </>
      ) : ready === "held" ? (
        <>
          <h1>Unlock</h1>
          <p>Everything is stopped. Tools and agents cannot use your keys until you unlock, even though keys are normally kept ready for them.</p>
        </>
      ) : (
        <>
          <h1>Unlock</h1>
          <p>Your vault is locked. Tools and agents cannot use your keys until you unlock it.</p>
        </>
      )}
      <input
        type="password"
        placeholder="Vault password"
        autoFocus
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        onKeyDown={(e) => e.key === "Enter" && void unlock()}
      />
      {err && <div className="err">{err}</div>}
      <div className="actions">
        <button className="primary" disabled={busy || !password} onClick={() => void unlock()}>
          {busy ? "Unlocking…" : "Unlock"}
        </button>
        {hello && (
          <button disabled={busy} onClick={() => void unlockWithHello()}>
            Unlock with Windows Hello
          </button>
        )}
      </div>
      <div className="muted small">Forgot it? Run <code>usk recover</code> with your recovery phrase.</div>
      {ready === "on" && onStop && (
        <div className="muted small">
          Something looks wrong?{" "}
          <button className="link" disabled={busy} onClick={() => void onStop()}>Stop the tools too</button>. Nothing can use a key until you unlock.
        </div>
      )}
    </div>
  );
}
