"use client";

import { useEffect, useMemo, useState } from "react";
import { appName, classify } from "@/lib/wiretell";
import styles from "./Live.module.css";
import { Tape } from "./Tape";

const API = process.env.NEXT_PUBLIC_API;
const KEEP = 400;
const ROWS = 14;

type Seen = {
  id: number;
  at: number;
  app: string | null;
  nearest: string;
  confidence: number;
  packets: number;
  client: string;
  server: string;
  size: number[];
  gap_ms: number[];
  blocked: boolean;
};

type Health = {
  drift: number | null;
  recent_confidence: number | null;
  confidence_limit: number | null;
};

/** Connections as they are decided: from the collector if there is one, else the sample on repeat. */
export function Live() {
  const [seen, setSeen] = useState<Seen[]>([]);
  const [state, setState] = useState<"starting" | "running" | "lost">("starting");
  const [paused, setPaused] = useState(false);
  const [health, setHealth] = useState<Health>();

  useEffect(() => {
    if (paused) return;
    let id = Date.now();
    const add = (s: Omit<Seen, "id">) =>
      setSeen((old) => [{ ...s, id: id++ }, ...old].slice(0, KEEP));

    if (API) {
      const source = new EventSource(`${API}/stream`);
      source.onopen = () => setState("running");
      source.onerror = () => setState("lost");
      source.onmessage = (e) => {
        const f = JSON.parse(e.data);
        add({ ...f, at: Date.parse(f.seen) });
      };
      const check = () =>
        fetch(`${API}/health`)
          .then((r) => r.json())
          .then(setHealth)
          .catch(() => setHealth(undefined));
      void check();
      const timer = setInterval(check, 5000);
      return () => {
        source.close();
        clearInterval(timer);
      };
    }

    let timer: ReturnType<typeof setTimeout> | undefined;
    let over = false;
    void (async () => {
      try {
        const capture = await fetch("/sample.pcap").then((r) => r.arrayBuffer());
        const report = await classify(new Uint8Array(capture));
        if (over) return;
        setState("running");
        let i = Math.floor(Math.random() * report.flows.length);
        const next = () => {
          const f = report.flows[i++ % report.flows.length]!;
          const nearest = report.apps[f.class]!;
          add({
            ...f,
            at: Date.now(),
            nearest,
            app: f.known ? nearest : null,
            confidence: f.confidence / 1000,
            blocked: false,
          });
          timer = setTimeout(next, 250 + Math.random() * 1100);
        };
        next();
      } catch {
        setState("lost");
      }
    })();
    return () => {
      over = true;
      clearTimeout(timer);
    };
  }, [paused]);

  const apps = useMemo(() => {
    const count = new Map<string, number>();
    for (const s of seen) {
      const name = s.app ? appName(s.app) : "Not a known app";
      count.set(name, (count.get(name) ?? 0) + 1);
    }
    return [...count].sort((a, b) => b[1] - a[1]);
  }, [seen]);
  const most = apps[0]?.[1] ?? 1;
  const mean = (pick: (s: Seen) => number) =>
    seen.length ? seen.reduce((t, s) => t + pick(s), 0) / seen.length : undefined;
  const unknown = mean((s) => (s.app ? 0 : 1));
  const packets = mean((s) => s.packets);
  const sure = health?.recent_confidence ?? undefined;
  const stale = sure !== undefined && sure < (health?.confidence_limit ?? 0);

  return (
    <>
      <div className={styles.top}>
        <div>
          <h1 className={styles.title}>Live view</h1>
          <p className={styles.lead}>
            {API
              ? state === "lost"
                ? "The collector is not answering. Start it with docker compose up, and this page will reconnect."
                : "Connections appear here as the kernel decides them."
              : "This is a replay of the sample capture, so you can see the view without installing anything. Run the project yourself to watch a real interface."}
          </p>
        </div>
        <button type="button" className={styles.pause} onClick={() => setPaused(!paused)}>
          {paused ? "Resume" : "Pause"}
        </button>
      </div>

      <dl className={styles.facts}>
        <div>
          <dt>Connections shown</dt>
          <dd>{seen.length}</dd>
        </div>
        <div>
          <dt>Packets needed, on average</dt>
          <dd>{packets?.toFixed(1) ?? "–"}</dd>
        </div>
        <div>
          <dt>Not a known app</dt>
          <dd>{unknown === undefined ? "–" : `${Math.round(unknown * 100)}%`}</dd>
        </div>
        {API && (
          <>
            <div>
              <dt>Average confidence</dt>
              <dd>
                {sure === undefined ? "–" : `${Math.round(sure * 100)}%`}
                {stale && <span className={styles.warn}>⚠ Time to retrain</span>}
              </dd>
            </div>
            <div>
              <dt>Shift from training data</dt>
              <dd>{health?.drift?.toFixed(3) ?? "–"}</dd>
            </div>
          </>
        )}
      </dl>

      <div className={styles.columns}>
        <ul className={styles.feed}>
          {seen.slice(0, ROWS).map((s) => (
            <li key={s.id}>
              <span className={styles.app}>
                <strong>{s.app ? appName(s.app) : "Not a known app"}</strong>
                <span className="soft">
                  {s.blocked ? "Blocked, " : ""}
                  {Math.round(s.confidence * 100)}% after {s.packets}{" "}
                  {s.packets === 1 ? "packet" : "packets"}
                </span>
              </span>
              <Tape size={s.size} gap={s.gap_ms} answeredAt={s.packets} />
            </li>
          ))}
          {seen.length === 0 && (
            <li className={styles.empty}>
              {state === "running" ? "Waiting for the first connection" : state === "lost" ? "Nothing to show" : "Starting"}
            </li>
          )}
        </ul>
        <section className={styles.apps}>
          <h2>By app</h2>
          <ol>
            {apps.slice(0, 16).map(([name, n]) => (
              <li key={name}>
                <span>{name}</span>
                <span className={styles.track}>
                  <span style={{ width: `${(n / most) * 100}%` }} />
                </span>
                <span className={styles.count}>{n}</span>
              </li>
            ))}
          </ol>
        </section>
      </div>
    </>
  );
}
