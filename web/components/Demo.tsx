"use client";

import { type DragEvent, useEffect, useMemo, useRef, useState } from "react";
import { type Report, appName, classify, companyGuess, judge } from "@/lib/wiretell";
import styles from "./Demo.module.css";
import { FlowList } from "./FlowList";
import { Hero } from "./Hero";

/** Browsers hold the whole file in memory, so refuse ones that would crash the tab. */
const MAX_BYTES = 300e6;

type Loaded = { name: string; report: Report; truth?: Record<string, string> };

export function Demo() {
  const [loaded, setLoaded] = useState<Loaded>();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(true);
  const [over, setOver] = useState(false);
  const input = useRef<HTMLInputElement>(null);

  const sample = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const [capture, truth] = await Promise.all([
        fetch("/sample.pcap").then((r) => r.arrayBuffer()),
        fetch("/sample.json").then((r) => r.json()),
      ]);
      setLoaded({ name: "sample", report: await classify(new Uint8Array(capture)), truth });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
    setBusy(false);
  };

  useEffect(() => void sample(), []);

  const open = async (file?: File) => {
    if (!file) return;
    if (file.size > MAX_BYTES) {
      setError(`${file.name} is larger than 300 MB. Cut it down with editcap or use the command line tool.`);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const report = await classify(new Uint8Array(await file.arrayBuffer()));
      if (report.flows.length === 0) throw new Error("it holds no encrypted web connections (port 443)");
      setLoaded({ name: file.name, report });
    } catch (e) {
      setError(`Could not read ${file.name}: ${e instanceof Error ? e.message : e}.`);
    }
    setBusy(false);
  };

  const drop = (e: DragEvent) => {
    e.preventDefault();
    setOver(false);
    void open(e.dataTransfer.files[0]);
  };

  const isSample = loaded?.name === "sample";
  const score = useMemo(() => {
    if (!loaded?.truth) return;
    const { report, truth } = loaded;
    const taught = report.flows.filter((f) => report.apps.includes(truth[f.client] ?? ""));
    const right = taught.filter((f) => f.known && report.apps[f.class] === truth[f.client]);
    const others = report.flows.filter((f) => !report.apps.includes(truth[f.client] ?? ""));
    return {
      right: right.length,
      taught: taught.length,
      flagged: others.filter((f) => !f.known).length,
      others: others.length,
    };
  }, [loaded]);

  return (
    <>
      <Hero report={isSample ? loaded.report : undefined} truth={loaded?.truth} />

      <section
        className={styles.drop}
        data-over={over}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={drop}
      >
        <div>
          <h2>Try your own traffic</h2>
          <p>
            Drop a pcap or pcapng file here, for example one saved from Wireshark. It is read by
            your browser and never uploaded. Start the capture before you open the site. The real
            site name is shown beside each guess, but the model never sees it.
          </p>
        </div>
        <div className={styles.actions}>
          <button type="button" className={styles.primary} onClick={() => input.current?.click()}>
            Open a capture
          </button>
          {!isSample && (
            <button type="button" className={styles.plain} onClick={sample}>
              Go back to the sample
            </button>
          )}
        </div>
        <input
          ref={input}
          type="file"
          accept=".pcap,.pcapng,.cap"
          className="sr"
          tabIndex={-1}
          aria-hidden
          onChange={(e) => {
            void open(e.target.files?.[0]);
            e.target.value = "";
          }}
        />
      </section>

      <div role="status" aria-live="polite">
        {error && <p className={styles.error}>{error}</p>}
        {busy && <p className={styles.busy}>Reading packets</p>}
      </div>

      {loaded && !busy && (
        <section className={styles.found}>
          <div className={styles.heading}>
            <h2>{isSample ? "The sample capture" : loaded.name}</h2>
            <p className="soft">
              {score
                ? `Real connections picked at random from weeks the model never saw. It names ${score.right} of ${score.taught} correctly, and says it does not know for ${score.flagged} of ${score.others} from apps it was never taught.`
                : summary(loaded.report)}
            </p>
          </div>
          <FlowList report={loaded.report} truth={loaded.truth} />
        </section>
      )}
    </>
  );
}

function summary(r: Report) {
  const count = new Map<string, number>();
  for (const f of r.flows) {
    const company = companyGuess(f, r.apps);
    const name = f.known ? appName(r.apps[f.class]!) : company ? `something from ${company}` : "unknown";
    count.set(name, (count.get(name) ?? 0) + 1);
  }
  const top = [...count].sort((a, b) => b[1] - a[1]).slice(0, 4);
  const shown = r.total > r.flows.length ? `, showing the first ${r.flows.length}` : "";
  const cut = r.truncated ? " The file ends in the middle of a packet." : "";
  const checked = r.flows.filter((f) => f.truth && f.opening_seen).map((f) => judge(f, r.apps, f.truth!));
  const tally = (v: string) => checked.filter((c) => c === v).length;
  const score = checked.length
    ? ` The site name shows the real app for ${checked.length} of them: the model named ${tally("right")} exactly and got only the company right for ${tally("company")}.`
    : "";
  const late = r.flows.filter((f) => !f.opening_seen).length;
  const skipped = late ? ` ${late} were already open when the capture began, so the model gives no answer for them.` : "";
  return `${r.total} encrypted web connections${shown}. Most common guesses: ${top.map(([n, c]) => `${n} (${c})`).join(", ")}.${score}${skipped}${cut}`;
}
