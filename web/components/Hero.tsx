"use client";

import { useEffect, useMemo, useState } from "react";
import { type Report, appName } from "@/lib/wiretell";
import styles from "./Hero.module.css";
import { Tape } from "./Tape";

const STEP = 260;
const HOLD = 2600;

/** Plays real connections packet by packet, with the model's leading guess beside the tape. */
export function Hero({ report, truth }: { report?: Report; truth?: Record<string, string> }) {
  // Long connections the model gets right, in file order. The list below shows its mistakes too.
  const picks = useMemo(
    () =>
      report?.flows.filter(
        (f) => f.known && f.size.length >= 18 && report.apps[f.class] === truth?.[f.client],
      ) ?? [],
    [report, truth],
  );
  const [at, setAt] = useState(0);
  const [shown, setShown] = useState(1);
  const [still, setStill] = useState(false);
  const flow = picks[at % Math.max(picks.length, 1)];

  useEffect(() => {
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) setStill(true);
  }, []);

  useEffect(() => {
    if (!flow || still) return;
    const done = shown >= flow.size.length;
    const t = setTimeout(
      () => {
        if (done) {
          setAt((a) => a + 1);
          setShown(1);
        } else setShown((s) => s + 1);
      },
      done ? HOLD : STEP,
    );
    return () => clearTimeout(t);
  }, [flow, shown, still]);

  const upto = still && flow ? flow.size.length : shown;
  const votes = flow?.votes[Math.min(upto, flow.size.length) - 1];
  const best = votes ? votes.indexOf(Math.max(...votes)) : -1;
  const answered = flow !== undefined && upto >= flow.packets;

  return (
    <section>
      <h1 className={styles.title}>Which app is this?</h1>
      <p className={styles.lead}>
        The connection is encrypted, so nobody on the wire can read it. The size, direction and
        timing of its first packets still give the app away. Wiretell reads those and nothing else.
      </p>
      <div className={styles.stage}>
        {flow ? (
          <Tape
            size={flow.size}
            gap={flow.gap_ms}
            shown={upto}
            ghost={false}
            answeredAt={answered ? flow.packets : undefined}
            height={92}
            width={620}
          />
        ) : (
          <div className={styles.blank} />
        )}
        <div className={styles.guess}>
          <span className={styles.name}>
            {report && best >= 0 ? appName(report.apps[best]!) : "\u00a0"}
          </span>
          <span className="soft">
            {flow
              ? answered
                ? `Answered after ${flow.packets} packets`
                : `Leading guess after ${upto} ${upto === 1 ? "packet" : "packets"}`
              : "\u00a0"}
          </span>
        </div>
      </div>
      <div className={styles.key}>
        <span>
          <i className={styles.up} /> Sent by the client
        </span>
        <span>
          <i className={styles.down} /> Sent by the server
        </span>
        <span>Taller marks are larger packets. Wider gaps are longer waits.</span>
        {!still && flow && (
          <button type="button" onClick={() => setStill(true)}>
            Stop playing
          </button>
        )}
        {still && flow && (
          <button
            type="button"
            onClick={() => {
              setShown(1);
              setStill(false);
            }}
          >
            Play
          </button>
        )}
      </div>
    </section>
  );
}
