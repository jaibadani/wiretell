"use client";

import { useState } from "react";
import { type Report, appName, bytes } from "@/lib/wiretell";
import { FlowDetail } from "./FlowDetail";
import styles from "./FlowList.module.css";
import { Tape } from "./Tape";

const PAGE = 25;

export function FlowList({ report, truth }: { report: Report; truth?: Record<string, string> }) {
  const [open, setOpen] = useState<number>();
  const [count, setCount] = useState(PAGE);
  return (
    <>
      <ul className={styles.list}>
        {report.flows.slice(0, count).map((f, i) => {
          const guess = report.apps[f.class]!;
          const real = truth?.[f.client];
          const taught = real !== undefined && report.apps.includes(real);
          const right = real === undefined ? undefined : taught ? f.known && guess === real : !f.known;
          return (
            <li key={i} className={styles.item}>
              <button
                type="button"
                className={styles.row}
                aria-expanded={open === i}
                onClick={() => setOpen(open === i ? undefined : i)}
              >
                <span className={styles.app}>
                  <strong>{f.known ? appName(guess) : "Not a known app"}</strong>
                  <span className="soft">
                    {f.known
                      ? `${Math.round(f.confidence / 10)}% sure after ${f.packets} ${f.packets === 1 ? "packet" : "packets"}`
                      : `Closest is ${appName(guess)}, ${Math.round(f.confidence / 10)}%`}
                  </span>
                </span>
                <span className={styles.strip}>
                  <Tape size={f.size} gap={f.gap_ms} answeredAt={f.packets} />
                </span>
                <span className={styles.end}>
                  {real !== undefined ? (
                    <>
                      <strong>{right ? "✓ Right" : "✗ Wrong"}</strong>
                      <span className="soft">It was {appName(real)}</span>
                    </>
                  ) : (
                    <>
                      <span>{f.server}</span>
                      <span className="soft">
                        {bytes(f.bytes_up)} up, {bytes(f.bytes_down)} down
                      </span>
                    </>
                  )}
                </span>
              </button>
              {open === i && <FlowDetail flow={f} apps={report.apps} />}
            </li>
          );
        })}
      </ul>
      {report.flows.length > count && (
        <button type="button" className={styles.more} onClick={() => setCount(count + 4 * PAGE)}>
          Show more connections
        </button>
      )}
    </>
  );
}
