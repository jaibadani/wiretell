"use client";

import { useState } from "react";
import { type Flow, type Report, appName, bytes, companyGuess, judge } from "@/lib/wiretell";
import { FlowDetail } from "./FlowDetail";
import styles from "./FlowList.module.css";
import { Tape } from "./Tape";

const PAGE = 25;

const VERDICT = {
  right: "✓ Right",
  company: "≈ Right company",
  wrong: "✗ Wrong",
  unsure: "– No answer",
};

function Guess({ flow: f, apps }: { flow: Flow; apps: string[] }) {
  const nearest = appName(apps[f.class]!);
  const sure = `${Math.round(f.confidence / 10)}%`;
  const company = companyGuess(f, apps);
  if (!f.opening_seen)
    return (
      <>
        <strong>Joined too late</strong>
        <span className="soft">It was already open when the capture began</span>
      </>
    );
  if (f.known)
    return (
      <>
        <strong>{nearest}</strong>
        <span className="soft">
          {sure} sure after {f.packets} {f.packets === 1 ? "packet" : "packets"}
        </span>
      </>
    );
  return (
    <>
      <strong>{company ? `Something from ${company}` : "Not a known app"}</strong>
      <span className="soft">{apps[f.class] === "other" ? "No app on the list fits" : `Closest is ${nearest}, ${sure}`}</span>
    </>
  );
}

export function FlowList({ report, truth }: { report: Report; truth?: Record<string, string> }) {
  const [open, setOpen] = useState<number>();
  const [count, setCount] = useState(PAGE);
  return (
    <>
      <div className={styles.columns} aria-hidden>
        <span>What the model says</span>
        <span>The packets it saw</span>
        <span>{truth ? "What it really was" : "Where it really went"}</span>
      </div>
      <ul className={styles.list}>
        {report.flows.slice(0, count).map((f, i) => {
          const real = truth?.[f.client] ?? f.truth ?? undefined;
          const verdict = real && f.opening_seen ? judge(f, report.apps, real) : undefined;
          return (
            <li key={i} className={styles.item}>
              <button
                type="button"
                className={styles.row}
                aria-expanded={open === i}
                onClick={() => setOpen(open === i ? undefined : i)}
              >
                <span className={styles.app}>
                  <Guess flow={f} apps={report.apps} />
                </span>
                <span className={styles.strip}>
                  <Tape size={f.size} gap={f.gap_ms} answeredAt={f.packets} />
                </span>
                <span className={styles.end}>
                  {truth && verdict ? (
                    <>
                      <strong>{VERDICT[verdict]}</strong>
                      <span className="soft">It was {appName(real!)}</span>
                    </>
                  ) : f.site ? (
                    <>
                      <strong>{f.site}</strong>
                      <span className="soft">{verdict ? VERDICT[verdict] : bytes(f.bytes_up + f.bytes_down)}</span>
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
