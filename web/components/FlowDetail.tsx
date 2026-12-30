"use client";

import { useMemo, useState } from "react";
import { type Flow, appName, bytes } from "@/lib/wiretell";
import styles from "./FlowDetail.module.css";
import { Tape } from "./Tape";

/** The packet that moved the winning app's vote the most. */
function turningPoint(f: Flow) {
  let best = { packet: 1, from: 0, to: f.votes[0]?.[f.class] ?? 0 };
  f.votes.forEach((v, i) => {
    const from = f.votes[i - 1]?.[f.class] ?? 0;
    if (v[f.class]! - from > best.to - best.from) best = { packet: i + 1, from, to: v[f.class]! };
  });
  return best;
}

export function FlowDetail({ flow, apps }: { flow: Flow; apps: string[] }) {
  const [at, setAt] = useState(flow.packets);
  const turn = useMemo(() => turningPoint(flow), [flow]);
  const top = useMemo(
    () =>
      flow.votes[at - 1]!.map((v, app) => ({ app, v }))
        .sort((a, b) => b.v - a.v)
        .slice(0, 5),
    [flow, at],
  );
  const size = flow.size[at - 1]!;
  const pct = (v: number) => `${Math.round(v / 10)}%`;
  return (
    <div className={styles.detail}>
      <div>
        <Tape
          size={flow.size}
          gap={flow.gap_ms}
          shown={at}
          answeredAt={flow.packets}
          height={96}
          width={640}
          onPoint={setAt}
        />
        <label className={styles.slider}>
          <span>
            Packet {at} of {flow.size.length}: {Math.abs(size)} bytes{" "}
            {size > 0 ? "to the server" : "to the client"}
            {at > 1 && `, ${flow.gap_ms[at - 1]} ms after the last`}
          </span>
          <input
            type="range"
            min={1}
            max={flow.size.length}
            value={at}
            onChange={(e) => setAt(Number(e.target.value))}
          />
        </label>
        <p>
          Packet {turn.packet} did the most to settle it. It moved {appName(apps[flow.class]!)} from{" "}
          {pct(turn.from)} to {pct(turn.to)} of the vote.
        </p>
        <p className="soft">
          {flow.client} to {flow.server} over {flow.proto === 6 ? "TCP" : "UDP"},{" "}
          {bytes(flow.bytes_up)} up and {bytes(flow.bytes_down)} down in{" "}
          {(flow.duration_ms / 1000).toFixed(1)} s
        </p>
      </div>
      <div>
        <h3>
          The vote after {at} {at === 1 ? "packet" : "packets"}
        </h3>
        <ol className={styles.votes}>
          {top.map(({ app, v }) => (
            <li key={app}>
              <span>{appName(apps[app]!)}</span>
              <span className={styles.track}>
                <span className={styles.bar} style={{ width: `${v / 10}%` }} />
              </span>
              <span className={styles.value}>{pct(v)}</span>
            </li>
          ))}
        </ol>
      </div>
    </div>
  );
}
