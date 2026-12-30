"use client";

import { type PointerEvent, useId, useState } from "react";
import styles from "./Chart.module.css";

export type Series = { name: string; color: string; values: number[]; marks?: number[] };

/** Lines over a shared x axis, with a crosshair, a legend and a table of the same numbers. */
export function LineChart({
  x,
  xLabel,
  series,
  format = (v) => v.toFixed(2),
  xFormat = String,
  range,
  limit,
  markNote,
  height = 300,
}: {
  x: number[];
  xLabel: string;
  series: Series[];
  format?: (v: number) => string;
  xFormat?: (v: number) => string;
  range?: [number, number];
  limit?: { value: number; label: string };
  markNote?: string;
  height?: number;
}) {
  const id = useId();
  const [at, setAt] = useState<number>();
  const W = 760;
  const [l, r, t, b] = [46, 14, 12, 40];
  const all = [...series.flatMap((s) => s.values), ...(limit ? [limit.value] : [])];
  const [lo, hi] = range ?? [Math.min(0, ...all), Math.max(...all) * 1.08];
  const [x0, x1] = [x[0]!, x.at(-1)!];
  const px = (v: number) => l + ((v - x0) / (x1 - x0)) * (W - l - r);
  const py = (v: number) => t + (1 - (v - lo) / (hi - lo)) * (height - t - b);
  const ticks = Array.from({ length: 5 }, (_, i) => lo + ((hi - lo) * i) / 4);
  const every = Math.ceil(x.length / 9);

  const move = (e: PointerEvent<SVGSVGElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    const v = x0 + ((((e.clientX - box.left) / box.width) * W - l) / (W - l - r)) * (x1 - x0);
    let best = 0;
    x.forEach((c, i) => {
      if (Math.abs(c - v) < Math.abs(x[best]! - v)) best = i;
    });
    setAt(best);
  };

  return (
    <figure className={styles.figure}>
      <ul className={styles.legend} id={id}>
        {series.map((s) => (
          <li key={s.name}>
            <i style={{ background: s.color }} />
            {s.name}
            {at !== undefined && <strong>{format(s.values[at]!)}</strong>}
          </li>
        ))}
        <li className={styles.where}>{at !== undefined ? `${xLabel} ${xFormat(x[at]!)}` : markNote}</li>
      </ul>
      <svg
        viewBox={`0 0 ${W} ${height}`}
        className={styles.svg}
        role="img"
        aria-labelledby={id}
        onPointerMove={move}
        onPointerDown={move}
        onPointerLeave={() => setAt(undefined)}
      >
        {ticks.map((v) => (
          <g key={v}>
            <line x1={l} x2={W - r} y1={py(v)} y2={py(v)} className={styles.grid} />
            <text x={l - 8} y={py(v) + 4} textAnchor="end">
              {format(v)}
            </text>
          </g>
        ))}
        {x.map(
          (v, i) =>
            i % every === 0 && (
              <text key={v} x={px(v)} y={height - 20} textAnchor="middle">
                {xFormat(v)}
              </text>
            ),
        )}
        <text x={(l + W - r) / 2} y={height - 3} textAnchor="middle">
          {xLabel}
        </text>
        {limit && (
          <g>
            <line x1={l} x2={W - r} y1={py(limit.value)} y2={py(limit.value)} className={styles.limit} />
            <text x={W - r} y={py(limit.value) - 6} textAnchor="end">
              {limit.label}
            </text>
          </g>
        )}
        {at !== undefined && (
          <line x1={px(x[at]!)} x2={px(x[at]!)} y1={t} y2={height - b} className={styles.cross} />
        )}
        {series.map((s) => (
          <g key={s.name}>
            <path
              d={s.values.map((v, i) => `${i ? "L" : "M"}${px(x[i]!)},${py(v)}`).join("")}
              fill="none"
              stroke={s.color}
              strokeWidth={2}
              strokeLinejoin="round"
            />
            {s.marks?.map((m) => {
              const i = x.indexOf(m);
              return (
                <circle key={m} cx={px(m)} cy={py(s.values[i]!)} r={5} fill={s.color} className={styles.dot} />
              );
            })}
            {at !== undefined && (
              <circle cx={px(x[at]!)} cy={py(s.values[at]!)} r={4.5} fill={s.color} className={styles.dot} />
            )}
          </g>
        ))}
      </svg>
      <details>
        <summary>Show as a table</summary>
        <div className="scroll">
          <table className={styles.table}>
            <thead>
              <tr>
                <th>{xLabel}</th>
                {series.map((s) => (
                  <th key={s.name}>{s.name}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {x.map((v, i) => (
                <tr key={v}>
                  <td>{xFormat(v)}</td>
                  {series.map((s) => (
                    <td key={s.name}>{format(s.values[i]!)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </figure>
  );
}
