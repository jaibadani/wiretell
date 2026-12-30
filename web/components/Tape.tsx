import styles from "./Tape.module.css";

const FULL = 1460;

/** x position of every packet. Longer silences leave wider gaps, on a log scale. */
export function positions(gaps: number[], width: number) {
  let x = 0;
  const raw = gaps.map((g, i) => (x += i === 0 ? 0 : 1 + 0.55 * Math.log1p(g)));
  const span = Math.max(raw.at(-1) ?? 0, 1);
  // Short connections keep their natural length instead of being stretched across the strip.
  const scale = Math.min(width / span, 26);
  return raw.map((r) => r * scale);
}

/**
 * One connection drawn on a strip of tape. Marks above the line went from client to server, marks
 * below came back. Height is packet size.
 */
export function Tape({
  size,
  gap,
  answeredAt,
  shown = size.length,
  ghost = true,
  height = 44,
  width = 560,
  onPoint,
}: {
  size: number[];
  gap: number[];
  answeredAt?: number;
  shown?: number;
  /** Draw packets after `shown` faintly instead of leaving them out. */
  ghost?: boolean;
  height?: number;
  width?: number;
  onPoint?: (packet: number) => void;
}) {
  const pad = 10;
  const bar = 5;
  const xs = positions(gap, width - 2 * pad - bar);
  const mid = height / 2;
  const tall = (s: number) => Math.max(2.5, Math.sqrt(Math.min(Math.abs(s), FULL) / FULL) * (mid - 4));
  const up = size.filter((s) => s > 0).length;
  const last = answeredAt ? xs[answeredAt - 1] : undefined;
  return (
    <svg
      className={styles.tape}
      viewBox={`0 0 ${width} ${height}`}
      role="img"
      aria-label={`${size.length} packets, ${up} sent and ${size.length - up} received`}
    >
      <line x1={pad} x2={width - pad} y1={mid} y2={mid} className={styles.wire} />
      {size.map((s, i) => (
        <rect
          key={i}
          x={pad + xs[i]!}
          y={s > 0 ? mid - 1 - tall(s) : mid + 1}
          width={bar}
          height={tall(s)}
          rx={1}
          className={s > 0 ? styles.up : styles.down}
          opacity={i < shown ? 1 : ghost ? 0.18 : 0}
        />
      ))}
      {last !== undefined && (
        <line
          x1={pad + last + bar + 2.5}
          x2={pad + last + bar + 2.5}
          y1={3}
          y2={height - 3}
          className={styles.cut}
        />
      )}
      {onPoint &&
        size.map((_, i) => {
          const from = i === 0 ? 0 : pad + (xs[i - 1]! + xs[i]!) / 2 + bar / 2;
          const to = i === size.length - 1 ? width : pad + (xs[i]! + xs[i + 1]!) / 2 + bar / 2;
          return (
            <rect
              key={i}
              x={from}
              y={0}
              width={to - from}
              height={height}
              fill="transparent"
              onPointerEnter={() => onPoint(i + 1)}
              onPointerDown={() => onPoint(i + 1)}
            />
          );
        })}
    </svg>
  );
}
