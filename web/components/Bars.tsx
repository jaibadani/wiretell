import styles from "./Bars.module.css";

export type Bar = { name: string; value: number; low?: number; high?: number; note?: string };

/** Horizontal bars from zero, each with its value, and an interval where one was measured. */
export function Bars({
  bars,
  format = (v) => v.toFixed(2),
  max = 1,
  label,
}: {
  bars: Bar[];
  format?: (v: number) => string;
  max?: number;
  label: string;
}) {
  return (
    <figure className={styles.figure}>
      <ul className={styles.list} aria-label={label}>
        {bars.map((b) => (
          <li key={b.name} className={styles.row}>
            <span>
              {b.name}
              {b.note && <span className="soft">, {b.note}</span>}
            </span>
            <span className={styles.track}>
              <span className={styles.bar} style={{ width: `${(b.value / max) * 100}%` }} />
              {b.low !== undefined && b.high !== undefined && (
                <span
                  className={styles.range}
                  title={`95% interval ${format(b.low)} to ${format(b.high)}`}
                  style={{
                    left: `${(b.low / max) * 100}%`,
                    width: `${((b.high - b.low) / max) * 100}%`,
                  }}
                />
              )}
            </span>
            <span className={styles.value}>{format(b.value)}</span>
          </li>
        ))}
      </ul>
      <figcaption className="soft">{label}</figcaption>
    </figure>
  );
}
