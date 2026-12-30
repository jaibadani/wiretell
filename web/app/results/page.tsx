import type { Metadata } from "next";
import { Bars } from "@/components/Bars";
import { LineChart } from "@/components/LineChart";
import attacks from "@/lib/data/attacks.json";
import audit from "@/lib/data/audit.json";
import drift from "@/lib/data/drift.json";
import evasion from "@/lib/data/evasion.json";
import final from "@/lib/data/final.json";
import kernel from "@/lib/data/kernel.json";
import models from "@/lib/data/models.json";
import { appName } from "@/lib/wiretell";
import styles from "./results.module.css";

export const metadata: Metadata = { title: "Results, Wiretell" };

const SPLITS: Record<string, string> = {
  random: "Random split",
  "random, no duplicates": "Random, exact copies removed",
  "new clients": "Clients never seen in training",
  "later weeks": "Later weeks",
  "end of year": "Eight months later",
};

const KINDS: Record<string, string> = {
  "TLS, 2022": "TLS, recorded in 2022",
  "TLS, larger hellos": "TLS, with the larger opening simulated",
  "QUIC, 2025": "QUIC, recorded in May 2025",
  "QUIC, larger hellos": "QUIC, with the larger opening simulated",
};

const COLORS = ["#f47230", "#257de0", "#00b894", "#f2a600"];
const pct = (v: number, digits = 0) => `${(v * 100).toFixed(digits)}%`;
const mean = (v: number[]) => v.reduce((a, b) => a + b, 0) / v.length;

export default function Page() {
  const lgbm = audit.scores.filter((s) => s.model === "LightGBM");
  const score = (split: string) => lgbm.find((s) => s.split === split)!.macro_f1;
  const full = models.filter((m) => m.labels === 1).sort((a, b) => b.test - a.test);
  const few = models.filter((m) => m.labels === 0.01);
  const policy = (name: string) => drift.policies.find((p) => p.name === name)!;
  const [never, shifted, unsure, spaced, monthly] = [
    policy("Never"),
    policy("When the traffic shifts"),
    policy("When the model is less sure"),
    policy("As many as the confidence alarm, evenly spaced"),
    policy("Every 4 weeks"),
  ];
  const tcp = kernel.throughput.slice(0, 2);
  const udp = kernel.throughput.slice(2);
  const unseen = attacks.filter((a) => a.test === "unseen family");
  const seen = (family: string) =>
    attacks.find((a) => a.test === "shuffled" && a.family === family);
  const lone = (family: string) =>
    attacks.find((a) => a.test === "normal only" && a.family === family);

  return (
    <article className={styles.page}>
      <header>
        <h1 className={styles.title}>Results</h1>
        <p>
          Scores are macro F1, which counts every app equally, on weeks after the training weeks
          unless stated otherwise. 1.00 is perfect.
        </p>
      </header>

      <section>
        <h2>A random test split flatters the model</h2>
        <p>
          The same kind of model scores {score("random").toFixed(2)} when test flows are drawn at
          random, {score("later weeks").toFixed(2)} on the following weeks and{" "}
          {score("end of year").toFixed(2)} eight months later. The app scores below use
          later weeks.
        </p>
        <Bars
          label="LightGBM trained on 90,000 flows, with 95% intervals"
          bars={lgbm.map((s) => ({
            name: SPLITS[s.split]!,
            value: s.macro_f1,
            low: s.low,
            high: s.high,
          }))}
        />
      </section>

      <section>
        <h2>Boosted trees beat the neural networks</h2>
        <p>
          All models trained on the same {(215503).toLocaleString("en")} flows. With 1% of the
          labels, pretraining on unlabelled traffic lifts the transformer from{" "}
          {few.find((m) => m.model === "Transformer")!.test.toFixed(2)} to{" "}
          {few.find((m) => m.model === "Transformer, pretrained")!.test.toFixed(2)}, but trees
          still reach {few.find((m) => m.model === "LightGBM")!.test.toFixed(2)}. The networks were
          small and trained for under 20 minutes on a CPU, so this says what wins on a small budget
          and not what is possible.
        </p>
        <div className="scroll">
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Model</th>
                <th>Score</th>
                <th>95% interval</th>
                <th>Size</th>
                <th>Time per flow</th>
                <th>Training</th>
              </tr>
            </thead>
            <tbody>
              {full.map((m) => (
                <tr key={m.model}>
                  <td>{m.model}</td>
                  <td>{m.test.toFixed(3)}</td>
                  <td>
                    {m.low.toFixed(3)} to {m.high.toFixed(3)}
                  </td>
                  <td>{(m.size_kb / 1024).toFixed(1)} MB</td>
                  <td>{m.ms_per_flow.toFixed(2)} ms</td>
                  <td>{Math.round(m.train_seconds / 6) / 10} min</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <h2>Today&apos;s traffic needed new training data</h2>
        <p>
          The first version learned only from TLS connections of 2022. On a capture from late 2026
          nearly every answer was wrong, for two reasons: browsers now open with a message three times
          as long, and much of the web has moved to QUIC. The model that ships therefore also learns
          from QUIC connections recorded up to April 2025, and from older connections rebuilt with
          the larger opening. It knows {final.apps} apps and background services instead of 30.
        </p>
        <div className="scroll">
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Kind of connection</th>
                <th>Score</th>
                <th>Right app</th>
                <th>Right company</th>
                <th>Packets needed</th>
              </tr>
            </thead>
            <tbody>
              {Object.entries(final.student.groups).map(([name, g]) => (
                <tr key={name}>
                  <td>{KINDS[name] ?? name}</td>
                  <td>{g.macro_f1.toFixed(2)}</td>
                  <td>{pct(g.right)}</td>
                  <td>{pct(g.right_company)}</td>
                  <td>{g.packets.toFixed(1)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p>
          Apps of one company share servers, so the model often finds the company and misses the
          app. The rows with a larger opening are simulated, so expect less from real traffic.
        </p>
      </section>

      <section>
        <h2>A copy small enough for the kernel</h2>
        <p>
          The large model teaches a forest of {final.chosen_student.trees} small trees that uses
          whole numbers only. It scores {final.student.test.toFixed(3)} against the teacher&apos;s{" "}
          {final.teacher.test.toFixed(3)}, and runs inside Linux in{" "}
          {kernel.classify_kernel_us.toFixed(1)} microseconds. On{" "}
          {kernel.identical_flows.toLocaleString("en")} recorded flows the kernel, the server
          program and Python gave the same answer every time. Watching a link costs{" "}
          {pct(1 - tcp[1]!.gbps / tcp[0]!.gbps)} of its speed for one large stream, and about{" "}
          {pct(1 - udp[1]!.gbps / udp[0]!.gbps)} for a flood of the smallest packets.
        </p>
        <Bars
          label={`Gigabits per second over a virtual cable, ${kernel.rounds} runs each way`}
          max={Math.max(...tcp.map((t) => t.gbps)) * 1.02}
          format={(v) => v.toFixed(1)}
          bars={tcp.map((t) => ({ name: t.name, value: t.gbps }))}
        />
      </section>

      <section>
        <h2>Most answers come before the 30th packet</h2>
        <p>
          The model answers after {final.student.exits.map(([p]) => p).join(", ").replace(/, (\d+)$/, " or $1")} packets when it is sure enough. At the chosen setting
          it needs {final.student.packets.toFixed(1)} packets on average. When it says a number like
          80%, that number is off by {(final.student.calibration_error[1]! * 100).toFixed(1)}{" "}
          points on average.
        </p>
        <Bars
          label="Score if every connection had to be answered after this many packets"
          bars={final.prefix_only.map((p) => ({ name: `${p.packets} packets`, value: p.test }))}
        />
      </section>

      <section>
        <h2>Knowing what it does not know</h2>
        <p>
          Ten apps and a fifth of the smaller QUIC sites were kept out of training. The shipped model
          calls {pct(final.unknown.unknown_flagged)} of their connections unknown, and wrongly does so
          for {pct(1 - final.unknown.known_kept)} of connections from apps it knows.
        </p>
        <Bars
          label="Share of connections flagged as unknown, for apps the model never saw"
          format={(v) => pct(v)}
          bars={Object.entries(final.unknown.per_app)
            .sort((a, b) => b[1] - a[1])
            .map(([app, v]) => ({ name: appName(app), value: v }))}
        />
      </section>

      <section>
        <h2>Models go stale, and the model itself is the better alarm</h2>
        <p>
          This replays the year week by week. A model that is never retrained averages{" "}
          {mean(never.f1).toFixed(3)}. Retraining every four weeks keeps it at{" "}
          {mean(monthly.f1).toFixed(3)}, but somebody has to label {monthly.asked.length} weeks of
          traffic.
        </p>
        <p>
          Two alarms try to save that work, using no labels until they go off. Watching the traffic
          for a shift barely helps ({mean(shifted.f1).toFixed(3)} with {shifted.asked.length}{" "}
          weeks labelled), because it goes off long after the score has dropped. Watching how sure
          the model is reaches {mean(unsure.f1).toFixed(3)} with {unsure.asked.length} weeks. Evenly
          spaced retraining gets {mean(spaced.f1).toFixed(3)} from the same number, so the alarm&apos;s
          advantage is small.
        </p>
        <LineChart
          x={drift.weeks}
          xLabel="Week of 2022"
          range={[0.6, 1]}
          markNote="Dots show retraining"
          series={[never, shifted, unsure, monthly].map((p, i) => ({
            name: p === never ? "Never retrained" : p.name,
            color: COLORS[i]!,
            values: p.f1,
            marks: p.promoted,
          }))}
        />
      </section>

      <section>
        <h2>What hiding would cost</h2>
        <p>
          An app can disguise itself by padding packets, delaying them or sending fakes. The first
          score is for a model that does not expect it, the second for one retrained on disguised
          traffic.
        </p>
        <div className="scroll">
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Disguise</th>
                <th>Unprepared model</th>
                <th>Retrained model</th>
                <th>Extra data</th>
                <th>Added delay per packet</th>
              </tr>
            </thead>
            <tbody>
              {evasion.map((e) => (
                <tr key={e.defence}>
                  <td>{e.defence}</td>
                  <td>{e.unprepared.toFixed(2)}</td>
                  <td>{e.retrained.toFixed(2)}</td>
                  <td>{pct(e.extra_bytes)}</td>
                  <td>{e.delay_ms} ms</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section>
        <h2>Attack detectors mostly find what they have seen</h2>
        <p>
          Tested on the corrected CIC-IDS2017 flows, with the alarm level set for one false alarm in
          a thousand on another day. Shuffling training and test data together makes nearly every
          attack look caught. Holding a whole family back tells a different story.
        </p>
        <div className="scroll">
          <table className={styles.table}>
            <thead>
              <tr>
                <th>Attack family</th>
                <th>Shuffled test</th>
                <th>Never seen in training</th>
                <th>False alarms on those days</th>
                <th>Trained on normal traffic only</th>
              </tr>
            </thead>
            <tbody>
              {unseen.map((a) => (
                <tr key={a.family}>
                  <td>{a.family}</td>
                  <td>{seen(a.family) ? pct(seen(a.family)!.found, 1) : "Too few"}</td>
                  <td>{pct(a.found, 1)}</td>
                  <td>{pct(a.false_alarms, 2)}</td>
                  <td>{lone(a.family) ? pct(lone(a.family)!.found, 1) : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </article>
  );
}
