# The model that ships

The best model is about 90 MB of decimal numbers, which cannot run in the kernel. It is used as a teacher.
A small forest of whole numbers learns to copy it, and that one ships.

## Why it was trained again

The first version learned 30 apps from TLS connections of 2022. On traffic from late 2026 nearly every
answer was wrong. Three causes were found:

- **Browsers open differently.** They now send a post-quantum key, which grows the first message from about
  517 to over 1,700 bytes and splits it over two packets. Every later packet then sat one place further
  along in the model's input.
- **QUIC was missing.** YouTube, Instagram and most Google services use it, and the training data had only
  TLS over TCP.
- **It answered for things that are not web traffic,** such as name lookups.

| Macro F1 on later recordings | First version, its 30 apps | Shipped now, 49 apps and 6 services | Teacher now |
|---|---|---|---|
| TLS, late 2022 | 0.73 | **0.80** | 0.88 |
| TLS, larger opening (simulated) | 0.05 | **0.77** | 0.85 |
| QUIC, May 2025 | 0.03 | **0.73** | 0.81 |
| QUIC, larger opening (simulated) | 0.01 | **0.68** | 0.77 |

"Late 2022" is weeks 47 to 52. The first version is scored only on the apps it knew, which favours it.

## Decisions

- **Two datasets.** TLS from weeks 18 to 43 of 2022, and QUIC from eight days between October 2024 and April
  2025. Tuning uses the days after those, and the test uses the days after that.
- **Simulate the larger opening.** No public dataset has today's TLS openings with app names, so `modern.py`
  adds the key sizes from the standard to old connections and cuts them into packets again. It also moves
  servers nearer or farther. These rows are always reported separately, because they are not recordings.
- **Count from the server's first answer.** Features now start there, and also describe whole turns of the
  conversation, so a longer greeting no longer shifts everything.
- **Teach "none of these".** Connections from hundreds of other sites form one class, "other". The first
  version could only guess at this from low confidence.
- **Name background services.** Google sign-in, ads and fonts are not apps, but almost every page opens
  connections to them. Naming them keeps them from being called an app.
- **Learn from the teacher's opinions, not the labels.** "70% Skype, 25% Teams" teaches more than "Skype".
- **Few deep trees.** The kernel limits the total number of steps. 24 trees of up to 28 levels fit.
- **Answer early when sure.** The model looks after 6, 10 and 16 packets, otherwise it waits for 30 packets
  or the end. It needs 15 on average, more than before because the opening alone now takes several.
- **Repair the confidence.** The raw vote share is off by 16 points on average. A table fitted on the
  validation days brings that to 1.3 points.
- **Name an app only when that is more likely right than wrong.** Otherwise the answer is "unknown".

| Forced to answer after | 6 packets | 10 | 16 | 30 |
|---|---|---|---|---|
| Macro F1, all four kinds | 0.56 | 0.71 | 0.77 | 0.79 |

## Where it is weak

- **Google apps look alike.** They share servers. YouTube scores 0.52 and Google Drive 0.50, but the company
  is right for 95% of connections on QUIC. The website then says "Something from Google".
- **X (Twitter) moved.** It scores 0.84 on 2022 data, but it runs on other servers today and the newer data
  has almost no X traffic. Expect it to be missed.
- **Real traffic scores lower than these tests.** They come from the same network as the training data. On real
  browsing from another country, expect many "unknown" answers and only some exact ones.

## Apps it has never seen

Ten apps and a fifth of the smaller QUIC sites were left out of training completely, not even used as
"other". The shipped model calls 82% of their connections unknown, up from 38% in the first version. The
price is that it also does so for 16% of connections it should know, up from 8%. When it does name an app
it knows, it is right 88% of the time.

## A training failure worth knowing about

The first teacher scored 0.88 after 50 rounds and 0.18 after 150. A likely
cause is a known weakness of boosting with many classes: a leaf holding almost no uncertainty gets an
enormous value, and the following trees chase it. The fix has two parts: every step is capped (`max_delta_step`), and training keeps the round that did best
on the validation weeks. 

## What it looks at

The teacher relies most on how many bytes each side sends per turn at the start, the client's first packets
after the server answers, and the wait for that first answer.

**That wait is mostly the distance to the server.** It is real information, but it was measured from one
network in the Czech Republic. Training on simulated distances reduces the problem and does not remove it
([test it on your own traffic](09-your-own-traffic.md)).

## Questions to expect

- *Why a random forest as the copy?* Its answer is a plain average of votes, so it needs only comparisons and
  additions. That suits the kernel.
- *Why macro F1?* Every app counts equally.
- *Why not read the site name?* The website shows it as a check. The project is about what leaks without it.
- *Could it be more accurate?* Yes. The teacher shows that 0.86 over all four kinds is possible, and recorded
  TLS traffic from today would help most.

Run it with `make data`, then `cd ml && uv run wiretell-ml final`, then `make web`.
