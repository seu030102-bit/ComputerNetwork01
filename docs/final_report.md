# AI-Based LAN Security Platform: Final Report

> Historical English version, dated 2026-12-09. For the current consolidated results, scope, and LLM status, use [`final_report_ko.md`](final_report_ko.md).

**Course**: Computer Networks, Korea University Sejong  
**Team**: Five Guys  
**Date**: 2026-12-09

---

## 1. Introduction

Modern Ethernet LANs rely on protocols—ARP, DHCP, and TCP/IP—that contain no built-in
authentication. An attacker on the same broadcast domain can silently intercept traffic
(ARP spoofing), exhaust address pools (DHCP starvation), or flood switch forwarding
tables (MAC flooding), without authentication ever failing. These attacks are well-known
yet remain unmitigated on typical campus or home networks.

This project builds an end-to-end platform that (1) captures and parses raw traffic in
real time, (2) detects six attack classes with both rule-based and ML-based detectors,
(3) blocks confirmed attackers via an SDN OpenFlow controller, and (4) presents live
alerts on a web dashboard. A key research question is how much an AI detector improves
coverage over hand-written rules, especially against *evasion variants* (slow-rate and
mixed-traffic attacks) that stay below rule thresholds.

<!-- source: docs/w13_collect.md, capture/README.md, docs/data-format.md -->

---

## 2. System Design

```
┌──────────┐  raw packets   ┌──────────────┐  feat_host  ┌──────────┐
│  Mininet │ ─────────────▶ │ capture/     │ ──────────▶ │ rules/   │ alerts_rule.jsonl
│ topology │  (veth sniffer)│ live.py      │             │ detect.py│
└──────────┘                │ fastparse.py │             └──────────┘
                            │ extract.py   │  feat_host  ┌──────────┐
                            └──────────────┘ ──────────▶ │ model/   │ alerts_ai.jsonl
                                                          │ live_infer│
                                                          └──────────┘
                                                               │
                                            ┌──────────────────▼──────────────┐
                                            │ eval/hybrid.py                   │
                                            │ alerts_hybrid.jsonl (OR / AND)   │
                                            └──────────────────┬───────────────┘
                                                               │
                              ┌────────────────────────────────▼────────┐
                              │  sdn/l2_switch.py (OS-Ken + OpenFlow 1.3)│
                              │  pre_drop / block / unblock              │
                              └────────────────────────────────┬─────────┘
                                                               │ actions.jsonl
                              ┌────────────────────────────────▼────────┐
                              │  dashboard/app.py (Streamlit)            │
                              │  dashboard/notify.py (Discord webhook)   │
                              └──────────────────────────────────────────┘
```

Each layer writes self-describing JSON records (data-format v2.4); the evaluation
scripts re-use the same records for offline comparison.

<!-- source: README files in each module; docs/data-format.md -->

---

## 3. Implementation

### 3.1 Capture and Feature Extraction (P2)

`capture/live.py` opens a raw socket on the Mininet switch interface and dispatches
packets to `fastparse.py`, a pure-stdlib parser that runs at **73,259 pps** offline
(×14 vs. scapy). Features are aggregated into 1-second and 5-second windows
(`feat_host`, `feat_seg`) and written to `features_*.jsonl`. Feature recording latency
is **310–370 ms median** (includes the mandatory 0.3-second window-end wait).

`capture/clip.py` and `capture/live.py --clip` save alert-associated pcap snippets
(5 s before/after each alert) for offline analysis.

<!-- source: capture/README.md, PR #15 -->

### 3.2 Rule-Based Detector (P4)

`rules/detect.py` applies seven threshold rules (R1–R7) covering ARP conflicts (R1),
unsolicited ARP replies (R2), new-MAC burst (R3), DHCP rogue offer (R4), DHCP
discover/chaddr flood (R5), port scan breadth (R6), and SYN rate (R7). Each rule fires
within 1–2 seconds of attack onset. Rules reliably detect standard variants but miss
*slow* variants that stay below their thresholds.

<!-- source: capture/FEATURES.md, docs/w13_collect.md -->

### 3.3 AI Detector (P3)

`model/train.py` trains a Random Forest classifier (200 trees, `class_weight="balanced"`)
on `feat_host` features from w11 (21 runs). `model/infer.py` runs inference at
**8.9 ms per judgment** (median, real-time Mininet). The model generalises to slow
variants (mac_flood_slow, dhcp_starve_slow) that rules miss entirely.

TreeSHAP via `evidence.top_features` explains each alert's dominant features.

The final system (week 14, PR #23) uses a second model, `rf_w14_seen`, trained on the w13
lab runs **including the evasion scenarios** (71 training / 30 validation / 45 evaluation
runs, scikit-learn 1.7.2). One alert threshold per attack type is chosen on the validation
runs only (all six are 0.95 in `model/thresholds.json`). Training uses lab traffic only;
the public Kitsune capture serves as an external check. `model/live_infer.py` applies the
model to the live feature stream during an experiment, and `run_demo.sh --ai` sends its
alerts to the SDN controller through the same inbox as the rule alerts.
`model/build_demo_model.sh` rebuilds the model and checks the thresholds against the
repository. Use the pinned environment in `model/README.md` when the system scikit-learn
does not match the required 1.7.2 release.

<!-- source: model/README.md, PR #18 (merged) -->

### 3.4 Hybrid Detector (P5)

`eval/hybrid.py` merges rule and AI alert streams using OR mode (either fires) or AND
mode (both fire within 5 s). OR mode maximises recall; AND mode eliminates false
positives at the cost of losing slow-variant coverage (see § 5).

The **final decision criterion** (week 14, PR #23) is OR mode with a per-attack AI
threshold: an alert fires when the rule detector fires, or when the AI score for the
predicted attack type reaches that type's tuned threshold (§ 5.7).

<!-- source: eval/hybrid.py, eval/results/w14/NOTES.md, PR #21 -->

### 3.5 SDN Controller (P4)

`sdn/l2_switch.py` (OS-Ken, OpenFlow 1.3) installs flow rules in response to
`alerts_*.jsonl` records. The controller builds an IP-MAC-port binding table from
DHCP ACKs (`sdn/binding.py`) and installs `pre_drop` rules that drop ARP packets
inconsistent with the binding table. A `block` action is confirmed once the drop flow
is installed. `sdn/policy.py` skips blocking when the attacker MAC is unknown
(affects mac_flood / dhcp_starve where fake MACs are used).

<!-- source: PR #13 (merged), PR #19 (merged) -->

### 3.6 Dashboard and Notifications (P5)

`dashboard/app.py` (Streamlit) auto-refreshes every 5–30 seconds (file-size polling),
shows live/historical runs, alert tables, and SDN action logs.

`dashboard/notify.py` posts to a Discord webhook. Alerts with the same (attack,
attacker) within a configurable window (default 30 s) are **grouped into a single
message**. Alerts where `evidence.already_blocked = True` are suppressed.

<!-- source: dashboard/app.py, dashboard/notify.py, PR #15 -->

### 3.7 LLM Analyst (P1 analyst PR #20, P5 client/panel/cost PR #25, P2 context PR #28)

`llm/analyst.py` sends one alert at a time to the Claude API (model controlled by
`LLM_MODEL`, default `claude-haiku-5-5`) and returns a Korean explanation,
evidence points, confidence level, and response recommendation. The layer is
**advisory only**: `mode = "approval"` is fixed and the module has no connection
to the SDN controller.

If the API key is absent, the call times out, the response fails JSON validation,
or the response contains MAC/IP addresses not present in the input, that alert
falls back to a rule-based template (`source: "template"`). If every call in a run
fails, the result file is **not overwritten** and the script exits with code 3.

Safeguards: daily call cap (`LLM_MAX_CALLS`, default 50, counted from today's
entries in the call log, so it holds across restarts), per-call timeout, up to
2 retries (1 s, 2 s) on timeout, 429 and 5xx only; authentication and request
errors are not retried; Ctrl+C is not caught. Call metadata is written to
`data/llm_logs/calls.jsonl`; prompts, responses and keys are not logged.
Infrastructure hosts (gateway, DHCP server) are shielded: if the identified attacker
MAC matches an infra host, the recommendation is overwritten with "do not block,
verify false positive".

Optionally (`llm/analyst.py --context`), `capture/llm_context.py` (P2, PR #28) adds a
context slice to the input: the feature series around the evidence window, a baseline
(median of earlier windows), LAN-wide totals, nearby alerts and any existing block. The
input is capped at 1,500 characters (about 500 tokens) and only the attacker's MAC/IP are
sent as they are; other hosts are replaced by roles (`gateway`, `client-N`, `other-N`).
The format is in `docs/llm-format.md` § 5.

The dashboard LLM panel (`dashboard/app.py`) loads a cached result from
`llm_analysis.jsonl` on render; the API is called only when the user clicks
"설명 생성" and the result is saved back to the cache. Discord alerts include up
to two sentences of the saved LLM summary (🤖 prefix) appended after the alert
description (`dashboard/notify.py:format_alert`).

Cost and latency figures require a live API key; run `bash llm/run.sh` and check
`eval/results/w14/llm_demo.md` for results once collected.

<!-- source: llm/client.py, llm/analyst.py -->

---

## 4. Experiments

### 4.1 Datasets

See `docs/final_results.md` Table A for full numbers.

- **w11** (training): 21 runs (6 attacks + normal), collected 2026-11-21.
- **w13** (evaluation): 146 runs, 14 attack scenarios (10 runs each) + 6 normal runs
  (60.3 min total), collected 2026-12-01. Includes 8 *slow* or *mixed-traffic* variants
  absent from the training set.

Label correctness verified with `capture/verify.py`: 0 failures in both datasets
(31 warnings in w13, non-critical).

<!-- source: datasets/w11_verify.md, datasets/w13_verify.md, docs/w13_collect.md -->

### 4.2 Evaluation Criteria

Following `docs/data-format.md` §4:

- **True Positive (TP)**: alert whose `attack` matches a label and `ts` falls within
  `[label.start_ts, label.end_ts + GRACE]` (GRACE = 5 s). Attacker MAC must match or
  be unspecified.
- **False Positive (FP)**: any other alert (wrong attack type, outside attack window,
  or wrong attacker MAC).
- **Detection rate**: runs with ≥ 1 TP / total runs per scenario.
- **Detection time**: first TP alert `ts` − `label.start_ts`.
- **Response time**: first `block` action `ts` − `label.start_ts`.

Implemented in `eval/evaluate.py:classify_alert()` and `eval/response_time.py`.

---

## 5. Results

### 5.1 Scenario-Level Detection (w13, Rule vs. AI vs. Hybrid OR)

See `docs/final_results.md` Table B for the full table.
Key findings:

- **Standard attacks** (arp_spoof, dhcp_rogue, dhcp_starve, syn_flood, port_scan,
  mac_flood): all three detectors achieve 10/10 on the standard variant.
- **Slow evasion** (dhcp_starve_slow, mac_flood_slow): rule 0/10, AI **10/10**,
  hybrid **10/10**. The hybrid (OR) absorbs AI coverage.
- **Undetected** (mixed_attack, port_scan_slow): all detectors 0/10. See § 6.

![Detection Rate Chart](../eval/results/w14/detect_rate.png)
<!-- source: eval/results/w14/detect_rate.png, PR #21 -->

### 5.2 Evasion Coverage Summary (40 runs across 4 evasion scenarios)

| Detector | Detection (40 runs) |
|---|---|
| rule | 0 / 40 |
| AI | **20 / 40** |
| hybrid (OR) | **20 / 40** |

P3 fair comparison on 98 attack runs held out from training (rule alone vs AI alone,
PR #18, merged): rule **58/98**, AI **74/98**.

<!-- source: eval/results/w14/NOTES.md, PR #18 (merged), PR #21 -->

### 5.3 False Positives

Normal region FP = 0 for all three detectors across 60.3 minutes of normal traffic.

Non-zero FP in Table B are **in-window misclassifications** (correct attack window,
wrong attack type): dhcp_starve AI → `dhcp_rogue` label mismatch (5 / 36 FP);
port_scan AI → `syn_flood` label mismatch (6 FP).

<!-- source: eval/results/w14/NOTES.md, eval/evaluate.py:classify_alert() -->

### 5.4 OR vs. AND Hybrid

| Mode | Total alerts (146 runs) | Key trade-off |
|---|---|---|
| OR | 622 | Keeps slow-variant coverage |
| AND | 338 | Zero FP, but loses dhcp_starve_slow & mac_flood_slow (10/10 → 0/10) |

AND requires both rule and AI to fire within 5 s; since rule is blind to slow variants,
AND cannot confirm AI-only alerts.

<!-- source: eval/results/w14/NOTES.md -->

### 5.5 Detection and Response Times

Detection time medians from w13 (10 runs/scenario):

| Scenario | rule (s) | AI (s) | hybrid (s) |
|---|---|---|---|
| arp_spoof | 1.19 | 1.19 | 1.19 |
| dhcp_rogue | 1.12 | 1.12 | 1.12 |
| mac_flood | 1.25 | 1.19 | 1.19 |
| mac_flood_slow | — | **1.17** | 1.17 |
| syn_flood | 1.35 | 1.19 | 1.19 |
| syn_flood_slow | 7.98 | **3.43** | 3.43 |
| port_scan | 0.41 | 1.19 | 0.41 |

Response times (w14 real-time experiment, rule detector, 5 runs each,
`run_demo.sh --live --controller=remote`, OS-Ken PR #19):

| Attack | Response time (s) avg [min–max] | Det→block (s) avg | Notes |
|---|---|---|---|
| arp_spoof | 1.65 [1.53–1.82] | 0.10 | |
| dhcp_rogue | 1.69 [1.55–1.83] | 0.11 | |
| port_scan | 0.98 [0.73–1.59] | 0.03 | |
| syn_flood | 4.66 [3.61–5.64] | 0.10 | |
| mac_flood | 1.98 [1.74–2.65] | 0.06 | port-level (`sdn/portwatch.py`) |
| dhcp_starve | 1.84 [1.62–1.99] | 0.12 | port-level (`sdn/portwatch.py`) |

All six attacks: 5/5 blocks. Detection → block gap ≤ 0.12 s across all attacks.

<!-- source: eval/results/w14/response_time.md -->

### 5.6 Throughput

| Metric | Value |
|---|---|
| Offline parsing throughput | 73,259 pps (×14 vs. scapy) |
| Real-time loss-free limit | 20,000 pps (veth, tcpreplay) |
| Lab network peak | 4,184 pps |
| Safety margin | 5–10× |
| Feature recording latency (median) | 310–370 ms |
| AI inference per judgment (median) | 8.9 ms |

<!-- source: capture/README.md (PR #15), model/README.md, PR #18 (merged) -->

### 5.7 Final Decision Criterion (Week 14, PR #23)

Thresholds are chosen on validation runs; all numbers below are on the 45 held-out
evaluation runs (42 attack runs, 24 of them evasion variants). False alarms are counted
over the whole run, with the normal-region count in parentheses.

| Model / criterion | Detected | Evasion variants | False alarms (normal) |
|---|---|---|---|
| rule only | 30 / 42 | 12 / 24 | 0 (0) |
| `rf_w14_seen`, AI only, threshold 0.5 | 42 / 42 | 24 / 24 | 31 (16) |
| **`rf_w14_seen`, rule OR AI (tuned) = final criterion** | **42 / 42** | **24 / 24** | **0 (0)** |
| `w14_unseen` (no evasion scenarios in training), rule OR AI (tuned) | 36 / 42 | 18 / 24 | 10 (0) |

The tuned thresholds remove the 31 false alarms of the default 0.5 without losing a
detection, but only for the model that saw the evasion scenarios in training. Without
them (`w14_unseen`), the six missed attack runs are port_scan_slow and mixed_attack
(0 / 3 each).

<!-- source: model/results/w14_seen.md, model/results/w14_unseen.md, PR #23 -->

---

## 6. Discussion

### Where Rules Suffice

For the six standard attack classes (arp_spoof, dhcp_rogue, dhcp_starve, syn_flood,
port_scan, mac_flood), rules achieve 10/10 detection with 0 FP and 1–1.5 s detection
latency. Rules fire immediately from per-host feature windows without model loading or
threshold tuning. For resource-constrained deployments, rules alone may be sufficient.

### Where AI Is Necessary

Two slow evasion variants (mac_flood_slow, dhcp_starve_slow) produce 0 rule alerts
across all 10 runs; the RF model detects both at 10/10 with similar detection latency
(1.17–1.22 s), because it identifies the statistical fingerprint of MAC flooding even
at low rate. The hybrid OR detector inherits this coverage automatically.

The same scene runs live: `run_demo.sh dhcp_starve_slow --ai --controller=remote` starts
`model/live_infer.py` next to the capture. The rule detector raises no alert, the AI raises
alerts during the experiment, and the SDN controller installs a port-level block. The
detection is fast, but the block follows only after `sdn/portwatch.py` has seen at least
10 forged MACs on the port (`MIN_UNKNOWN_MACS`), so a slow attack is blocked later than it
is detected.

On the team WSL2 VM, `sudo python3 env/rehearsal.py --set ai --repeat 3` on 2026-12-21
raised no rule alert in any of the three runs and raised AI alerts in all three.
The port block succeeded in 1 of 3 runs (detect 2.71 s, block 23.00 s). The two failed
runs detected the attack but the controller skipped the port block because
`sdn/portwatch.py` did not see 10 forged MACs inside its 10 s lookback
(`eval/results/w15/rehearsal_ai.md`, `eval/results/w15/live_wsl.md`).
A sandbox emulation on a different datapath had blocked 4 of 4 runs
(`eval/results/w15/ai_scene_sandbox.md`); the team VM numbers above replace those
sandbox figures for the live AI scene.

### Pre-emptive Blocking

PR #13 (P4, merged) builds an IP-MAC-port binding table from DHCP ACKs
(`sdn/binding.py`) and installs `pre_drop` OpenFlow rules that silently drop ARP
packets inconsistent with the binding table—before any post-hoc block decision.
PR #19 (P1, merged) separately exempts the gateway and DHCP server from post-hoc
blocking to prevent legitimate infrastructure hosts from being blocked.

### Limitations

1. **mac_flood / dhcp_starve blocked by ingress port (port-level, may block other hosts
   on the same port)**: `sdn/portwatch.py` resolves the switch port from `packet_in`
   ingress port. 10/10 blocks in lab (one host per switch port in the lab; hosts sharing
   a port would also be blocked). Source: `eval/results/w14/response_time.md`.

2. **mixed_attack and port_scan_slow**: both detectors achieve 0/10 with rf_w11, and
   `w14_unseen` still misses them (0/3 each). `rf_w14_seen` detects both 3/3 on held-out
   runs, but it was trained on these scenarios, and a live `--ai` confirmation is pending.
   For port_scan_slow, traces start ~30 s after the label start
   (`datasets/w13_verify.md`). mixed_attack is a slow scan hidden in background
   traffic; features barely separate it from normal (`model/README.md`, PR #18).

3. **Single topology, single attacker**: all 146 w13 runs use six hosts (h1–h4, gw,
   dhcp) on one switch s1, with h4 as attacker. Results cannot be directly generalised
   to larger or differently structured networks.

4. **Small training set, unseen evasion types**: rf_w11 was trained on 21 runs
   (6 attacks + normal); the 8 slow/mixed variants in w13 were unseen at training time.
   The final `rf_w14_seen` is trained on 71 w13 runs including the evasion variants, which
   gives 24/24 on held-out evasion runs, but generalisation to evasion types absent from
   training is not shown: without them the final criterion detects 18/24 (§ 5.7).

---

## 7. Conclusion

We built a complete pipeline—traffic capture, rule detection, RF-based AI detection,
hybrid merging, SDN blocking, and dashboard—on a Mininet LAN testbed covering 14
attack scenarios (146 evaluation runs). In the P3 fair comparison on 98 attack runs
held out from training, rule alone achieves 58/98 and AI alone 74/98 (PR #18,
merged). In the P5 evasion-focused comparison (40 runs across 4 evasion scenarios),
rule detects 0/40, rising to 20/40 with hybrid OR
(`eval/results/w14/NOTES.md`). With the final decision criterion of week 14 (rule OR AI with per-attack thresholds),
the held-out evaluation detects 42/42 attack runs (24/24 evasion variants) with no false
alarms, provided the model saw the evasion scenarios in training; without them it detects
36/42 (§ 5.7). Zero false positives on normal traffic are maintained
across all three detectors. Detection latency is consistently under 2 seconds for
standard attacks in offline replay (w13, 10 runs/scenario); in real-time experiments
(w14), syn_flood averages 4.56 s detection time (rule detector, 5 runs). The capture
pipeline handles 5–10× the lab network load.

Open problems—host-level (instead of port-level) blocking for fake-MAC attacks and
mixed-traffic fingerprinting—remain as future work.

---

## Contributions

| Member | Role | Key Work |
|---|---|---|
| P1 (Hyunsung Jo) | Project lead | Mininet topology, rehearsal scripts, 13-week data collection (146 runs), demo; live response-time measurement (w14, 5 runs × 6 attacks), fake-MAC port blocking (`sdn/portwatch.py`), LLM analyst (PR #20); AI demo scene (`run_demo.sh --ai`, `rehearsal.py --set ai`) |
| P2 (Wook Kim) | Capture | fastparse.py (×14 speedup), feature extraction, label verification, pcap clips, LLM context slice (`capture/llm_context.py`, PR #28) |
| P3 (Daehwan Choi) | Model | Random Forest training, live inference (8.9 ms), SHAP explanation, evasion comparison |
| P4 (Jeonghun Song) | SDN | rule detector (R1–R7, PR #4), OS-Ken controller, pre_drop, block/unblock, binding table |
| P5 (Sangeon Park) | Eval & Dashboard | eval/ suite, hybrid detector, Streamlit dashboard, Discord notify, showcase HTML; w15 response-time summary from P1's w14 measurements; LLM client, dashboard LLM panel, Discord LLM summary, cost/latency tool (PR #25) |

---

## Reproducibility

```bash
# 1. Extract datasets
tar xzf datasets/w11_lab.tar.gz     # → data/runs/   (21 runs)
tar xzf datasets/w13_lab.tar.gz     # → data/w13_runs/ (146 runs)

# 2. Train AI model (w11 only, kitsune excluded)
python3 model/train.py --all --exclude-run kitsune --tag w11

# 3. Run AI inference on w13
for d in data/w13_runs/*/; do
  python3 model/infer.py "$d" --model model/rf_w11.joblib
done

# 4. Build hybrid alerts (OR mode)
for d in data/w13_runs/*/; do
  python3 eval/hybrid.py "$d" --mode or
done

# 5. Generate evaluation reports
python3 eval/report.py data/w13_runs/*/ --week w14 --group scenario --out eval/results/w14
python3 eval/response_time.py data/w13_runs/*/ --out eval/results/w15

# 6. Run all tests
python3 -m unittest discover -s tests

# 7. Final model and the AI demo scene (weeks 14-15)
python3 -m venv .venv-model
.venv-model/bin/python -m pip install -r model/requirements-demo.txt
PYTHON=.venv-model/bin/python bash model/build_demo_model.sh  # → model/rf_w14_seen.joblib
sudo ./run_demo.sh dhcp_starve_slow --ai --controller=remote
sudo python3 env/rehearsal.py --set ai --repeat 3
```

Required packages: see `requirements.txt` (scikit-learn is pinned to 1.7.2; Mininet, Open vSwitch
and OS-Ken come from apt).  
Optional: `shap` (SHAP evidence in AI alerts), `anthropic` (real LLM calls)
