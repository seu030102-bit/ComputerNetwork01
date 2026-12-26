#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
REPEAT=5
MINUTES=10
DRY=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --repeat) REPEAT="${2:?--repeat needs a count}"; shift 2 ;;
    --minutes) MINUTES="${2:?--minutes needs a duration}"; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    *) echo "usage: $0 [--repeat N] [--minutes N] [--dry-run]" >&2; exit 2 ;;
  esac
done
[[ "$REPEAT" =~ ^[1-9][0-9]*$ && "$MINUTES" =~ ^[1-9][0-9]*$ ]] || {
  echo "--repeat and --minutes must be positive integers" >&2; exit 2;
}

BATCH="$(date +%Y%m%d-%H%M%S)"
OUTDIR="data/normal_baseline/$BATCH"
RUNS=()
echo "normal baseline batch=$BATCH repeat=$REPEAT minutes_each=$MINUTES total_minutes=$((REPEAT * MINUTES))"
if [ "$DRY" -eq 1 ]; then
  echo "would run: sudo python3 capture/collect.py --scenarios --normal-min $MINUTES --normal-chunk-min $MINUTES --outdir $OUTDIR"
  exit 0
fi

COLLECT=(python3 capture/collect.py)
if [ "$(id -u)" -ne 0 ]; then COLLECT=(sudo "${COLLECT[@]}"); fi
for ((i=1; i<=REPEAT; i++)); do
  echo "[baseline] $i/$REPEAT: normal traffic for ${MINUTES}m, no attack"
  "${COLLECT[@]}" --scenarios --normal-min "$MINUTES" \
    --normal-chunk-min "$MINUTES" --outdir "$OUTDIR"
  RUN_DIR="$(python3 - "$OUTDIR" <<'PY'
from pathlib import Path
import sys
runs = sorted(Path(sys.argv[1]).glob("*-normal"))
if not runs:
    raise SystemExit("normal run directory was not created")
print(runs[-1].as_posix())
PY
)"
  python3 common/records.py check "$RUN_DIR"
  python3 rules/detect.py "$RUN_DIR"
  RUNS+=("$RUN_DIR")
done

python3 - "$BATCH" "$MINUTES" "${RUNS[@]}" <<'PY'
from pathlib import Path
import sys

batch, minutes, *names = sys.argv[1:]
runs = []
for name in names:
    run_dir = Path(name)
    path = run_dir / "alerts_rule.jsonl"
    alerts = [line for line in path.read_text(encoding="utf-8").splitlines()
              if line.strip()] if path.exists() else []
    runs.append((run_dir, len(alerts)))
fp_runs = sum(count > 0 for _, count in runs)
total_alerts = sum(count for _, count in runs)
status = "통과" if total_alerts == 0 else "오탐 경보 확인 필요"
report_dir = Path("data/demo_logs")
report_dir.mkdir(parents=True, exist_ok=True)
report = report_dir / f"normal-baseline-{batch}.md"
lines = ["# 정상 트래픽 반복 대조 실험", "",
         f"- 설정: Mininet 정상 트래픽만 {len(runs)}회 × {minutes}분 (공격 프로세스 없음)",
         f"- 총 정상 관찰 시간: {len(runs) * int(minutes)}분", "- 결과:"]
for i, (run_dir, count) in enumerate(runs, 1):
    lines.append(f"  - {i}. `{run_dir.as_posix()}` — 규칙 경보 {count}개")
lines += [f"- 오탐 발생 실행: {fp_runs}/{len(runs)}",
          f"- 전체 규칙 경보: {total_alerts}", f"- 판정: {status}", ""]
report.write_text("\n".join(lines), encoding="utf-8")
print(f"normal baseline: runs={len(runs)} alerts={total_alerts} report={report}")
if total_alerts:
    raise SystemExit(1)
PY
