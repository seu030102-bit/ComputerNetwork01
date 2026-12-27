#!/usr/bin/env bash
# 실제 정상 트래픽을 원래 속도로 실시간 경로에 흘려 본다 (부록 P). root 필요.
#
#   sudo bash eval/run_real_live.sh <주소를 바꾼 pcap> <이름> [초]
#
# 가상 랜선(veth rp0↔rp1)을 만들고, rp1에서 실험 때와 같은 실시간 캡처·규칙(capture/live.py),
# AI(model/live_infer.py), 이상 알림(model/anomaly.py live)을 돌린다. rp0으로 pcap을 원래 시간 간격대로 보낸다.
# 스위치와 SDN 컨트롤러는 거치지 않는다. 경보가 나면 차단됐을 것이므로 경보 수를 센다.
set -euo pipefail
cd "$(dirname "$0")/.."
PCAP=$1; NAME=$2; SECS=${3:-600}
export PYTHONPATH="$PWD"
AI_PYTHON=${AI_PYTHON:-.venv-model/bin/python}
RUN="data/runs/$(date +%Y%m%d-%H%M%S)-real_live_$NAME"
mkdir -p "$RUN"
ip link del rp0 2>/dev/null || true
ip link add rp0 type veth peer name rp1
for i in rp0 rp1; do sysctl -qw "net.ipv6.conf.$i.disable_ipv6=1"; ip link set "$i" up; done
START=$(date +%s.%N)
python3 capture/live.py --run-dir "$RUN" --iface rp1 --rules > "$RUN.live.log" 2>&1 &
LIVE=$!
"$AI_PYTHON" model/live_infer.py --run-dir "$RUN" --model model/rf_w15_ctx.joblib \
  --thresholds model/thresholds_w15.json --iface rp1 > "$RUN.ai.log" 2>&1 &
AI=$!
python3 model/anomaly.py live --run-dir "$RUN" --iface rp1 > "$RUN.anomaly.log" 2>&1 &
AN=$!
sleep 3
python3 eval/real_replay.py send "$PCAP" --iface rp0 --seconds "$SECS"
sleep 3
ip link del rp0                      # 캡처 포트가 사라지면 live.py·anomaly가 남은 창을 내보내고 끝난다
wait "$LIVE" || true
wait "$AN" || true
wait "$AI" || true
END=$(date +%s.%N)
python3 - "$RUN" "$START" "$END" "$NAME" <<'PY'
import json, sys
from pathlib import Path
from env.hosts import HOSTS, SWITCH
run, start, end, name = Path(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
meta = {"v": 1, "run_id": run.name, "scenario": f"real_live_{name}", "start_ts": start, "end_ts": end,
        "topology": f"single switch {SWITCH}, {len(HOSTS)} hosts (veth, 스위치·컨트롤러 없음)",
        "hosts": [{"name": h.name, "role": h.role, "mac": h.mac, "ip": h.ip, "sw": h.sw, "port": h.port} for h in HOSTS],
        "dhcp_servers": [h.mac for h in HOSTS if h.role == "dhcp_server"],
        "notes": f"attack=normal, real_replay_live={name}"}
(run / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
PY
python3 eval/real_replay.py summary "$RUN"
