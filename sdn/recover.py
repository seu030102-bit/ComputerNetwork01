"""잘못 차단된 PC 복구 (☆ 차단 해제, 14주차).

컨트롤러 inbox에 unblock 명령을 넣거나, offline으로 actions.jsonl에만 기록합니다.

사용법:
  # 라이브: 컨트롤러가 inbox를 읽는 중
  python3 sdn/recover.py --mac 00:00:00:00:00:04 --inbox data/sdn/inbox.jsonl

  # 오프라인 기록만
  python3 sdn/recover.py --mac 00:00:00:00:00:04 --offline --run-dir data/runs/<id>

  # 포트만 차단된 경우(mac_flood 등)
  python3 sdn/recover.py --port 4 --inbox data/sdn/inbox.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from common.records import write  # noqa: E402
from sdn.policy import make_unblock_action  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser(description="SDN 차단 해제 / 복구")
    p.add_argument("--mac", default=None, help="해제할 MAC")
    p.add_argument("--port", type=int, default=None, help="해제할 in_port")
    p.add_argument("--inbox", type=Path, default=None,
                   help="컨트롤러 inbox (cmd:unblock JSON 추가)")
    p.add_argument("--offline", action="store_true",
                   help="스위치 없이 action만 기록")
    p.add_argument("--run-dir", type=Path, default=None,
                   help="offline 시 actions.jsonl 위치")
    p.add_argument("--reason", default="admin unblock / recovery")
    args = p.parse_args()

    if not args.mac and args.port is None:
        print("--mac 또는 --port 가 필요합니다", file=sys.stderr)
        return 2

    mac = args.mac.lower() if args.mac else None
    cmd = {
        "cmd": "unblock",
        "ts": time.time(),
        "mac": mac,
        "port": args.port,
        "reason": args.reason,
    }

    if args.inbox is not None:
        args.inbox.parent.mkdir(parents=True, exist_ok=True)
        with open(args.inbox, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(cmd, ensure_ascii=False) + "\n")
            fh.flush()
        print(f"[recover] inbox에 unblock 명령 추가 → {args.inbox}")

    if args.offline:
        run_dir = args.run_dir or Path("data/sdn")
        run_dir.mkdir(parents=True, exist_ok=True)
        path = run_dir / "actions.jsonl"
        act = make_unblock_action(
            mac=mac, port=args.port, reason=args.reason + " [offline]",
            ok=True, install_ms=0.0)
        with open(path, "a", encoding="utf-8") as fh:
            write(fh, act)
        print(f"[recover] offline unblock → {path}")

    if args.inbox is None and not args.offline:
        print("--inbox 또는 --offline 중 하나를 지정하세요", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
