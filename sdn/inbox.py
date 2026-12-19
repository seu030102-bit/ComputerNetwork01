"""경보 inbox JSONL 읽기 (OS-Ken 불필요).

Python 파일 객체는 ``for line in fh`` 순회 중 ``fh.tell()`` 을 호출하면
``OSError: telling position disabled by next() call`` 이 난다.
반드시 ``readline()`` 으로 한 줄씩 읽고 tell 한다.
"""

from __future__ import annotations

import json
from pathlib import Path


def read_new_records(path: Path, offset: int) -> tuple[int, list[dict]]:
    """offset 이후의 완성된 JSONL 줄만 읽어 (새 offset, 기록 목록)을 반환.

    ``\\n`` 으로 끝나지 않는 마지막 줄(아직 쓰는 중)은 offset을 올리지 않고
    다음 호출에서 다시 읽는다.
    """
    path = Path(path)
    if not path.exists():
        return offset, []
    size = path.stat().st_size
    if size < offset:
        offset = 0
    if size <= offset:
        return offset, []

    out: list[dict] = []
    with open(path, encoding="utf-8") as fh:
        fh.seek(offset)
        while True:
            line = fh.readline()
            if not line or not line.endswith("\n"):
                break  # EOF 또는 부분 줄
            offset = fh.tell()
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return offset, out
