#!/usr/bin/env python3
"""Package dated Mininet PCAPs as a separate evidence appendix."""

from __future__ import annotations

import argparse
from datetime import date
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path,
                   default=ROOT.parent / f"{ROOT.name}_pcap_evidence.zip")
    p.add_argument("--pattern", default="20261221-*",
                   help="run folder glob under data/runs (default: 20261221-*)")
    args = p.parse_args()
    runs = sorted((ROOT / "data" / "runs").glob(args.pattern))
    pcaps = [d / "capture.pcap" for d in runs if (d / "capture.pcap").is_file()]
    out = args.out.resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    readme = (
        "# PCAP evidence appendix\n\n"
        f"Created: {date.today().isoformat()}\n\n"
        f"Contains {len(pcaps)} capture.pcap files from dated Mininet run folders. "
        "Run labels and JSON evidence are in the source submission ZIP under data/runs/.\n"
        "These captures are provided for packet-level review and may contain only the "
        "simulated lab traffic described by each run's meta.json. Review before redistribution.\n"
    )
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        zf.writestr(f"{ROOT.name}_pcap_evidence/README.md", readme)
        for path in pcaps:
            rel = path.relative_to(ROOT)
            zf.write(path, Path(f"{ROOT.name}_pcap_evidence") / rel)
    print(f"Created {out}")
    print(f"PCAP files: {len(pcaps)}")
    print(f"Uncompressed bytes: {sum(p.stat().st_size for p in pcaps)}")


if __name__ == "__main__":
    main()
