"""Compatibility entry point for the previous read-only disk audit."""
import argparse
import json
import os
from pathlib import Path

import audit

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--root", default=os.environ["SystemDrive"] + "\\")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    arg = argparse.Namespace(root=os.path.abspath(args.root), out=os.path.abspath(args.output),
                             years=2, match=[])
    try:
        import contextlib
        import sys
        with contextlib.redirect_stdout(sys.stderr):
            audit.audit(arg)
        print(json.dumps(json.loads((Path(arg.out) / "summary.json").read_text(encoding="utf-8")),
                         ensure_ascii=False))
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
