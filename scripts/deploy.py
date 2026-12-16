"""One-command SAM build and guided deployment helper."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    try:
        subprocess.run(["sam", "build", "--template-file", "infra/template.yaml"], cwd=ROOT, check=True)
        subprocess.run(["sam", "deploy", "--guided", "--template-file", ".aws-sam/build/template.yaml"], cwd=ROOT, check=True)
    except FileNotFoundError:
        print("AWS SAM CLI was not found. Install it, then rerun: python scripts/deploy.py", file=sys.stderr)
        return 127
    except subprocess.CalledProcessError as exc:
        return exc.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
