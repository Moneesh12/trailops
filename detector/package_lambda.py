"""``python tasks.py package-lambda``: build ``var/dist/trailops-detector.zip`` for AWS Lambda (python3.12).

The zip holds the ``detector`` package (without the local-only replay module), the YAML rules and PyYAML
(the Lambda runtime has boto3 but not PyYAML). Dependencies are fetched as Linux wheels from PyPI; this
does not talk to AWS.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYYAML = "PyYAML==6.0.4"
EXCLUDE = {"replay.py"}


def build_zip(out: Path, skip_deps: bool = False) -> Path:
    """Create the deployment zip and return its path."""
    build = out.parent / "lambda_build"
    if build.exists():
        shutil.rmtree(build)
    build.mkdir(parents=True)
    if not skip_deps:
        subprocess.run(  # noqa: S603
            [
                sys.executable, "-m", "pip", "install", "--quiet", "--target", str(build),
                "--platform", "manylinux2014_x86_64", "--python-version", "3.12",
                "--implementation", "cp", "--only-binary=:all:", PYYAML,
            ],
            check=True,
        )  # fmt: skip
    out.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(build.rglob("*")):
            if path.is_file() and "__pycache__" not in path.parts:
                zf.write(path, path.relative_to(build).as_posix())
        for path in sorted((ROOT / "detector").rglob("*")):
            rel = path.relative_to(ROOT)
            if not path.is_file() or "__pycache__" in rel.parts or path.suffix == ".pyc":
                continue
            if path.name in EXCLUDE:
                continue
            zf.write(path, rel.as_posix())
    shutil.rmtree(build, ignore_errors=True)
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "var" / "dist" / "trailops-detector.zip"))
    parser.add_argument("--skip-deps", action="store_true", help="do not download PyYAML (for tests)")
    args = parser.parse_args()
    out = build_zip(Path(args.out), skip_deps=args.skip_deps)
    print(f"built {out} ({out.stat().st_size // 1024} KiB); handler: detector.lambda_handler.handler")


if __name__ == "__main__":
    main()
