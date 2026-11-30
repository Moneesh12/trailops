#!/usr/bin/env python3
"""Cross-platform task runner for TrailOps (standard library only).

Usage: python tasks.py <command> [args]
Commands: setup, up, down, migrate, seed, replay <file>, explain <file> [--json] [--verbose],
          coverage [--check], test [--integration|--moto|--all], test-web, e2e, postman, lint, scan,
          demo-local, package-lambda, screenshots, publish-rules
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
IS_WIN = os.name == "nt"
VENV = ROOT / ".venv"
VENV_PY = VENV / ("Scripts/python.exe" if IS_WIN else "bin/python")
NPM = "npm.cmd" if IS_WIN else "npm"
NPX = "npx.cmd" if IS_WIN else "npx"
NEWMAN_IMAGE = "postman/newman:6.1.3-alpine"  # official image, pinned tag
API_URL = "http://127.0.0.1:8000"


def run(cmd: list[str], cwd: Path = ROOT, env: dict[str, str] | None = None, check: bool = True) -> int:
    """Run a command, echoing it first. Returns the exit code."""
    print("+", " ".join(str(c) for c in cmd), flush=True)
    full_env = {**os.environ, **(env or {})}
    result = subprocess.run([str(c) for c in cmd], cwd=cwd, env=full_env, check=False)
    if check and result.returncode != 0:
        sys.exit(result.returncode)
    return result.returncode


def py() -> str:
    """Python interpreter to use: the venv if present, else the current one."""
    return str(VENV_PY) if VENV_PY.exists() else sys.executable


def load_env() -> dict[str, str]:
    """Read .env (KEY=VALUE lines) into a dict; empty if the file is missing."""
    env_file = ROOT / ".env"
    values: dict[str, str] = {}
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                key, _, val = line.partition("=")
                values[key.strip()] = val.strip()
    return values


def app_env() -> dict[str, str]:
    """Environment for host-side app commands (talks to Postgres on 127.0.0.1)."""
    return {"PYTHONPATH": str(ROOT), **load_env()}


def docker_compose(*args: str) -> int:
    return run(["docker", "compose", *args])


def wait_for_api(timeout: float = 120.0) -> None:
    """Block until /api/health answers ok."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{API_URL}/api/health", timeout=3) as resp:  # noqa: S310
                if resp.status == 200:
                    print("API is healthy")
                    return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(2)
    sys.exit("API did not become healthy in time (docker compose logs api)")


def wait_for_postgres(timeout: float = 90.0) -> None:
    """Block until the postgres container reports healthy."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        out = subprocess.run(
            ["docker", "compose", "ps", "postgres", "--format", "{{.Health}}"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        ).stdout.strip()
        if out == "healthy":
            return
        time.sleep(2)
    sys.exit("Postgres did not become healthy in time")


# ---------------------------------------------------------------- commands
def cmd_setup(_: argparse.Namespace) -> None:
    """Create .venv, install dependencies, create .env with random secrets, npm ci."""
    if not VENV_PY.exists():
        base = [sys.executable]
        if IS_WIN and shutil.which("py"):
            for ver in ("3.12", "3.11"):
                if subprocess.run(["py", f"-{ver}", "-V"], capture_output=True, check=False).returncode == 0:
                    base = ["py", f"-{ver}"]
                    break
        run([*base, "-m", "venv", str(VENV)])
    run([str(VENV_PY), "-m", "pip", "install", "-q", "--upgrade", "pip"])
    run([str(VENV_PY), "-m", "pip", "install", "-q", "-r", "requirements-dev.txt"])
    env_file = ROOT / ".env"
    if not env_file.exists():
        text = (ROOT / ".env.example").read_text(encoding="utf-8")
        out = []
        for line in text.splitlines():
            key, sep, val = line.partition("=")
            if sep and val.startswith("change-me"):
                line = f"{key}={secrets.token_urlsafe(24)}"
            out.append(line)
        env_file.write_text("\n".join(out) + "\n", encoding="utf-8")
        print("Created .env with random secrets (git-ignored)")
    if (WEB / "package-lock.json").exists():
        run([NPM, "ci"], cwd=WEB)
    else:
        run([NPM, "install"], cwd=WEB)


def cmd_up(_: argparse.Namespace) -> None:
    """Start postgres, run migrations + seed, then api, consumer, web."""
    if not (ROOT / ".env").exists():
        cmd_setup(argparse.Namespace())
    # Create the bind-mounted folders as the host user first; otherwise Docker (root) creates them on Linux
    # and the host-side replay cannot write into them.
    for sub in ("spool", "spool/rejected", "rules", "corpus", "anchors"):
        folder = ROOT / "var" / sub
        folder.mkdir(parents=True, exist_ok=True)
        folder.chmod(0o777)
    docker_compose("up", "-d", "--build", "postgres")
    wait_for_postgres()
    cmd_migrate(argparse.Namespace())
    cmd_seed(argparse.Namespace())
    docker_compose("up", "-d", "--build")
    wait_for_api()
    print("Console: http://127.0.0.1:5173  API: http://127.0.0.1:8000/api/health")


def cmd_down(_: argparse.Namespace) -> None:
    docker_compose("down")


def cmd_migrate(_: argparse.Namespace) -> None:
    run([py(), "-m", "app.db.migrate"], env=app_env())


def cmd_seed(_: argparse.Namespace) -> None:
    run([py(), "-m", "app.db.seed"], env=app_env())


def cmd_replay(args: argparse.Namespace) -> None:
    run([py(), "-m", "detector.replay", args.file], env=app_env())


def cmd_explain(args: argparse.Namespace) -> None:
    """Explain detector decisions for a CloudTrail file, event by event in arrival order."""
    extra = (["--json"] if args.json else []) + (["--verbose"] if args.verbose else [])
    run([py(), "-m", "detector.explain", args.file, *extra], env=app_env())


def cmd_publish_rules(_: argparse.Namespace) -> None:
    """Re-publish the approved ruleset to the rule store (use after a failed publish)."""
    run([py(), "-m", "app.publish_rules"], env=app_env())


def cmd_coverage(args: argparse.Namespace) -> None:
    """Generate (or with --check, verify) docs/detection-coverage.md from the rule YAML."""
    run([py(), "-m", "detector.coverage", *(["--check"] if args.check else [])], env=app_env())


def cmd_test(args: argparse.Namespace) -> None:
    cmd = [py(), "-m", "pytest"]
    if args.integration:
        cmd += ["tests/integration", "-m", "integration"]
    elif args.moto:
        cmd += ["tests/aws_moto"]
    elif args.all:
        cmd += ["tests", "--cov=detector", "--cov=app", "--cov-report=term-missing"]
    else:
        cmd += ["tests/unit"]
    if args.integration or args.all:
        docker_compose("up", "-d", "postgres")
        wait_for_postgres()
    run(cmd, env=app_env())


def cmd_test_web(_: argparse.Namespace) -> None:
    run([NPM, "test"], cwd=WEB)


def cmd_e2e(_: argparse.Namespace) -> None:
    """Playwright journey: start the stack, replay the attack fixture, drive the browser."""
    cmd_up(argparse.Namespace())
    run([py(), "-m", "detector.replay", "tests/fixtures/scenario_attack.json"], env=app_env())
    run([NPX, "playwright", "install", "chromium"], cwd=WEB)
    env = {**load_env(), "E2E_BASE_URL": "http://127.0.0.1:5173", "E2E_PYTHON": py()}
    run([NPM, "run", "e2e"], cwd=WEB, env=env)


SCREENSHOT_PROJECT = "trailops-shots"
SCREENSHOT_FIXTURES = [
    "tests/fixtures/scenario_attack.json",
    "tests/fixtures/scenario_c3_open_sg_then_instance.json",
    "tests/fixtures/single_r1_root_login.json",
]


def cmd_screenshots(_: argparse.Namespace) -> None:
    """Regenerate docs/screenshots/*.png on a throw-away stack; your local stack and its data are kept.

    Stops your stack, starts a separate compose project with its own empty database, replays fixtures,
    captures the screens with Playwright, deletes the throw-away project and starts your stack again.
    """
    docker_compose("stop")
    os.environ["COMPOSE_PROJECT_NAME"] = SCREENSHOT_PROJECT
    # The published ruleset lives in var/rules (shared with your stack): set it aside
    # so the demo uses the bundled rules.
    rules_dir, aside = ROOT / "var" / "rules", ROOT / "var" / "rules.screenshots-backup"
    if rules_dir.exists():
        rules_dir.rename(aside)
    try:
        cmd_up(argparse.Namespace())
        for fixture in SCREENSHOT_FIXTURES:
            run([py(), "-m", "detector.replay", fixture], env=app_env())
        (ROOT / "docs" / "screenshots").mkdir(parents=True, exist_ok=True)
        run([NPX, "playwright", "install", "chromium"], cwd=WEB)
        run(
            [NPX, "playwright", "test", "-c", "playwright.screenshots.config.ts"],
            cwd=WEB,
            env={**load_env(), "E2E_BASE_URL": "http://127.0.0.1:5173"},
        )
    finally:
        docker_compose("down", "-v")
        del os.environ["COMPOSE_PROJECT_NAME"]
        if rules_dir.exists():
            shutil.rmtree(rules_dir)  # the demo's own published rules
        if aside.exists():
            aside.rename(rules_dir)
        docker_compose("up", "-d")
        print("Your local stack was restarted with its data unchanged.")


def cmd_postman(_: argparse.Namespace) -> None:
    """Run the Postman collection with newman (Docker image) against a running stack."""
    cmd_up(argparse.Namespace())
    run([py(), "-m", "detector.replay", "tests/fixtures/scenario_attack.json"], env=app_env())
    env = load_env()
    env_doc = json.loads((ROOT / "postman/trailops.postman_environment.json").read_text(encoding="utf-8"))
    secrets_map = {
        "analyst_password": env["SEED_ANALYST1_PASSWORD"],
        "manager_password": env["SEED_MANAGER1_PASSWORD"],
    }
    for item in env_doc["values"]:
        if item["key"] in secrets_map:
            item["value"] = secrets_map[item["key"]]
    tmp_dir = ROOT / "var"
    tmp_dir.mkdir(exist_ok=True)
    tmp_env = tmp_dir / "postman_env.local.json"  # var/ is git-ignored
    tmp_env.write_text(json.dumps(env_doc), encoding="utf-8")
    # newman runs from its official Docker image (pinned tag), not npm: its npm tree fails `npm audit`.
    # Linux: host network. Docker Desktop (Windows/macOS): reach the host through host.docker.internal.
    base_url = "http://127.0.0.1:8000"
    network = ["--network", "host"]
    if sys.platform in ("win32", "darwin"):
        base_url = "http://host.docker.internal:8000"
        network = []
    try:
        run(
            [
                "docker",
                "run",
                "--rm",
                *network,
                "-v",
                f"{ROOT / 'postman'}:/etc/newman/postman:ro",
                "-v",
                f"{tmp_env}:/etc/newman/env.json:ro",
                NEWMAN_IMAGE,
                "run",
                "/etc/newman/postman/trailops.postman_collection.json",
                "-e",
                "/etc/newman/env.json",
                "--env-var",
                f"baseUrl={base_url}",
            ]
        )
    finally:
        tmp_env.unlink(missing_ok=True)


def cmd_verify_audit(_: argparse.Namespace) -> None:
    """Walk the audit hash chain and compare it with the anchors; exit code 1 if it was tampered with."""
    sys.exit(run([py(), "-m", "app.audit_integrity", "verify"], env=app_env(), check=False))


def cmd_anchor_audit(_: argparse.Namespace) -> None:
    """Copy the audit chain head outside the database now (the `anchor` service does this every 15 min)."""
    run([py(), "-m", "app.audit_integrity", "anchor"], env=app_env())


def cmd_tamper_demo(args: argparse.Namespace) -> None:
    """Local demo: tamper with one audit entry like a DB admin could (--rewrite: re-hash), or --restore."""
    action = "restore" if args.restore else "rewrite" if args.rewrite else "edit"
    extra = ["--seq", str(args.seq)] if args.seq else []
    run([py(), "-m", "app.tamper_demo", action, *extra], env=app_env())


def cmd_lint(_: argparse.Namespace) -> None:
    run([py(), "-m", "ruff", "check", "."])
    run([py(), "-m", "ruff", "format", "--check", "."])
    run([NPM, "run", "lint"], cwd=WEB)
    run([NPM, "run", "typecheck"], cwd=WEB)


def cmd_scan(_: argparse.Namespace) -> None:
    run([py(), "-m", "pip_audit", "-r", "requirements.txt"])
    run([NPM, "audit", "--audit-level=high"], cwd=WEB)


def cmd_demo_local(_: argparse.Namespace) -> None:
    """Bring the stack up, replay the attack scenario twice, show incidents via the API."""
    cmd_up(argparse.Namespace())
    env = {**app_env(), "API_URL": API_URL}
    rules = "C1,C2,R2,R4"
    print("\n== replay 1: attack scenario ==")
    run([py(), "-m", "detector.replay", "tests/fixtures/scenario_attack.json"], env=env)
    run([py(), "-m", "app.demo_check", "--expect-rules", rules], env=env)
    print("\n== replay 2: must add nothing ==")
    run([py(), "-m", "detector.replay", "tests/fixtures/scenario_attack.json"], env=env)
    run([py(), "-m", "app.demo_check", "--expect-rules", rules, "--settle", "6"], env=env)
    print("\nDemo OK. Open http://127.0.0.1:5173 and log in as analyst1 / manager1 (passwords in .env).")


def cmd_package_lambda(_: argparse.Namespace) -> None:
    run([py(), "-m", "detector.package_lambda"], env=app_env())


def main() -> None:
    parser = argparse.ArgumentParser(description="TrailOps task runner")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, fn in [
        ("setup", cmd_setup),
        ("postman", cmd_postman),
        ("publish-rules", cmd_publish_rules),
        ("screenshots", cmd_screenshots),
        ("up", cmd_up),
        ("down", cmd_down),
        ("migrate", cmd_migrate),
        ("seed", cmd_seed),
        ("test-web", cmd_test_web),
        ("e2e", cmd_e2e),
        ("lint", cmd_lint),
        ("scan", cmd_scan),
        ("demo-local", cmd_demo_local),
        ("package-lambda", cmd_package_lambda),
        ("verify-audit", cmd_verify_audit),
        ("anchor-audit", cmd_anchor_audit),
    ]:
        sub.add_parser(name).set_defaults(func=fn)
    p_replay = sub.add_parser("replay")
    p_replay.add_argument("file")
    p_replay.set_defaults(func=cmd_replay)
    p_explain = sub.add_parser("explain")
    p_explain.add_argument("file")
    p_explain.add_argument("--json", action="store_true")
    p_explain.add_argument("--verbose", action="store_true")
    p_explain.set_defaults(func=cmd_explain)
    p_coverage = sub.add_parser("coverage")
    p_coverage.add_argument("--check", action="store_true")
    p_coverage.set_defaults(func=cmd_coverage)
    p_tamper = sub.add_parser("tamper-demo")
    p_tamper.add_argument("--rewrite", action="store_true", help="also recompute every later hash")
    p_tamper.add_argument("--restore", action="store_true", help="undo the demo")
    p_tamper.add_argument("--seq", type=int, help="audit entry to change (default: latest change approval)")
    p_tamper.set_defaults(func=cmd_tamper_demo)
    p_test = sub.add_parser("test")
    p_test.add_argument("--integration", action="store_true")
    p_test.add_argument("--moto", action="store_true")
    p_test.add_argument("--all", action="store_true")
    p_test.set_defaults(func=cmd_test)
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
