"""Used by ``tasks.py demo-local``: wait for incidents to appear via the API and print them."""

from __future__ import annotations

import argparse
import os
import sys
import time

import httpx

from app.config import get_settings


def fetch_incidents(base: str, username: str, password: str) -> list[dict]:
    """Log in and return all incidents (first 100) from the API."""
    with httpx.Client(base_url=base, timeout=10) as client:
        login = client.post("/api/auth/login", json={"username": username, "password": password})
        login.raise_for_status()
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        resp = client.get("/api/incidents", params={"page_size": 100}, headers=headers)
        resp.raise_for_status()
        return resp.json()["items"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--expect-rules", required=True, help="comma-separated rule ids that must each appear exactly once"
    )
    parser.add_argument("--settle", type=float, default=0.0, help="seconds to wait before the final count")
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args()
    base = os.environ.get("API_URL", "http://127.0.0.1:8000")
    settings = get_settings()
    wanted = sorted(args.expect_rules.split(","))
    deadline = time.time() + args.timeout
    items: list[dict] = []
    while time.time() < deadline:
        items = fetch_incidents(base, "analyst1", settings.seed_analyst1_password)
        if all(any(i["rule_id"] == r for i in items) for r in wanted):
            break
        time.sleep(2)
    if args.settle:
        time.sleep(args.settle)
        items = fetch_incidents(base, "analyst1", settings.seed_analyst1_password)
    for inc in sorted(items, key=lambda i: i["rule_id"]):
        print(f"  {inc['rule_id']:<3} {inc['severity']:<8} {inc['status']:<14} {inc['title']}")
    seen = sorted(i["rule_id"] for i in items if i["rule_id"] in wanted)
    if seen != wanted:
        print(f"FAIL: expected exactly one incident per rule {wanted}, found {seen}")
        return 1
    print(f"OK: {len(items)} incidents in total, each of {wanted} present exactly once")
    return 0


if __name__ == "__main__":
    sys.exit(main())
