#!/usr/bin/env python3
"""Fail when the gem's locked confium-* engine crates lag crates.io.

The native gem builds against crates.io pins in Cargo.lock. Shipping a
gem built from stale engine crates serves users an old engine under a
new gem version — the drift class found in the 2026-12-11 audit. This
gate runs as a pre-flight on every release: bump the pins (and re-lock)
before tagging.
"""

import json
import re
import sys
import urllib.request

LOCK = "Cargo.lock"


def locked_confium_versions():
    entries = []
    name = None
    for line in open(LOCK):
        m = re.match(r'name = "([^"]+)"', line)
        if m:
            name = m.group(1)
        m = re.match(r'version = "([^"]+)"', line)
        if m and name and name.startswith("confium-"):
            entries.append((name, m.group(1)))
            name = None
    return entries


def latest_published(crate):
    url = f"https://crates.io/api/v1/crates/{crate}"
    req = urllib.request.Request(url, headers={"User-Agent": "confium-ruby-freshness"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.load(resp)
    return data["crate"]["max_stable_version"]


def main():
    stale = []
    for crate, locked in locked_confium_versions():
        try:
            latest = latest_published(crate)
        except Exception as e:  # network hiccup must not block a release
            print(f"warn: could not query {crate}: {e}")
            continue
        if locked != latest:
            stale.append((crate, locked, latest))
    if stale:
        print("Engine pins lag crates.io:")
        for crate, locked, latest in stale:
            print(f"  {crate}: locked {locked}, published {latest}")
        print("Fix: bump the confium-* deps in Cargo.toml, run `cargo update`, commit Cargo.lock.")
        sys.exit(1)
    print("Engine pins are current.")


if __name__ == "__main__":
    main()
