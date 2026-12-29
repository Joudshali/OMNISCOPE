# SPDX-License-Identifier: GPL-3.0-or-later
# This runner imports Holehe (GPL-3.0) in-process, so this file is GPL-3.0-or-later.
# It runs as a separate subprocess; the rest of OMNISCOPE is MIT (see LICENSE, THIRD_PARTY.md).
"""Run Holehe modules with limited concurrency (121 at once fails on Windows).
Usage: holehe_runner.py email  -> JSON list on stdout."""
import json, sys, types
import httpx, trio
from holehe.core import import_submodules, get_functions

async def main():
    email = sys.argv[1]
    args = types.SimpleNamespace(nopasswordrecovery=True)
    websites = get_functions(import_submodules("holehe.modules"), args)
    out = []
    limiter = trio.CapacityLimiter(10)
    async def run(fn, client):
        async with limiter:
            try:
                await fn(email, client, out)
            except Exception:
                pass
    async with httpx.AsyncClient(timeout=10) as client:
        async with trio.open_nursery() as nursery:
            for fn in websites:
                nursery.start_soon(run, fn, client)
    print(json.dumps(out))

if __name__ == "__main__":
    trio.run(main)
