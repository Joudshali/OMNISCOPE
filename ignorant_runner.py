# SPDX-License-Identifier: GPL-3.0-or-later
# This runner imports Ignorant (GPL-3.0) in-process, so this file is GPL-3.0-or-later.
# It runs as a separate subprocess; the rest of OMNISCOPE is MIT (see LICENSE, THIRD_PARTY.md).
"""Run Ignorant modules (phone -> Snapchat/Instagram/Amazon).
Usage: ignorant_runner.py COUNTRY_CODE PHONE  -> JSON list on stdout."""
import json, sys
import httpx, trio
from ignorant.core import import_submodules, get_functions

async def main():
    country_code, phone = sys.argv[1], sys.argv[2]
    websites = get_functions(import_submodules("ignorant.modules"))
    out = []
    limiter = trio.CapacityLimiter(3)
    async def run(fn, client):
        async with limiter:
            try:
                await fn(phone, country_code, client, out)
            except Exception:
                pass
    async with httpx.AsyncClient(timeout=15) as client:
        async with trio.open_nursery() as nursery:
            for fn in websites:
                nursery.start_soon(run, fn, client)
    print(json.dumps(out))

if __name__ == "__main__":
    trio.run(main)
