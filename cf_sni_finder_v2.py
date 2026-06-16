#!/usr/bin/env python3
"""
CF-SNI-Finder v2 — Cloudflare SNI Candidate Discovery
Runs locally, fetches from multiple sources, outputs clean SNI list.

Requirements:
    pip install aiohttp tqdm dnspython
"""

import asyncio
import csv
import ipaddress
import json
import socket
import sys
import time
import io
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

try:
    import aiohttp
    import tqdm.asyncio
except ImportError:
    print("Missing packages. Run: pip install aiohttp tqdm")
    sys.exit(1)

# ─── Cloudflare IPv4 Ranges ───────────────────────────────────────────────────
# Source: https://www.cloudflare.com/ips-v4
CF_RANGES_V4 = [
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
    "103.31.4.0/22",   "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
    "198.41.128.0/17", "162.158.0.0/15",  "104.16.0.0/13",
    "104.24.0.0/14",   "172.64.0.0/13",   "131.0.72.0/22",
]
CF_NETWORKS = [ipaddress.ip_network(r) for r in CF_RANGES_V4]

def is_cloudflare_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in CF_NETWORKS)
    except ValueError:
        return False


# ─── Curated High-Value Seeds ─────────────────────────────────────────────────
CURATED = """
discord.com
discordapp.com
canva.com
notion.so
medium.com
dev.to
hashnode.com
fly.io
cloudflare.com
workers.dev
pages.dev
trycloudflare.com
cdnjs.cloudflare.com
cdnjs.com
cdn.jsdelivr.net
vercel.com
vercel.app
railway.app
render.com
netlify.com
netlify.app
surge.sh
gitbook.io
gitbook.com
readme.io
readme.com
stoplight.io
swagger.io
postman.com
rapidapi.com
replit.com
codesandbox.io
stackblitz.com
glitch.com
codepen.io
jsfiddle.net
jsbin.com
observablehq.com
npmjs.com
npmjs.org
registry.npmjs.org
unpkg.com
skypack.dev
esm.sh
esm.run
jspm.io
hub.docker.com
golang.org
go.dev
rust-lang.org
crates.io
lib.rs
docs.rs
pypi.org
rubygems.org
packagist.org
nuget.org
gradle.org
dart.dev
pub.dev
sourceforge.net
gitlab.com
bitbucket.org
codeberg.org
huggingface.co
arxiv.org
researchgate.net
zenodo.org
biorxiv.org
medrxiv.org
stackoverflow.com
stackexchange.com
superuser.com
serverfault.com
askubuntu.com
reddit.com
dev.to
hashnode.com
substack.com
ghost.org
wordpress.com
squarespace.com
webflow.com
framer.com
bubble.io
airtable.com
coda.io
obsidian.md
logseq.com
linear.app
monday.com
clickup.com
toggl.com
clockify.me
freshdesk.com
crisp.chat
tawk.to
sentry.io
grafana.com
prometheus.io
elastic.co
stripe.com
paddle.com
twilio.com
sendgrid.com
mailchimp.com
mailgun.com
klaviyo.com
hubspot.com
pipedrive.com
auth0.com
okta.com
yarnpkg.com
pnpm.io
bun.sh
deno.land
deno.com
skypack.dev
standardnotes.com
philarchive.org
rollbar.com
logrocket.com
postman.com
stoplight.io
swagger.io
rapidapi.com
railway.app
fly.io
render.com
netlify.app
pages.dev
workers.dev
trycloudflare.com
""".strip().splitlines()

# ─── Extra domain lists from public sources ────────────────────────────────────
EXTRA_SOURCES = {
    # Majestic Million (top 1M, CSV: rank,domain)
    "majestic_10k": "https://downloads.majestic.com/majestic_million.csv",
    # Umbrella top 1M (Cisco)
    "umbrella_10k": "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
    # Tranco
    "tranco": "https://tranco-list.eu/top-1m.csv.zip",
}


@dataclass
class Result:
    domain: str
    ip: Optional[str] = None
    is_cf: bool = False
    error: Optional[str] = None


async def resolve(domain: str, sem: asyncio.Semaphore) -> Result:
    async with sem:
        r = Result(domain=domain)
        try:
            loop = asyncio.get_event_loop()
            info = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: socket.getaddrinfo(
                    domain, None, socket.AF_INET, socket.SOCK_STREAM)),
                timeout=5.0
            )
            if info:
                ip = info[0][4][0]
                r.ip = ip
                r.is_cf = is_cloudflare_ip(ip)
        except asyncio.TimeoutError:
            r.error = "timeout"
        except socket.gaierror as e:
            r.error = str(e)
        except Exception as e:
            r.error = str(e)
        return r


def clean(d: str) -> str:
    d = d.strip().lower()
    for p in ["https://", "http://", "ftp://"]:
        if d.startswith(p):
            d = d[len(p):]
    d = d.split("/")[0].split(":")[0].split("?")[0]
    return d


async def fetch_zip_csv(session: aiohttp.ClientSession, url: str, limit: int, col: int = 1, skip_header: bool = False) -> list[str]:
    """Download a zip containing a CSV, extract top `limit` domains from column `col`."""
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=90)) as resp:
            if resp.status != 200:
                return []
            data = await resp.read()
        zf = zipfile.ZipFile(io.BytesIO(data))
        csv_bytes = zf.read(zf.namelist()[0]).decode(errors="ignore")
        domains = []
        for i, line in enumerate(csv_bytes.splitlines()):
            if skip_header and i == 0:
                continue
            if len(domains) >= limit:
                break
            parts = line.strip().split(",")
            if len(parts) > col:
                d = clean(parts[col])
                if d and "." in d:
                    domains.append(d)
        return domains
    except Exception as e:
        return []


async def fetch_plain_csv(session: aiohttp.ClientSession, url: str, limit: int, col: int = 1, skip_header: bool = True) -> list[str]:
    """Download a plain CSV."""
    try:
        async with session.get(url, timeout=aiohttp.ClientTimeout(total=60)) as resp:
            if resp.status != 200:
                return []
            text = await resp.text(errors="ignore")
        domains = []
        for i, line in enumerate(text.splitlines()):
            if skip_header and i == 0:
                continue
            if len(domains) >= limit:
                break
            parts = line.strip().split(",")
            if len(parts) > col:
                d = clean(parts[col])
                if d and "." in d:
                    domains.append(d)
        return domains
    except Exception as e:
        return []


async def main(
    limit_per_source: int = 10_000,
    concurrency: int = 200,
    out_dir: Path = Path("sni_output"),
):
    out_dir.mkdir(parents=True, exist_ok=True)
    all_domains: set[str] = set()

    print("\n╔══════════════════════════════════════════════════╗")
    print("║        CF-SNI-Finder v2  —  Pipeline Start      ║")
    print("╚══════════════════════════════════════════════════╝\n")

    # ── Step 1: Collect ──────────────────────────────────────────────────────
    print("▶  Step 1: Collecting domains\n")

    # Curated
    seeds = {clean(d) for d in CURATED if d.strip()}
    all_domains.update(seeds)
    print(f"   ✓  Curated seeds        : {len(seeds)}")

    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36"
    }
    connector = aiohttp.TCPConnector(ssl=False, limit=20)
    async with aiohttp.ClientSession(connector=connector, headers=headers) as session:

        # Tranco (zip csv: rank,domain)
        print(f"   ↓  Tranco (zip) …", end="", flush=True)
        d = await fetch_zip_csv(session, EXTRA_SOURCES["tranco"], limit_per_source, col=1)
        all_domains.update(d)
        print(f" {'✓  ' + str(len(d)) + ' domains' if d else '✗  failed (run locally)'}")

        # Umbrella (zip csv: rank,domain)
        print(f"   ↓  Cisco Umbrella (zip) …", end="", flush=True)
        d = await fetch_zip_csv(session, EXTRA_SOURCES["umbrella_10k"], limit_per_source, col=1)
        all_domains.update(d)
        print(f" {'✓  ' + str(len(d)) + ' domains' if d else '✗  failed (run locally)'}")

        # Majestic (plain csv: rank,domain,...  with header)
        print(f"   ↓  Majestic Million …", end="", flush=True)
        d = await fetch_plain_csv(session, EXTRA_SOURCES["majestic_10k"], limit_per_source, col=1, skip_header=True)
        all_domains.update(d)
        print(f" {'✓  ' + str(len(d)) + ' domains' if d else '✗  failed (run locally)'}")

    # Clean
    all_domains = {d for d in all_domains if d and "." in d and len(d) < 100 and " " not in d}
    print(f"\n   📋  Total unique to check : {len(all_domains)}\n")

    # ── Step 2: Resolve ──────────────────────────────────────────────────────
    print("▶  Step 2: DNS resolution + Cloudflare IP check\n")

    sem = asyncio.Semaphore(concurrency)
    tasks = [resolve(d, sem) for d in all_domains]
    results: list[Result] = []

    for coro in tqdm.asyncio.tqdm.as_completed(tasks, total=len(tasks), desc="   Resolving"):
        results.append(await coro)

    # ── Step 3: Output ───────────────────────────────────────────────────────
    print("\n▶  Step 3: Writing output\n")

    cf = sorted([r for r in results if r.is_cf], key=lambda r: r.domain)
    non_cf = [r for r in results if r.ip and not r.is_cf]
    failed = [r for r in results if r.error]

    # 1. Plain SNI list
    sni_path = out_dir / "cf_sni_list.txt"
    with open(sni_path, "w") as f:
        f.write(f"# Cloudflare-hosted SNI candidates\n")
        f.write(f"# Generated : {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"# Count     : {len(cf)}\n#\n")
        for r in cf:
            f.write(f"{r.domain}\n")

    # 2. CSV with IPs
    csv_path = out_dir / "cf_sni_with_ips.csv"
    with open(csv_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["domain", "resolved_ip"])
        for r in cf:
            w.writerow([r.domain, r.ip])

    # 3. Full JSON
    json_path = out_dir / "cf_sni_full.json"
    with open(json_path, "w") as f:
        json.dump({
            "meta": {
                "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
                "total_checked": len(results),
                "cf_found": len(cf),
                "non_cf": len(non_cf),
                "failed": len(failed),
            },
            "domains": [{"domain": r.domain, "ip": r.ip} for r in cf],
        }, f, indent=2, ensure_ascii=False)

    # 4. Merged with original list (deduplicated)
    original_list_path = out_dir / "merged_with_original.txt"
    original = set(CURATED)  # Replace with your existing list if needed
    merged = sorted(set(r.domain for r in cf) | original)
    with open(original_list_path, "w") as f:
        f.write(f"# Merged SNI list (original + CF-discovered)\n")
        f.write(f"# Count : {len(merged)}\n#\n")
        for d in merged:
            f.write(f"{d}\n")

    print(f"   ✅  Cloudflare found      : {len(cf)}")
    print(f"   ⚪  Non-CF (resolved)     : {len(non_cf)}")
    print(f"   ❌  Failed to resolve     : {len(failed)}")
    print(f"\n   📄  Files written to: {out_dir}/")
    print(f"       cf_sni_list.txt          ← plain SNI list")
    print(f"       cf_sni_with_ips.csv      ← with resolved IPs")
    print(f"       cf_sni_full.json         ← full metadata")
    print(f"       merged_with_original.txt ← merged with seeds")
    print("\n╔══════════════════════════════════════════════════╗")
    print("║                  Done ✓                         ║")
    print("╚══════════════════════════════════════════════════╝\n")


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description="CF SNI Finder v2")
    p.add_argument("--limit",       type=int, default=10_000, help="Domains per source (default 10000)")
    p.add_argument("--concurrency", type=int, default=200,    help="Concurrent DNS workers (default 200)")
    p.add_argument("--output",      type=str, default="sni_output", help="Output directory")
    a = p.parse_args()

    asyncio.run(main(
        limit_per_source=a.limit,
        concurrency=a.concurrency,
        out_dir=Path(a.output),
    ))
