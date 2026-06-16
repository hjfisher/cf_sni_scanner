#!/usr/bin/env python3
"""
SNI List Merger & Deduplicator
Combines your existing SNI list with CF-discovered domains.
Also validates which domains in your original list are actually CF-hosted.
"""

import asyncio
import ipaddress
import json
import socket
import sys
import time
from pathlib import Path
from dataclasses import dataclass
from typing import Optional

try:
    import tqdm.asyncio
except ImportError:
    print("Run: pip install tqdm")
    sys.exit(1)

CF_RANGES_V4 = [
    "173.245.48.0/20","103.21.244.0/22","103.22.200.0/22",
    "103.31.4.0/22","141.101.64.0/18","108.162.192.0/18",
    "190.93.240.0/20","188.114.96.0/20","197.234.240.0/22",
    "198.41.128.0/17","162.158.0.0/15","104.16.0.0/13",
    "104.24.0.0/14","172.64.0.0/13","131.0.72.0/22",
]
CF_NETWORKS = [ipaddress.ip_network(r) for r in CF_RANGES_V4]

# ── Your original SNI list ────────────────────────────────────────────────────
ORIGINAL_LIST = """
apple.com
chat.deepseek.com
code.visualstudio.com
codepen.io
fastly.com
github.com
gmail.com
google.com
microsoft.com
nodejs.org
one.one.one.one
phpbb.com
sciencedirect.com
wikipedia.org
www.cloudflare.com
www.hcaptcha.com
www.speedtest.net
xbox.com
hcaptcha.com
vercel.com
vercel.app
react.dev
prometheus.io
unpkg.com
kubernetes.io
letsencrypt.org
nextjs.org
sourceforge.net
ubuntu.com
rust-lang.org
wordpress.org
apache.org
nginx.org
pages.github.com
jquery.com
cdnjs.com
fontawesome.com
sciencedirect.com
scopus.com
link.springer.com
pubmed.ncbi.nlm.nih.gov
python.org
pypi.org
crates.io
npmjs.com
ieee.org
tandfonline.com
digicert.com
askubuntu.com
sectigo.com
stackoverflow.com
deepseek.com
chatgpt.com
""".strip().splitlines()


@dataclass
class Result:
    domain: str
    ip: Optional[str] = None
    is_cf: bool = False
    error: Optional[str] = None


def is_cf(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return any(ip in net for net in CF_NETWORKS)
    except:
        return False


def clean(d: str) -> str:
    d = d.strip().lower().split("#")[0].strip()
    for p in ["https://","http://"]:
        if d.startswith(p): d = d[len(p):]
    return d.split("/")[0].split(":")[0].split("?")[0]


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
                r.is_cf = is_cf(ip)
        except asyncio.TimeoutError:
            r.error = "timeout"
        except Exception as e:
            r.error = str(e)
        return r


async def analyze(domains: list[str], concurrency: int = 150) -> list[Result]:
    sem = asyncio.Semaphore(concurrency)
    tasks = [resolve(d, sem) for d in domains]
    results = []
    for coro in tqdm.asyncio.tqdm.as_completed(tasks, total=len(tasks), desc="  Resolving"):
        results.append(await coro)
    return results


async def main(new_cf_file: Optional[Path] = None, out_dir: Path = Path("sni_output")):
    out_dir.mkdir(parents=True, exist_ok=True)

    print("\n╔══════════════════════════════════════════════╗")
    print("║       SNI Merger & Validator                 ║")
    print("╚══════════════════════════════════════════════╝\n")

    # ── Load original list ────────────────────────────────────────────────────
    original = {clean(d) for d in ORIGINAL_LIST if clean(d) and "." in clean(d)}
    print(f"  Original list      : {len(original)} domains")

    # ── Load new CF-discovered list (if provided) ─────────────────────────────
    new_cf: set[str] = set()
    if new_cf_file and new_cf_file.exists():
        for line in new_cf_file.read_text().splitlines():
            d = clean(line)
            if d and "." in d and not d.startswith("#"):
                new_cf.add(d)
        print(f"  New CF discovered  : {len(new_cf)} domains")

    all_domains = original | new_cf
    print(f"  Total to validate  : {len(all_domains)} domains\n")

    # ── Resolve & classify ────────────────────────────────────────────────────
    print("▶ Resolving all domains...\n")
    results = await analyze(list(all_domains))

    # ── Partition results ─────────────────────────────────────────────────────
    by_domain = {r.domain: r for r in results}

    orig_cf     = sorted([d for d in original if by_domain.get(d) and by_domain[d].is_cf])
    orig_non_cf = sorted([d for d in original if by_domain.get(d) and by_domain[d].ip and not by_domain[d].is_cf])
    orig_fail   = sorted([d for d in original if by_domain.get(d) and by_domain[d].error])
    new_cf_only = sorted([d for d in new_cf if d not in original and by_domain.get(d) and by_domain[d].is_cf])

    all_cf = sorted(set(orig_cf) | set(new_cf_only))

    # ── Write outputs ─────────────────────────────────────────────────────────

    # 1. Full merged CF list
    (out_dir / "merged_cf_sni.txt").write_text(
        "# Merged Cloudflare SNI list\n"
        f"# Generated : {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"# Count     : {len(all_cf)}\n#\n" +
        "\n".join(all_cf)
    )

    # 2. Original list audit — which ones are actually CF?
    audit_lines = ["domain,resolved_ip,is_cloudflare,status"]
    for d in sorted(original):
        r = by_domain.get(d)
        if r:
            audit_lines.append(f"{d},{r.ip or ''},{('yes' if r.is_cf else 'no')},{('ok' if r.ip else r.error)}")
    (out_dir / "original_list_audit.csv").write_text("\n".join(audit_lines))

    # 3. Recommended additions (new CF domains not in original)
    (out_dir / "recommended_additions.txt").write_text(
        "# New CF-hosted domains to add to your SNI list\n"
        f"# Count : {len(new_cf_only)}\n#\n" +
        "\n".join(new_cf_only)
    )

    # 4. JSON summary
    summary = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "original_list": {
            "total": len(original),
            "cloudflare_hosted": len(orig_cf),
            "non_cloudflare": len(orig_non_cf),
            "failed_to_resolve": len(orig_fail),
            "cf_domains": orig_cf,
            "non_cf_domains": orig_non_cf,
        },
        "new_additions": {
            "total": len(new_cf_only),
            "domains": new_cf_only,
        },
        "merged_total": len(all_cf),
    }
    (out_dir / "audit_summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False)
    )

    # ── Print report ──────────────────────────────────────────────────────────
    print(f"\n{'─'*52}")
    print(f"  ORIGINAL LIST AUDIT")
    print(f"{'─'*52}")
    print(f"  ✅  CF-hosted (good SNIs)    : {len(orig_cf)}")
    print(f"  ⚠️   Non-CF (still usable)   : {len(orig_non_cf)}")
    print(f"  ❌  Failed to resolve        : {len(orig_fail)}")
    print(f"\n  Non-CF domains in your list:")
    for d in orig_non_cf:
        r = by_domain[d]
        print(f"     {d:40s}  {r.ip}")
    print(f"\n  Failed domains in your list:")
    for d in orig_fail:
        print(f"     {d}")
    print(f"\n{'─'*52}")
    print(f"  NEW CF DOMAINS DISCOVERED    : {len(new_cf_only)}")
    print(f"  MERGED TOTAL                 : {len(all_cf)}")
    print(f"{'─'*52}")
    print(f"\n  Output files:")
    print(f"    merged_cf_sni.txt          ← final merged SNI list")
    print(f"    original_list_audit.csv    ← audit of your original list")
    print(f"    recommended_additions.txt  ← new domains to add")
    print(f"    audit_summary.json         ← full JSON report")
    print(f"\n╔══════════════════════════════════════════════╗")
    print(f"║  Done ✓                                      ║")
    print(f"╚══════════════════════════════════════════════╝\n")


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--new-cf-file", type=str, default=None,
                   help="Path to cf_sni_list.txt from cf_sni_finder_v2.py")
    p.add_argument("--output", type=str, default="sni_output")
    a = p.parse_args()

    asyncio.run(main(
        new_cf_file=Path(a.new_cf_file) if a.new_cf_file else None,
        out_dir=Path(a.output),
    ))
