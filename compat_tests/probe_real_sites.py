#!/usr/bin/env python3
"""
Phase 4 Live HTTPS Site Probe (read-only evidence collector).

IMPORTANT: A curl/OpenSSL HTTP/2 200 response proves network reachability ONLY.
It does NOT mean ABANTO Web Engine can render or execute the site natively.
"""
from __future__ import annotations

import json
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_PATH = ROOT / "compat_tests" / "phase4_probes.json"

TARGETS = [
    ("Google Search", "https://www.google.com", "not_ready"),
    ("YouTube", "https://www.youtube.com", "not_ready"),
    ("Facebook", "https://www.facebook.com", "not_ready"),
    ("GitHub", "https://github.com", "not_ready"),
    ("Wikipedia", "https://www.wikipedia.org", "partial_core_only"),
]


def probe_url(url: str) -> dict:
    cmd = [
        "curl",
        "-sS",
        "-I",
        "-m",
        "8",
        "--http2",
        "-H",
        "Accept-Encoding: gzip, br",
        "-w",
        "\n__META__:%{http_code}|%{http_version}|%{time_starttransfer}|%{ssl_verify_result}",
        url,
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=12, check=False)
        raw = proc.stdout
        meta_line = ""
        header_lines = []
        for line in raw.splitlines():
            if line.startswith("__META__:"):
                meta_line = line[len("__META__:") :]
            else:
                header_lines.append(line)

        parts = meta_line.split("|") if meta_line else []
        http_code = int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0
        http_version = parts[1] if len(parts) > 1 else "unknown"
        ttfb_ms = round(float(parts[2]) * 1000.0, 1) if len(parts) > 2 else 0.0
        ssl_ok = parts[3] == "0" if len(parts) > 3 else False

        hdr_map: dict[str, str] = {}
        cookies = 0
        for h in header_lines:
            if ":" in h:
                k, v = h.split(":", 1)
                kl = k.strip().lower()
                if kl == "set-cookie":
                    cookies += 1
                elif kl in (
                    "content-type",
                    "content-encoding",
                    "location",
                    "server",
                    "content-security-policy",
                    "content-security-policy-report-only",
                    "cache-control",
                    "vary",
                ):
                    hdr_map[kl] = v.strip()[:160]

        return {
            "host_curl_ok": proc.returncode == 0 and http_code > 0,
            "http_status": http_code,
            "http_version": http_version,
            "ttfb_ms": ttfb_ms,
            "tls_verify_ok": ssl_ok,
            "set_cookie_count": cookies,
            "content_type": hdr_map.get("content-type", ""),
            "content_encoding": hdr_map.get("content-encoding", "none"),
            "redirect_location": hdr_map.get("location", ""),
            "server": hdr_map.get("server", ""),
            "has_csp": ("content-security-policy" in hdr_map) or ("content-security-policy-report-only" in hdr_map),
            "error": proc.stderr.strip()[:200] if proc.returncode != 0 else "",
        }
    except Exception as exc:
        return {
            "host_curl_ok": False,
            "http_status": 0,
            "http_version": "unknown",
            "ttfb_ms": 0.0,
            "tls_verify_ok": False,
            "set_cookie_count": 0,
            "content_type": "",
            "content_encoding": "",
            "redirect_location": "",
            "server": "",
            "has_csp": False,
            "error": str(exc),
        }


def main() -> int:
    results = []
    for name, url, engine_status in TARGETS:
        probe = probe_url(url)
        results.append(
            {
                "site": name,
                "url": url,
                "probe_method": "host_curl_http2_head_only",
                "host_probe": probe,
                "abanto_engine_status": engine_status,
                "compatibility_note": "Host curl reachability confirms wire requirements only; native ABANTO Engine still lacks audited TLS 1.3 crypto, full HTTP/2+3, ES2023+DOM, OpenType shaping, and video decoders.",
            }
        )
    payload = {
        "probed_at": datetime.now(timezone.utc).isoformat(),
        "honesty_policy": "HTTP response from host curl is NOT counted as ABANTO Web Engine compatibility.",
        "results": results,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote {OUT_PATH} ({len(results)} sites probed)")
    for r in results:
        p = r["host_probe"]
        print(f"  {r['site']}: HTTP/{p['http_version']} {p['http_status']} ttfb={p['ttfb_ms']}ms cookies={p['set_cookie_count']} abanto={r['abanto_engine_status']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
