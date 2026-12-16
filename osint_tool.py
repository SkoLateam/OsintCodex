#!/usr/bin/env python3
"""
LUMANI // OSINT CODEX TUI
Full-screen Terminal GUI (TUI) for live Open-Source Intelligence (OSINT).
Zero third-party dependencies (Python 3.8+ standard library only).
"""

import argparse
import concurrent.futures
import ctypes
import datetime
import json
import os
import re
import shutil
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from collections import Counter

if os.name == "nt":
    import msvcrt
    import winreg
else:
    import select
    import termios
    import tty


# ============================================================================
# ANSI TrueColor / Monochrome Palette & Terminal Control
# ============================================================================

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


class Theme:
    RESET = "\x1b[0m"
    BOLD = "\x1b[1m"
    DIM = "\x1b[2m"

    # Monochrome Black -> Charcoal -> Pure White palette
    BG_VOID = "\x1b[48;2;6;6;8m"
    BG_CARD = "\x1b[48;2;16;16;20m"
    BG_INPUT = "\x1b[48;2;26;26;32m"
    BG_PILL_ACTIVE = "\x1b[48;2;245;245;247m"
    BG_PILL_IDLE = "\x1b[48;2;24;24;29m"

    FG_WHITE = "\x1b[38;2;250;250;252m"
    FG_SILVER = "\x1b[38;2;195;195;205m"
    FG_MUTED = "\x1b[38;2;115;115;128m"
    FG_BORDER = "\x1b[38;2;64;64;74m"
    FG_BORDER_HI = "\x1b[38;2;165;165;180m"
    FG_BLACK = "\x1b[38;2;8;8;10m"
    FG_OK = "\x1b[38;2;220;255;230m"
    FG_ERR = "\x1b[38;2;255;140;140m"


def enable_vt_mode() -> None:
    if os.name == "nt":
        try:
            k32 = ctypes.windll.kernel32
            handle = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if k32.GetConsoleMode(handle, ctypes.byref(mode)):
                k32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            os.system("")


def visible_len(s: str) -> int:
    return len(ANSI_RE.sub("", s))


def pad_or_trim(s: str, width: int, bg: str = "") -> str:
    """Ensure exact visible width without breaking ANSI sequences."""
    if width <= 0:
        return ""
    raw = ANSI_RE.sub("", s)
    if len(raw) > width:
        trimmed = raw[: max(0, width - 1)] + ("…" if width > 1 else "")
        return f"{bg}{Theme.FG_SILVER}{trimmed}{Theme.RESET}"
    pad = " " * (width - len(raw))
    return f"{bg}{s}{bg}{pad}{Theme.RESET}"


# ============================================================================
# Live OSINT Engine (Public APIs: Cloudflare DoH, RDAP, ipwho.is, GitHub)
# ============================================================================

USER_AGENT = "LUMANI-OSINT-Codex-TUI/2.0"


def http_get_json(url: str, headers: dict | None = None, timeout: int = 12) -> tuple[dict | list | None, dict, str | None]:
    req_headers = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, headers=req_headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return json.loads(raw), resp_headers, None
    except urllib.error.HTTPError as e:
        resp_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        if e.code == 404:
            return None, resp_headers, "HTTP 404: Not found"
        if e.code == 403 and resp_headers.get("x-ratelimit-remaining") == "0":
            return None, resp_headers, "HTTP 403: GitHub API rate limit exceeded"
        return None, resp_headers, f"HTTP {e.code}: {e.reason}"
    except urllib.error.URLError as e:
        return None, {}, f"Network error: {e.reason}"
    except Exception as e:
        return None, {}, f"Error: {e}"


def classify_target(target: str) -> str:
    val = target.strip()
    if re.match(r"^(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}$", val):
        return "IP"
    if re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", val):
        return "EMAIL"
    if re.match(r"^(?!://)([a-zA-Z0-9-_]+\.)+[a-zA-Z]{2,}$", val):
        return "DOMAIN"
    return "USERNAME"


class OSINTEngine:
    def __init__(self, github_token: str | None = None):
        self.github_token = github_token or os.environ.get("GITHUB_TOKEN", "").strip() or None
        self.gh_rate = "?/?"
        self.dossier: list[dict] = []

    def _gh_get(self, path: str) -> tuple[dict | list | None, str | None]:
        headers = {"Accept": "application/vnd.github+json"}
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"
        data, resp_h, err = http_get_json(f"https://api.github.com{path}", headers=headers)
        if "x-ratelimit-remaining" in resp_h and "x-ratelimit-limit" in resp_h:
            self.gh_rate = f"{resp_h['x-ratelimit-remaining']}/{resp_h['x-ratelimit-limit']}"
        return data, err

    def lookup_dns(self, domain: str) -> dict:
        rtypes = ["A", "AAAA", "MX", "NS", "TXT"]
        records: dict[str, list[str]] = {}

        def fetch(rt: str) -> tuple[str, list[str]]:
            url = f"https://cloudflare-dns.com/dns-query?name={urllib.parse.quote(domain)}&type={rt}"
            data, _, err = http_get_json(url, headers={"Accept": "application/dns-json"})
            if err or not isinstance(data, dict):
                return rt, [f"Error: {err or 'No response'}"]
            ans = data.get("Answer") or []
            return rt, [f"{a.get('data')} (TTL {a.get('TTL')}s)" for a in ans]

        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            for rt, vals in pool.map(fetch, rtypes):
                records[rt] = vals

        res = {"module": "dns", "target": domain, "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(), "records": records}
        self.dossier.append(res)
        return res

    def lookup_rdap(self, domain: str) -> dict:
        data, _, err = http_get_json(f"https://rdap.org/domain/{urllib.parse.quote(domain)}")
        if err or not isinstance(data, dict):
            res = {"module": "rdap", "target": domain, "error": err or "RDAP unavailable"}
        else:
            res = {
                "module": "rdap",
                "target": domain,
                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "handle": data.get("handle") or "N/A",
                "status": data.get("status") or [],
                "events": [f"{e.get('eventAction')}: {e.get('eventDate')}" for e in (data.get("events") or [])],
                "nameservers": [n.get("ldhName") for n in (data.get("nameservers") or []) if n.get("ldhName")],
            }
        self.dossier.append(res)
        return res

    def lookup_ip(self, ip: str) -> dict:
        data, _, err = http_get_json(f"https://ipwho.is/{urllib.parse.quote(ip)}")
        if err or not isinstance(data, dict) or not data.get("success", False):
            res = {"module": "ip", "target": ip, "error": err or (data.get("message") if isinstance(data, dict) else "Lookup failed")}
        else:
            conn = data.get("connection") or {}
            tz = data.get("timezone") or {}
            res = {
                "module": "ip",
                "target": data.get("ip", ip),
                "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "type": data.get("type"),
                "location": f"{data.get('city')}, {data.get('region')}, {data.get('country')} ({data.get('country_code')})",
                "coords": f"{data.get('latitude')}, {data.get('longitude')}",
                "timezone": tz.get("id") or "N/A",
                "asn": f"AS{conn.get('asn')}" if conn.get("asn") else "N/A",
                "org": conn.get("org") or "N/A",
                "isp": conn.get("isp") or "N/A",
                "domain": conn.get("domain") or "N/A",
            }
        self.dossier.append(res)
        return res

    def lookup_github(self, username: str) -> dict:
        uq = urllib.parse.quote(username)
        profile, err = self._gh_get(f"/users/{uq}")
        if err or not isinstance(profile, dict):
            res = {"module": "github", "target": username, "error": err or "User not found"}
            self.dossier.append(res)
            return res

        paths = {
            "repos": f"/users/{uq}/repos?per_page=100&sort=updated",
            "events": f"/users/{uq}/events/public?per_page=100",
            "orgs": f"/users/{uq}/orgs",
            "keys": f"/users/{uq}/keys",
            "gpg": f"/users/{uq}/gpg_keys",
        }
        fetched: dict[str, list] = {}
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            fmap = {pool.submit(self._gh_get, p): k for k, p in paths.items()}
            for fut in concurrent.futures.as_completed(fmap):
                data, _ = fut.result()
                fetched[fmap[fut]] = data if isinstance(data, list) else []

        identities: dict[str, dict] = {}
        if profile.get("email"):
            em = profile["email"]
            identities[em.lower()] = {"email": em, "name": profile.get("name") or username, "src": "Profile", "count": 1}

        for gk in fetched["gpg"]:
            for eo in (gk.get("emails") or []):
                em = eo.get("email")
                if em and em.lower() not in identities:
                    identities[em.lower()] = {"email": em, "name": profile.get("name") or username, "src": "GPG Key", "count": 1}

        hours = [0] * 24
        for ev in fetched["events"]:
            ts = ev.get("created_at") or ""
            if len(ts) >= 13 and ts[11:13].isdigit():
                hours[int(ts[11:13]) % 24] += 1
            if ev.get("type") == "PushEvent":
                for c in ((ev.get("payload") or {}).get("commits") or []):
                    au = c.get("author") or {}
                    em = au.get("email")
                    if em:
                        k = em.lower()
                        if k in identities:
                            identities[k]["count"] += 1
                        else:
                            identities[k] = {"email": em, "name": au.get("name") or "?", "src": "Commit", "count": 1}

        langs = Counter(r["language"] for r in fetched["repos"] if not r.get("fork") and r.get("language"))
        top_repos = sorted(fetched["repos"], key=lambda r: r.get("stargazers_count", 0), reverse=True)[:10]

        total_ev = sum(hours)
        tz_est = "Insufficient events"
        if total_ev >= 5:
            best_start = min(range(24), key=lambda s: sum(hours[(s + k) % 24] for k in range(6)))
            offset = 4 - ((best_start + 3) % 24)
            offset = offset - 24 if offset > 12 else (offset + 24 if offset < -11 else offset)
            tz_est = f"UTC{'+' if offset >= 0 else ''}{offset} ({total_ev} events)"

        res = {
            "module": "github",
            "target": profile.get("login", username),
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "profile": profile,
            "orgs": [o.get("login") for o in fetched["orgs"] if o.get("login")],
            "identities": sorted(identities.values(), key=lambda x: ("noreply" in x["email"].lower(), -x["count"])),
            "languages": dict(langs.most_common(6)),
            "hours": hours,
            "tz_est": tz_est,
            "ssh_keys": [k.get("key") for k in fetched["keys"] if k.get("key")],
            "gpg_count": len(fetched["gpg"]),
            "top_repos": [
                {"name": r.get("name"), "stars": r.get("stargazers_count", 0), "lang": r.get("language") or "Plain", "fork": r.get("fork", False)}
                for r in top_repos
            ],
        }
        self.dossier.append(res)
        return res

    @staticmethod
    def generate_dorks(domain: str, kw: str = "") -> list[tuple[str, str, str]]:
        d = domain.strip() or "example.com"
        x = f' "{kw.strip()}"' if kw.strip() else ""
        items = [
            ("Documents", f"site:{d} (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv){x}"),
            ("Index Listings", f'site:{d} intitle:"index of"{x}'),
            ("Config & Env", f"site:{d} (ext:xml OR ext:conf OR ext:ini OR ext:env OR ext:cfg){x}"),
            ("SQL & Databases", f"site:{d} (ext:sql OR ext:db OR ext:dbf OR ext:mdb){x}"),
            ("Log Files", f"site:{d} ext:log{x}"),
            ("Admin / Login", f"site:{d} (inurl:login OR inurl:admin OR inurl:portal){x}"),
            ("Subdomains", f"site:*.{d} -www.{d}{x}"),
            ("GitHub Leaks", f'"{d}"{x} site:github.com'),
        ]
        return [(cat, q, f"https://www.google.com/search?q={urllib.parse.quote(q)}") for cat, q in items]

    @staticmethod
    def refang(text: str) -> str:
        text = re.sub(r"hxxps://", "https://", text, flags=re.IGNORECASE)
        text = re.sub(r"hxxp://", "http://", text, flags=re.IGNORECASE)
        return text.replace("[.]", ".").replace("[@]", "@")

    @staticmethod
    def defang(text: str) -> str:
        text = re.sub(r"https://", "hxxps://", text, flags=re.IGNORECASE)
        text = re.sub(r"http://", "hxxp://", text, flags=re.IGNORECASE)
        return text.replace(".", "[.]").replace("@", "[@]")

    def extract_iocs(self, raw: str) -> dict:
        s = self.refang(raw)
        res = {
            "module": "ioc",
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "ipv4": sorted(set(re.findall(r"\b(?:25[0-5]|2[0-4]\d|[01]?\d\d?)(?:\.(?:25[0-5]|2[0-4]\d|[01]?\d\d?)){3}\b", s))),
            "urls": sorted(set(re.findall(r"https?://[^\s\"'<>]+", s, flags=re.IGNORECASE))),
            "emails": sorted(set(re.findall(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", s))),
            "sha256": sorted(set(re.findall(r"\b[a-fA-F0-9]{64}\b", s))),
            "md5": sorted(set(re.findall(r"\b[a-fA-F0-9]{32}\b", s))),
        }
        self.dossier.append(res)
        return res

    def export_dossier(self, path: str) -> str:
        if path.lower().endswith(".md"):
            lines = ["# LUMANI // OSINT CODEX REPORT", f"Generated: {datetime.datetime.now(datetime.timezone.utc).isoformat()}", ""]
            for i, rec in enumerate(self.dossier, 1):
                lines.append(f"## {i}. [{rec.get('module', '').upper()}] {rec.get('target', '')}")
                lines.append("```json\n" + json.dumps(rec, indent=2, ensure_ascii=False) + "\n```\n")
            body = "\n".join(lines)
        else:
            if not path.lower().endswith(".json"):
                path += ".json"
            body = json.dumps({"generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "records": self.dossier}, indent=2, ensure_ascii=False)
        with open(path, "w", encoding="utf-8") as f:
            f.write(body)
        return path


# ============================================================================
# Full-Screen Monochrome Terminal GUI (TUI)
# ============================================================================

class OSINTTerminalGUI:
    TABS = ["RECON", "DORKS", "IOC PARSER", "DOSSIER"]

    def __init__(self, engine: OSINTEngine, initial_target: str = "torvalds"):
        self.engine = engine
        self.active_tab = 0
        self.inputs = [
            initial_target,
            "example.com",
            "Beacon 185.220.101.4 -> hxxps://cdn[.]evil-node[.]org/drop.bin | ops@evil-node.org",
            "",
        ]
        self.left_title = "NETWORK / TELEMETRY"
        self.right_title = "IDENTITY / METADATA"
        self.left_lines: list[str] = ["Press [Enter] to run live OSINT reconnaissance."]
        self.right_lines: list[str] = ["Supports: Domain, IPv4, Email, GitHub Username."]
        self.scroll = 0
        self.dork_idx = 0
        self.status = "Ready"
        self.busy = False
        self.running = True
        self.dirty = True
        self._last_size = (0, 0)
        self.lock = threading.Lock()

    def _set_panes(self, l_title: str, l_lines: list[str], r_title: str, r_lines: list[str], status: str) -> None:
        with self.lock:
            self.left_title = l_title
            self.left_lines = l_lines
            self.right_title = r_title
            self.right_lines = r_lines
            self.scroll = 0
            self.status = status
            self.busy = False
            self.dirty = True

    def trigger_action(self) -> None:
        if self.busy:
            return
        tab = self.active_tab
        val = self.inputs[tab].strip()

        if tab == 0:
            if not val:
                return
            self.busy = True
            self.status = f"Querying live APIs for '{val}'..."
            threading.Thread(target=self._worker_recon, args=(val,), daemon=True).start()
        elif tab == 1:
            dorks = self.engine.generate_dorks(val or "example.com")
            if dorks:
                cat, q, url = dorks[self.dork_idx % len(dorks)]
                webbrowser.open(url)
                self.status = f"Opened Google Dork [{cat}] in browser"
        elif tab == 2:
            if not val:
                return
            if os.path.isfile(val):
                try:
                    with open(val, "r", encoding="utf-8", errors="replace") as f:
                        val = f.read()
                except OSError as e:
                    self.status = f"File error: {e}"
                    return
            res = self.engine.extract_iocs(val)
            l_out = []
            for k in ("ipv4", "urls", "emails", "sha256", "md5"):
                items = res.get(k) or []
                l_out.append(f"{Theme.BOLD}{Theme.FG_WHITE}[{k.upper()}] ({len(items)}){Theme.RESET}")
                l_out.extend([f"  • {x}" for x in items] or [f"  {Theme.FG_MUTED}None{Theme.RESET}"])
                l_out.append("")
            r_out = [
                f"{Theme.BOLD}{Theme.FG_WHITE}[DEFANGED OUTPUT]{Theme.RESET}",
                "",
                *self.engine.defang(val).splitlines(),
            ]
            self._set_panes("EXTRACTED INDICATORS", l_out, "DEFANGED SAFE TEXT", r_out, "IOC extraction complete")
        elif tab == 3:
            self.save_dossier(".json")

    def _worker_recon(self, target: str) -> None:
        ttype = classify_target(target)
        if ttype == "DOMAIN":
            self.inputs[1] = target
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                fdns = pool.submit(self.engine.lookup_dns, target)
                frdap = pool.submit(self.engine.lookup_rdap, target)
                dns_res = fdns.result()
                rdap_res = frdap.result()

            l_lines = [f"{Theme.BOLD}{Theme.FG_WHITE}DOMAIN:{Theme.RESET} {target}", ""]
            for rt, vals in dns_res["records"].items():
                l_lines.append(f"{Theme.BOLD}{Theme.FG_WHITE}[{rt}]{Theme.RESET}")
                l_lines.extend([f"  {v}" for v in vals] or [f"  {Theme.FG_MUTED}None{Theme.RESET}"])

            if "error" in rdap_res:
                r_lines = [f"{Theme.FG_ERR}{rdap_res['error']}{Theme.RESET}"]
            else:
                r_lines = [
                    f"{Theme.BOLD}{Theme.FG_WHITE}HANDLE:{Theme.RESET} {rdap_res['handle']}",
                    f"{Theme.BOLD}{Theme.FG_WHITE}STATUS:{Theme.RESET} {', '.join(rdap_res['status']) or 'N/A'}",
                    "",
                    f"{Theme.BOLD}{Theme.FG_WHITE}[EVENTS]{Theme.RESET}",
                    *([f"  {e}" for e in rdap_res["events"]] or ["  None"]),
                    "",
                    f"{Theme.BOLD}{Theme.FG_WHITE}[NAMESERVERS]{Theme.RESET}",
                    *([f"  {n}" for n in rdap_res["nameservers"]] or ["  None"]),
                ]
            self._set_panes("DNS-OVER-HTTPS", l_lines, "RDAP REGISTRATION", r_lines, f"Completed DOMAIN recon: {target}")

        elif ttype == "IP":
            ip_res = self.engine.lookup_ip(target)
            if "error" in ip_res:
                self._set_panes("IP GEOLOCATION", [f"{Theme.FG_ERR}{ip_res['error']}{Theme.RESET}"], "ASN / ROUTING", ["No data"], f"IP lookup failed: {target}")
                return
            l_lines = [
                f"{Theme.BOLD}{Theme.FG_WHITE}TARGET IP:{Theme.RESET} {ip_res['target']} ({ip_res['type']})",
                f"{Theme.BOLD}{Theme.FG_WHITE}LOCATION :{Theme.RESET} {ip_res['location']}",
                f"{Theme.BOLD}{Theme.FG_WHITE}COORDS   :{Theme.RESET} {ip_res['coords']}",
                f"{Theme.BOLD}{Theme.FG_WHITE}TIMEZONE :{Theme.RESET} {ip_res['timezone']}",
            ]
            r_lines = [
                f"{Theme.BOLD}{Theme.FG_WHITE}ASN      :{Theme.RESET} {ip_res['asn']}",
                f"{Theme.BOLD}{Theme.FG_WHITE}ORG      :{Theme.RESET} {ip_res['org']}",
                f"{Theme.BOLD}{Theme.FG_WHITE}ISP      :{Theme.RESET} {ip_res['isp']}",
                f"{Theme.BOLD}{Theme.FG_WHITE}DOMAIN   :{Theme.RESET} {ip_res['domain']}",
            ]
            self._set_panes("IP GEOLOCATION", l_lines, "ASN / NETWORK ROUTING", r_lines, f"Completed IP recon: {target}")

        elif ttype == "EMAIL":
            dom = target.split("@", 1)[1]
            dns_res = self.engine.lookup_dns(dom)
            l_lines = [f"{Theme.BOLD}{Theme.FG_WHITE}MAIL DOMAIN:{Theme.RESET} {dom}", ""]
            for rt in ("MX", "TXT", "A"):
                l_lines.append(f"{Theme.BOLD}{Theme.FG_WHITE}[{rt}]{Theme.RESET}")
                l_lines.extend([f"  {v}" for v in dns_res["records"].get(rt, [])] or [f"  {Theme.FG_MUTED}None{Theme.RESET}"])
            r_lines = [
                f"{Theme.BOLD}{Theme.FG_WHITE}EMAIL TARGET:{Theme.RESET} {target}",
                f"{Theme.BOLD}{Theme.FG_WHITE}LOCAL PART  :{Theme.RESET} {target.split('@')[0]}",
                f"{Theme.BOLD}{Theme.FG_WHITE}DOMAIN PART :{Theme.RESET} {dom}",
            ]
            self._set_panes("MAIL INFRASTRUCTURE (DNS)", l_lines, "EMAIL METADATA", r_lines, f"Completed EMAIL recon: {target}")

        else:
            gh = self.engine.lookup_github(target.lstrip("@"))
            if "error" in gh:
                self._set_panes("GITHUB REPO & COMMIT INTEL", [f"{Theme.FG_ERR}{gh['error']}{Theme.RESET}"], "GITHUB PROFILE", ["No profile"], f"GitHub error: {gh['error']}")
                return

            p = gh["profile"]
            l_lines = [f"{Theme.BOLD}{Theme.FG_WHITE}[COMMIT / PROFILE / GPG EMAILS]{Theme.RESET}"]
            if gh["identities"]:
                for ident in gh["identities"]:
                    l_lines.append(f"  -> {Theme.FG_WHITE}{ident['email']}{Theme.RESET} ({ident['name']}) [{ident['src']} x{ident['count']}]")
            else:
                l_lines.append(f"  {Theme.FG_MUTED}None exposed in recent public events{Theme.RESET}")

            l_lines.append("")
            l_lines.append(f"{Theme.BOLD}{Theme.FG_WHITE}[LANGUAGE FOOTPRINT]{Theme.RESET}")
            lang_str = ", ".join(f"{k}({v})" for k, v in gh["languages"].items()) or "N/A"
            l_lines.append(f"  {lang_str}")

            l_lines.append("")
            l_lines.append(f"{Theme.BOLD}{Theme.FG_WHITE}[TOP PUBLIC REPOSITORIES]{Theme.RESET}")
            for r in gh["top_repos"]:
                fk = " [fork]" if r["fork"] else ""
                l_lines.append(f"  • {r['name']}{fk} ({r['lang']}) ★ {r['stars']}")

            # ASCII 24h UTC bar
            blocks = " ▁▂▃▄▅▆▇█"
            mx = max(gh["hours"]) or 1
            spark = "".join(blocks[min(8, int((h / mx) * 8))] if h > 0 else "·" for h in gh["hours"])

            r_lines = [
                f"{Theme.BOLD}{Theme.FG_WHITE}LOGIN   :{Theme.RESET} @{p.get('login')} (ID: {p.get('id')})",
                f"{Theme.BOLD}{Theme.FG_WHITE}NAME    :{Theme.RESET} {p.get('name') or 'N/A'}",
                f"{Theme.BOLD}{Theme.FG_WHITE}BIO     :{Theme.RESET} {p.get('bio') or 'N/A'}",
                f"{Theme.BOLD}{Theme.FG_WHITE}COMPANY :{Theme.RESET} {p.get('company') or 'N/A'}",
                f"{Theme.BOLD}{Theme.FG_WHITE}LOCATION:{Theme.RESET} {p.get('location') or 'N/A'}",
                f"{Theme.BOLD}{Theme.FG_WHITE}BLOG / X:{Theme.RESET} {p.get('blog') or '-'} | @{p.get('twitter') or '-'}",
                f"{Theme.BOLD}{Theme.FG_WHITE}STATS   :{Theme.RESET} Repos:{p.get('public_repos')} | Followers:{p.get('followers')} | Following:{p.get('following')}",
                f"{Theme.BOLD}{Theme.FG_WHITE}ORGS    :{Theme.RESET} {', '.join(gh['orgs']) or 'None'}",
                f"{Theme.BOLD}{Theme.FG_WHITE}CREATED :{Theme.RESET} {p.get('created_at')}",
                f"{Theme.BOLD}{Theme.FG_WHITE}KEYS    :{Theme.RESET} SSH:{len(gh['ssh_keys'])} | GPG:{gh['gpg_count']}",
                f"{Theme.BOLD}{Theme.FG_WHITE}TZ EST  :{Theme.RESET} {gh['tz_est']}",
                f"{Theme.BOLD}{Theme.FG_WHITE}24H UTC :{Theme.RESET} [{spark}] (00h->23h)",
            ]
            self._set_panes(f"GITHUB TELEMETRY (@{p.get('login')})", l_lines, f"GITHUB PROFILE (@{p.get('login')})", r_lines, f"Completed GitHub OSINT: @{p.get('login')}")

    def save_dossier(self, ext: str) -> None:
        fname = f"osint-dossier-{int(time.time())}{ext}"
        try:
            saved = self.engine.export_dossier(fname)
            self.status = f"Exported {len(self.engine.dossier)} record(s) -> {saved}"
        except OSError as e:
            self.status = f"Export error: {e}"
        self.dirty = True

    def _draw_box(self, buf: list[str], top: int, left: int, width: int, height: int, title: str, lines: list[str], active: bool = False) -> None:
        if width < 6 or height < 3:
            return
        bcol = Theme.FG_BORDER_HI if active else Theme.FG_BORDER
        inner_w = width - 2
        t_txt = f" {title} "
        if len(t_txt) > inner_w:
            t_txt = t_txt[: max(0, inner_w - 1)] + ("…" if inner_w > 1 else "")
        rem = max(0, inner_w - len(t_txt))
        buf.append(f"\x1b[{top};{left}H{Theme.BG_CARD}{bcol}╭{Theme.BOLD}{Theme.FG_WHITE}{t_txt}{Theme.RESET}{Theme.BG_CARD}{bcol}{'─' * rem}╮{Theme.RESET}")

        body_h = height - 2
        slice_lines = lines[self.scroll : self.scroll + body_h]
        for row_i in range(body_h):
            txt = slice_lines[row_i] if row_i < len(slice_lines) else ""
            content = pad_or_trim(" " + txt, inner_w, Theme.BG_CARD)
            buf.append(f"\x1b[{top + 1 + row_i};{left}H{Theme.BG_CARD}{bcol}│{content}{Theme.BG_CARD}{bcol}│{Theme.RESET}")

        buf.append(f"\x1b[{top + height - 1};{left}H{Theme.BG_CARD}{bcol}╰{'─' * inner_w}╯{Theme.RESET}")

    def render(self) -> None:
        cols, rows = shutil.get_terminal_size((48, 24))
        cols = max(24, cols)
        rows = max(12, rows)
        compact = cols < 76

        with self.lock:
            # Synchronized output start (\x1b[?2026h) prevents flicker/tearing in Termux
            buf: list[str] = ["\x1b[?2026h\x1b[H"]

            # Row 1: Adaptive Monochrome Header Bar
            ttype = classify_target(self.inputs[0]) if self.active_tab == 0 else self.TABS[self.active_tab]
            if compact:
                hdr_raw = f" {Theme.BG_PILL_ACTIVE}{Theme.FG_BLACK}{Theme.BOLD} OSINT {Theme.RESET}{Theme.BG_CARD} {Theme.FG_WHITE}GH:{self.engine.gh_rate} {Theme.FG_MUTED}|{Theme.FG_WHITE} {ttype}"
                buf.append(f"\x1b[1;1H{pad_or_trim(hdr_raw, cols, Theme.BG_CARD)}")
            else:
                hdr_left = f" {Theme.BG_PILL_ACTIVE}{Theme.FG_BLACK}{Theme.BOLD} OSINT CODEX {Theme.RESET}{Theme.BG_CARD} {Theme.BOLD}{Theme.FG_WHITE}LUMANI // TERMINAL GUI{Theme.RESET}"
                hdr_right = f"{Theme.FG_MUTED}GH:{Theme.FG_WHITE}{self.engine.gh_rate} {Theme.FG_MUTED}| Dossier:{Theme.FG_WHITE}{len(self.engine.dossier)} {Theme.FG_MUTED}| Mode:{Theme.FG_WHITE}{ttype} {Theme.RESET}"
                gap = max(1, cols - visible_len(hdr_left) - visible_len(hdr_right))
                buf.append(f"\x1b[1;1H{pad_or_trim(hdr_left + (' ' * gap) + hdr_right, cols, Theme.BG_CARD)}")

            # Row 2: Adaptive Tab Bar
            tab_labels = ["RECON", "DORK", "IOC", "SAVE"] if compact else self.TABS
            tab_str = f"{Theme.BG_VOID}"
            for idx, name in enumerate(tab_labels):
                tag = f"F{idx+1}:{name}" if compact else f" F{idx+1}:{name} "
                if idx == self.active_tab:
                    tab_str += f"{Theme.BG_PILL_ACTIVE}{Theme.FG_BLACK}{Theme.BOLD}{tag}{Theme.RESET}{Theme.BG_VOID} "
                else:
                    tab_str += f"{Theme.BG_PILL_IDLE}{Theme.FG_SILVER}{tag}{Theme.RESET}{Theme.BG_VOID} "
            buf.append(f"\x1b[2;1H{pad_or_trim(tab_str, cols, Theme.BG_VOID)}")

            # Row 3-5: Adaptive Input Box (never exceeds terminal width)
            labels = (
                ["TARGET", "DORK DOMAIN", "IOC / FILE", "DOSSIER"]
                if compact
                else ["TARGET (Domain / IP / Email / GitHub)", "DORK DOMAIN", "RAW IOC TEXT OR FILE PATH", "DOSSIER ARCHIVE (Enter = Save JSON)"]
            )
            cur_val = self.inputs[self.active_tab]
            btn_txt = " GO↵ " if compact else " EXECUTE ↵ "
            btn = f"{Theme.BG_PILL_ACTIVE}{Theme.FG_BLACK}{Theme.BOLD}{btn_txt}{Theme.RESET}"
            in_inner = max(4, cols - 2)
            max_val_w = max(1, in_inner - len(btn_txt) - 5)
            shown_val = cur_val if len(cur_val) <= max_val_w else "…" + cur_val[-(max_val_w - 1) :]
            prompt_prefix = f" {Theme.FG_WHITE}> {shown_val}█"
            pad_mid = " " * max(1, in_inner - visible_len(prompt_prefix) - len(btn_txt) - 1)
            in_line = prompt_prefix + pad_mid + btn + " "

            t_lbl = f" {labels[self.active_tab]} "
            if len(t_lbl) > in_inner:
                t_lbl = t_lbl[:in_inner]
            buf.append(f"\x1b[3;1H{Theme.BG_INPUT}{Theme.FG_BORDER_HI}╭{Theme.FG_WHITE}{Theme.BOLD}{t_lbl}{Theme.RESET}{Theme.BG_INPUT}{Theme.FG_BORDER_HI}{'─' * max(0, in_inner - len(t_lbl))}╮{Theme.RESET}")
            buf.append(f"\x1b[4;1H{Theme.BG_INPUT}{Theme.FG_BORDER_HI}│{pad_or_trim(in_line, in_inner, Theme.BG_INPUT)}{Theme.FG_BORDER_HI}│{Theme.RESET}")
            buf.append(f"\x1b[5;1H{Theme.BG_INPUT}{Theme.FG_BORDER_HI}╰{'─' * in_inner}╯{Theme.RESET}")

            # Row 6 .. rows-1: Main Viewport (stacked on narrow mobile screens, split on wide)
            main_top = 6
            main_h = max(3, rows - 6)

            if self.active_tab in (0, 2):
                if compact and main_h >= 6:
                    top_h = main_h // 2
                    bot_h = main_h - top_h
                    self._draw_box(buf, main_top, 1, cols, top_h, self.left_title, self.left_lines, active=True)
                    self._draw_box(buf, main_top + top_h, 1, cols, bot_h, self.right_title, self.right_lines, active=False)
                else:
                    half = cols // 2
                    self._draw_box(buf, main_top, 1, half, main_h, self.left_title, self.left_lines, active=True)
                    self._draw_box(buf, main_top, half + 1, cols - half, main_h, self.right_title, self.right_lines, active=False)
            elif self.active_tab == 1:
                dorks = self.engine.generate_dorks(self.inputs[1])
                d_lines = []
                for idx, (cat, q, _) in enumerate(dorks):
                    sel = idx == (self.dork_idx % len(dorks))
                    prefix = f"{Theme.BG_PILL_ACTIVE}{Theme.FG_BLACK}{Theme.BOLD} ▶ {cat} {Theme.RESET}{Theme.BG_CARD} " if sel else f"   {Theme.FG_WHITE}{cat}:{Theme.RESET} "
                    d_lines.append(f"{prefix}{Theme.FG_SILVER}{q}{Theme.RESET}")
                self._draw_box(buf, main_top, 1, cols, main_h, "GOOGLE DORKS (↑/↓ & Enter)", d_lines, active=True)
            elif self.active_tab == 3:
                if not self.engine.dossier:
                    arch_lines = [f"{Theme.FG_MUTED}No records yet. Run F1:RECON or F3:IOC.{Theme.RESET}"]
                else:
                    arch_lines = json.dumps(self.engine.dossier, indent=2, ensure_ascii=False).splitlines()
                self._draw_box(buf, main_top, 1, cols, main_h, f"DOSSIER ({len(self.engine.dossier)}) [Ctrl+S:JSON]", arch_lines, active=True)

            # Bottom Status Bar (strictly fits single line)
            spin = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧"][int(time.time() * 10) % 8] if self.busy else "●"
            if compact:
                st_line = f" {Theme.FG_WHITE}{spin} {self.status} {Theme.FG_MUTED}[Tab|↑↓|^Q]{Theme.RESET}"
                buf.append(f"\x1b[{rows};1H{pad_or_trim(st_line, cols, Theme.BG_CARD)}")
            else:
                st_left = f" {Theme.FG_WHITE}{spin} {self.status}{Theme.RESET}"
                st_right = f"{Theme.FG_MUTED}[Tab/F1-F4] View [↑/↓] Scroll [Ctrl+U] Clear [Ctrl+S] JSON [Ctrl+Q] Quit {Theme.RESET}"
                st_gap = max(1, cols - visible_len(st_left) - visible_len(st_right))
                buf.append(f"\x1b[{rows};1H{pad_or_trim(st_left + (' ' * st_gap) + st_right, cols, Theme.BG_CARD)}")

            buf.append("\x1b[?2026l")
            sys.stdout.write("".join(buf))
            sys.stdout.flush()

    def handle_key(self, key: str) -> None:
        self.dirty = True
        if key == "QUIT":
            self.running = False
        elif key == "TAB":
            self.active_tab = (self.active_tab + 1) % len(self.TABS)
            self.scroll = 0
        elif key in ("F1", "F2", "F3", "F4"):
            self.active_tab = int(key[1]) - 1
            self.scroll = 0
        elif key == "ENTER":
            self.trigger_action()
        elif key == "UP":
            if self.active_tab == 1:
                self.dork_idx = max(0, self.dork_idx - 1)
            else:
                self.scroll = max(0, self.scroll - 1)
        elif key == "DOWN":
            if self.active_tab == 1:
                self.dork_idx += 1
            else:
                self.scroll += 1
        elif key == "PGUP":
            self.scroll = max(0, self.scroll - 8)
        elif key == "PGDN":
            self.scroll += 8
        elif key == "BACKSPACE":
            self.inputs[self.active_tab] = self.inputs[self.active_tab][:-1]
        elif key == "CLEAR_INPUT":
            self.inputs[self.active_tab] = ""
        elif key == "SAVE_JSON":
            self.save_dossier(".json")
        elif key == "SAVE_MD":
            self.save_dossier(".md")
        elif key.startswith("CHAR:"):
            self.inputs[self.active_tab] += key[5:]

    def _read_key_win(self) -> str | None:
        if not msvcrt.kbhit():
            return None
        ch = msvcrt.getwch()
        if ch in ("\x00", "\xe0"):
            ext = msvcrt.getwch()
            return {"H": "UP", "P": "DOWN", "I": "PGUP", "Q": "PGDN", ";": "F1", "<": "F2", "=": "F3", ">": "F4"}.get(ext)
        code = ord(ch)
        if code in (3, 17):
            return "QUIT"
        if code == 9:
            return "TAB"
        if code in (10, 13):
            return "ENTER"
        if code in (8, 127):
            return "BACKSPACE"
        if code == 21:
            return "CLEAR_INPUT"
        if code == 19:
            return "SAVE_JSON"
        if code == 5:
            return "SAVE_MD"
        if code >= 32:
            return f"CHAR:{ch}"
        return None

    def _read_key_posix(self) -> str | None:
        r, _, _ = select.select([sys.stdin], [], [], 0.06)
        if not r:
            return None
        ch = os.read(sys.stdin.fileno(), 1).decode("utf-8", errors="ignore")
        if not ch:
            return None
        if ch == "\x1b":
            r2, _, _ = select.select([sys.stdin], [], [], 0.01)
            if not r2:
                return None
            seq = os.read(sys.stdin.fileno(), 8).decode("utf-8", errors="ignore")
            mapping = {
                "[A": "UP", "[B": "DOWN", "[5~": "PGUP", "[6~": "PGDN",
                "OP": "F1", "OQ": "F2", "OR": "F3", "OS": "F4",
                "[11~": "F1", "[12~": "F2", "[13~": "F3", "[14~": "F4",
            }
            return mapping.get(seq)
        code = ord(ch)
        if code in (3, 17):
            return "QUIT"
        if code == 9:
            return "TAB"
        if code in (10, 13):
            return "ENTER"
        if code in (8, 127):
            return "BACKSPACE"
        if code == 21:
            return "CLEAR_INPUT"
        if code == 19:
            return "SAVE_JSON"
        if code == 5:
            return "SAVE_MD"
        if code >= 32:
            return f"CHAR:{ch}"
        return None

    def run(self) -> None:
        enable_vt_mode()
        old_attrs = None
        if os.name != "nt" and sys.stdin.isatty():
            old_attrs = termios.tcgetattr(sys.stdin.fileno())
            tty.setraw(sys.stdin.fileno())

        sys.stdout.write("\x1b[?1049h\x1b[?25l\x1b[2J")
        sys.stdout.flush()

        try:
            while self.running:
                cur_size = shutil.get_terminal_size((48, 24))
                if self.dirty or self.busy or cur_size != self._last_size:
                    self._last_size = cur_size
                    self.dirty = False
                    self.render()
                if os.name == "nt":
                    key = self._read_key_win()
                    if key:
                        self.handle_key(key)
                    else:
                        time.sleep(0.05)
                else:
                    key = self._read_key_posix()
                    if key:
                        self.handle_key(key)
        finally:
            if old_attrs is not None:
                termios.tcsetattr(sys.stdin.fileno(), termios.TCSADRAIN, old_attrs)
            sys.stdout.write("\x1b[?25h\x1b[?1049l\x1b[0m")
            sys.stdout.flush()


# ============================================================================
# Global `OsintCodex` Command Installer & CLI Entrypoint
# ============================================================================

def install_global_command(cmd_name: str = "OsintCodex") -> str:
    script_path = os.path.abspath(__file__)
    python_exe = sys.executable
    bin_dir = os.path.join(os.path.expanduser("~"), ".local", "bin")
    os.makedirs(bin_dir, exist_ok=True)

    if os.name == "nt":
        wrapper = os.path.join(bin_dir, f"{cmd_name}.cmd")
        with open(wrapper, "w", encoding="utf-8", newline="\r\n") as f:
            f.write(f'@echo off\n"{python_exe}" "{script_path}" %*\n')
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ | winreg.KEY_WRITE) as key:
            try:
                cur, rtype = winreg.QueryValueEx(key, "Path")
            except FileNotFoundError:
                cur, rtype = "", winreg.REG_EXPAND_SZ
            entries = [p for p in cur.split(";") if p.strip()]
            if not any(os.path.normcase(p.strip()) == os.path.normcase(bin_dir) for p in entries):
                winreg.SetValueEx(key, "Path", 0, rtype, ";".join(entries + [bin_dir]))
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x0002, 2000, None)
        return f"Installed {wrapper} -> Open a new terminal and type: {cmd_name}"

    wrapper = os.path.join(bin_dir, cmd_name)
    with open(wrapper, "w", encoding="utf-8") as f:
        f.write(f'#!/usr/bin/env bash\nexec "{python_exe}" "{script_path}" "$@"\n')
    os.chmod(wrapper, 0o755)
    return f"Installed {wrapper} (ensure ~/.local/bin is in PATH) -> Run: {cmd_name}"


def main() -> None:
    parser = argparse.ArgumentParser(description="LUMANI // OSINT Codex Terminal GUI")
    parser.add_argument("target", nargs="?", default="torvalds", help="Initial target in TUI")
    parser.add_argument("--token", help="Optional GitHub Personal Access Token")
    parser.add_argument("--install", action="store_true", help="Register global `OsintCodex` command")
    args = parser.parse_args()

    if args.install:
        print(install_global_command("OsintCodex"))
        return

    engine = OSINTEngine(github_token=args.token)
    OSINTTerminalGUI(engine, initial_target=args.target).run()


if __name__ == "__main__":
    main()
