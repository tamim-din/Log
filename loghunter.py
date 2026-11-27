#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LogHunter  —  localhost log filter (url:user:pass)
---------------------------------------------------
Termux / Linux friendly.  Standard library only, no pip install needed.

    python3 loghunter.py            # http://127.0.0.1:8080
    python3 loghunter.py -p 9000    # custom port
    python3 loghunter.py --host 0.0.0.0   # share on LAN (not recommended)

Target syntax (comma / newline separated):
    facebook.com        host match (any subdomain)
    .bd                 every *.bd host
    .bd/admin           *.bd host + path contains /admin
    .in/admin           same for .in
    /admin              any host, path contains /admin
    *.gov.bd            wildcard suffix
    *paypal             keyword anywhere in the url
    re:^https?://.*\\.pk/  raw regex
"""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(APP_DIR, "data")
os.makedirs(DATA_DIR, exist_ok=True)

CURRENT_FILE = os.path.join(DATA_DIR, "current.log")
MAX_UPLOAD = 4 * 1024 * 1024 * 1024  # 4 GB
DEFAULT_LIMIT = 20000

STATE = {
    "file": None,      # path on disk
    "name": None,      # original file name
    "size": 0,         # bytes
    "lines": 0,        # line count
    "time": None,      # upload timestamp
}
STATE_LOCK = threading.Lock()

# ----------------------------------------------------------------------------
# parsing
# ----------------------------------------------------------------------------

KEY_URL = {"url", "site", "host", "website", "domain", "link", "address", "uri"}
KEY_USER = {"user", "username", "user name", "login", "email", "mail", "e-mail",
            "id", "account", "userid", "user id"}
KEY_PASS = {"pass", "password", "pwd", "passwd", "pass word", "passphrase"}
ALL_KEYS = KEY_URL | KEY_USER | KEY_PASS

SCHEME_RE = re.compile(r"(?i)^([a-z][a-z0-9+.\-]*://)")
PORT_RE = re.compile(r"\d{1,5}(?=[/?#:]|$)")
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
TLD_RE = re.compile(r"^[a-z]{2,24}$")


def find_separator(s, start=0, delims=":;|\t"):
    """First separator after `start`, skipping host:port colons."""
    i, n = start, len(s)
    while i < n:
        c = s[i]
        if c in delims:
            if c == ":":
                m = PORT_RE.match(s, i + 1)
                if m:
                    j = m.end()
                    if j >= n or s[j] in "/?#:":
                        i = j
                        continue
            return i
        i += 1
    return -1


def looks_like_host(text):
    """True when `text` looks like a bare host / ipv4 / app package."""
    if not text or len(text) > 300 or any(ch.isspace() for ch in text):
        return False
    if "@" in text:
        return False
    core = text.split("/")[0].split("?")[0].split("#")[0]
    if core.startswith("["):
        return True
    core = core.split(":")[0].strip(".")
    if not core or len(core) < 3:
        return False
    if IPV4_RE.match(core):
        return True
    if "." not in core:
        return False
    tld = core.rsplit(".", 1)[-1]
    return bool(TLD_RE.match(tld)) or tld.isdigit()


def parse_inline(line):
    """url:user:pass (also | ; tab separators) -> (url, user, pass) or None."""
    s = line.strip()
    if not s:
        return None
    m = SCHEME_RE.match(s)
    if m:
        # inside a URL ';' and '|' are legal -> only ':' and tab count as separators
        k = find_separator(s, m.end(), ":\t")
        if k < 0:
            k = s.find("|", m.end())
        if k < 0:
            return None
        url, rest = s[:k].strip(), s[k + 1:]
    else:
        k = find_separator(s, 0)
        if k < 0:
            return None
        prefix = s[:k]
        if not looks_like_host(prefix):
            return None
        url, rest = prefix, s[k + 1:]
    if not url:
        return None
    k2 = -1
    for d in (":", "|", "\t", ";"):
        i = rest.find(d)
        if i >= 0 and (k2 < 0 or i < k2):
            k2 = i
    if k2 < 0:
        return None
    user = rest[:k2].strip()
    pw = rest[k2 + 1:].strip()
    if not user and not pw:
        return None
    return url, user, pw


def split_url(url):
    """'https://a.com/x?y' -> ('a.com', '/x?y')"""
    u = (url or "").strip()
    if "://" in u:
        u = u.split("://", 1)[1]
    idx = len(u)
    for ch in "/?#":
        i = u.find(ch)
        if 0 <= i < idx:
            idx = i
    head, rest = u[:idx], u[idx:]
    if "@" in head:
        head = head.split("@", 1)[1]
    if head.startswith("["):
        head = head.split("]")[0].strip("[")
    else:
        head = head.split(":")[0]
    head = head.rstrip(".").lower()
    return head, rest.lower()


def url_host(url):
    return split_url(url)[0]


# ----------------------------------------------------------------------------
# target parsing / matching
# ----------------------------------------------------------------------------

def parse_target(raw):
    """One target string -> dict describing how to match it."""
    t = (raw or "").strip()
    if not t:
        return None

    low = t.lower()
    if low.startswith("re:"):
        pat = t[3:].strip()
        if not pat:
            return None
        try:
            rx = re.compile(pat, re.I)
        except re.error:
            return None
        return {"raw": t, "mode": "regex", "rx": rx,
                "host": "", "path": "", "needle": ""}

    if low.startswith("*"):
        needle = low[1:].strip()
        if not needle:
            return None
        return {"raw": t, "mode": "keyword", "needle": needle,
                "host": "", "path": "", "rx": None}

    if "://" in low:
        low = low.split("://", 1)[1]

    # split host part from path part
    host, path = low, ""
    for sep in ("/", "?", "#"):
        i = low.find(sep)
        if i >= 0:
            host = low[:i]
            path = low[i:] if sep == "/" else ""
            break

    if "@" in host:
        host = host.split("@", 1)[1]
    if host.startswith("["):
        host = host.split("]")[0].strip("[")
    else:
        host = host.split(":")[0]
    host = host.rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    if host.startswith("*."):
        host = host[1:]          # '*.gov.bd' -> '.gov.bd'

    path = path.lower().split("#", 1)[0]

    if not host and not path:
        return None
    return {"raw": t, "mode": "auto", "host": host, "path": path,
            "needle": "", "rx": None}


def host_matches(host, url_low, q):
    if not q:
        return True
    if q.startswith("."):
        return host.endswith(q)
    if "." in q:
        if host == q or host.endswith("." + q):
            return True
        return q in url_low
    return q in host


def path_matches(rest, p):
    if not p:
        return True
    if "*" in p:
        rx = re.escape(p).replace(r"\*", ".*")
        return re.search(rx, rest) is not None
    return p in rest


def target_hit(tgt, host, rest, url_low):
    if tgt["mode"] == "regex":
        return tgt["rx"].search(url_low) is not None
    if tgt["mode"] == "keyword":
        return tgt["needle"] in url_low
    if not host_matches(host, url_low, tgt["host"]):
        return False
    return path_matches(rest, tgt["path"])


def prefilter_needles(tgts):
    """Cheap substrings that must all be present in a matching line."""
    out = []
    for tgt in tgts:
        if tgt["mode"] == "regex":
            out.append(None)            # cannot prefilter
            continue
        if tgt["mode"] == "keyword":
            out.append([tgt["needle"]])
            continue
        needles = []
        h = tgt["host"]
        if h:
            needles.append(h)          # keep leading dot -> '.in' is selective
        p = tgt["path"].replace("*", "")
        if p:
            needles.append(p)
        out.append(needles)
    return out


def search(path, targets, unique=True, hide_ns=False, limit=DEFAULT_LIMIT):
    started = time.time()
    tgts = [t for t in (parse_target(x) for x in targets) if t]
    out = {"count": 0, "shown": 0, "truncated": False, "results": [],
           "targets": [t["raw"] for t in tgts], "breakdown": [],
           "stats": {"users": 0, "hosts": 0, "passes": 0, "top_hosts": []},
           "took_ms": 0}
    if not tgts or not path or not os.path.exists(path):
        out["took_ms"] = int((time.time() - started) * 1000)
        return out

    needles = prefilter_needles(tgts)
    seen = set()
    results = out["results"]
    per_target = [0] * len(tgts)
    users, hosts, passes = set(), {}, set()
    total = 0
    truncated = False

    def add(url, user, pw):
        nonlocal total, truncated
        url = (url or "").strip()
        user = (user or "").strip()
        pw = (pw or "").strip()
        if not url:
            return
        if hide_ns and pw.upper().replace(" ", "") in ("[NOT_SAVED]", "NOT_SAVED"):
            return
        host, rest = split_url(url)
        url_low = url.lower()

        matched = []
        for i, tgt in enumerate(tgts):
            if target_hit(tgt, host, rest, url_low):
                matched.append(i)
        if not matched:
            return

        line = "%s:%s:%s" % (url, user, pw)
        if unique:
            if line in seen:
                return
            seen.add(line)
        for i in matched:
            per_target[i] += 1
        total += 1
        if len(results) < limit:
            results.append(line)
            if user:
                users.add(user)
            passes.add(pw)
            hosts[host] = hosts.get(host, 0) + 1
        else:
            truncated = True

    rec = {}

    def flush_record():
        if not rec:
            return
        url = rec.get("url", "")
        user = rec.get("user", "")
        pw = rec.get("pass", "")
        if url and (user or pw):
            add(url, user, pw)
        rec.clear()

    with open(path, "rb") as fh:
        for raw in fh:
            try:
                line = raw.decode("utf-8", "ignore").strip()
            except Exception:
                continue
            if not line:
                continue

            low = line.lower()

            # ---- key: value block format (URL: / USER: / PASS:) ----
            sep = -1
            for ch in (":", "="):
                i = line.find(ch)
                if 0 < i <= 24 and (sep < 0 or i < sep):
                    sep = i
            if sep > 0:
                key = line[:sep].strip().lower()
                if key in ALL_KEYS:
                    val = line[sep + 1:].strip()
                    if key in KEY_URL:
                        if rec.get("url") and (rec.get("user") or rec.get("pass")):
                            flush_record()
                        rec["url"] = val
                    elif key in KEY_USER:
                        rec["user"] = val
                    else:
                        rec["pass"] = val
                    continue

            # separator / banner line closes an open block record
            if rec and (len(set(line)) <= 3 and len(line) >= 3):
                flush_record()
                continue

            # ---- fast pre-filter (regex targets always pass) ----
            ok = False
            for nd in needles:
                if nd is None:
                    ok = True
                    break
                if all(n in low for n in nd):
                    ok = True
                    break
            if not ok:
                if rec:
                    flush_record()
                continue

            parsed = parse_inline(line)
            if parsed:
                add(*parsed)
            elif rec:
                flush_record()

    flush_record()

    out["count"] = total
    out["shown"] = len(results)
    out["truncated"] = truncated
    out["breakdown"] = [{"target": t["raw"], "count": per_target[i]}
                        for i, t in enumerate(tgts)]
    out["stats"] = {
        "users": len(users),
        "hosts": len(hosts),
        "passes": len(passes),
        "top_hosts": sorted(hosts.items(), key=lambda kv: -kv[1])[:8],
    }
    out["took_ms"] = int((time.time() - started) * 1000)
    return out


def to_csv(results):
    def q(v):
        v = v.replace('"', '""')
        if any(c in v for c in ',"\n\r'):
            return '"%s"' % v
        return v
    lines = ["url,user,pass"]
    for line in results:
        p = parse_inline(line)
        if not p:
            lines.append(q(line) + ",,")
            continue
        url, user, pw = p
        lines.append("%s,%s,%s" % (q(url), q(user), q(pw)))
    return "\r\n".join(lines) + "\r\n"


# ----------------------------------------------------------------------------
# HTML / UI
# ----------------------------------------------------------------------------

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="bn">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LogHunter — localhost</title>
<style>
  :root{
    --bg:#07090d; --panel:#0f131b; --panel2:#131926; --line:#1e2736;
    --txt:#e6edf7; --dim:#7d8ba3; --acc:#22d3ee; --acc2:#a78bfa;
    --ok:#34d399; --warn:#fbbf24; --err:#f87171;
  }
  *{box-sizing:border-box}
  html,body{height:100%}
  body{
    margin:0; background:
      radial-gradient(900px 500px at 12% -10%, #0e2a38 0%, transparent 60%),
      radial-gradient(800px 500px at 95% 0%, #241a44 0%, transparent 55%),
      var(--bg);
    color:var(--txt);
    font-family:"Segoe UI",system-ui,-apple-system,"Noto Sans Bengali",Roboto,sans-serif;
    padding:18px 14px 60px;
  }
  .wrap{max-width:900px;margin:0 auto}
  header{display:flex;align-items:center;gap:12px;margin:6px 0 20px}
  .logo{
    width:46px;height:46px;border-radius:13px;flex:0 0 auto;
    background:linear-gradient(135deg,var(--acc),var(--acc2));
    display:grid;place-items:center;font-size:22px;
    box-shadow:0 0 26px rgba(34,211,238,.35);
  }
  h1{font-size:20px;margin:0;letter-spacing:.5px}
  h1 span{background:linear-gradient(90deg,var(--acc),var(--acc2));
    -webkit-background-clip:text;background-clip:text;color:transparent}
  .sub{font-size:12px;color:var(--dim);margin-top:3px}
  .card{
    background:linear-gradient(180deg,var(--panel),var(--panel2));
    border:1px solid var(--line); border-radius:16px;
    padding:16px; margin-bottom:16px;
    box-shadow:0 10px 30px rgba(0,0,0,.35);
  }
  .card h2{font-size:13px;text-transform:uppercase;letter-spacing:1.4px;
    color:var(--dim);margin:0 0 12px;font-weight:600;display:flex;
    align-items:center;gap:8px;flex-wrap:wrap}
  .card h2 .dot{width:7px;height:7px;border-radius:50%;background:var(--acc);
    box-shadow:0 0 10px var(--acc)}
  #drop{
    border:1.5px dashed #2a3a52;border-radius:14px;padding:26px 14px;
    text-align:center;cursor:pointer;transition:.18s;background:rgba(255,255,255,.012);
  }
  #drop:hover,#drop.over{border-color:var(--acc);background:rgba(34,211,238,.06)}
  #drop .ico{font-size:30px;display:block;margin-bottom:8px;opacity:.9}
  #drop b{color:var(--txt)}
  #drop small{display:block;color:var(--dim);margin-top:6px;font-size:12px}
  .bar{height:7px;border-radius:99px;background:#0a0f16;overflow:hidden;
    margin-top:14px;display:none;border:1px solid var(--line)}
  .bar.on{display:block}
  .bar i{display:block;height:100%;width:0%;border-radius:99px;
    background:linear-gradient(90deg,var(--acc),var(--acc2));transition:width .15s}
  .status{font-size:12.5px;color:var(--dim);margin-top:10px;min-height:18px}
  .status.ok{color:var(--ok)} .status.err{color:var(--err)}
  .hide{display:none !important}
  .field{position:relative}
  input[type=text]{
    width:100%;background:#080c12;border:1px solid #223049;color:var(--txt);
    border-radius:12px;padding:14px 15px;font-size:15px;outline:none;
    transition:.18s;font-family:inherit;
  }
  input[type=text]:focus{border-color:var(--acc);box-shadow:0 0 0 3px rgba(34,211,238,.12)}
  input::placeholder{color:#51627c}
  .chips{display:flex;flex-wrap:wrap;gap:7px;margin-top:10px}
  .chip{font-size:11.5px;color:var(--dim);border:1px solid var(--line);
    background:#0b111a;padding:5px 10px;border-radius:99px;cursor:pointer;transition:.15s;
    display:inline-flex;gap:6px;align-items:center}
  .chip:hover{color:var(--acc);border-color:var(--acc)}
  .chip b{color:var(--acc);font-weight:600}
  .help{font-size:11.5px;color:#5b6b84;margin-top:10px;line-height:1.7}
  .help code{background:#0b111a;border:1px solid var(--line);border-radius:5px;
    padding:1px 5px;color:#9db2cc;font-size:11px}
  .row{display:flex;gap:9px;align-items:center;flex-wrap:wrap}
  .row.mt{margin-top:12px}
  button{
    font-family:inherit;font-size:14px;font-weight:600;cursor:pointer;
    border-radius:11px;padding:12px 18px;border:1px solid transparent;
    transition:.16s;color:#04121a;
    background:linear-gradient(135deg,var(--acc),#67e8f9);
  }
  button:hover{filter:brightness(1.08);transform:translateY(-1px)}
  button:active{transform:translateY(0)}
  button.ghost{background:transparent;color:var(--txt);border-color:#243349}
  button.ghost:hover{border-color:var(--acc);color:var(--acc);background:rgba(34,211,238,.05)}
  button:disabled{opacity:.45;cursor:not-allowed;transform:none}
  button.sm{padding:9px 13px;font-size:12.5px}
  label.opt{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;
    color:var(--dim);cursor:pointer;user-select:none}
  input[type=checkbox]{accent-color:var(--acc);width:15px;height:15px}
  .meta{display:flex;gap:16px;flex-wrap:wrap;font-size:12px;color:var(--dim);
    border-top:1px solid var(--line);margin-top:12px;padding-top:10px}
  .meta b{color:var(--txt);font-weight:600}
  .statgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(96px,1fr));
    gap:8px;margin-bottom:12px}
  .stat{background:#0a1018;border:1px solid var(--line);border-radius:11px;
    padding:9px 11px}
  .stat span{display:block;font-size:10px;letter-spacing:1px;text-transform:uppercase;
    color:#5b6b84;margin-bottom:3px}
  .stat b{font-size:16px;color:var(--txt)}
  .stat b.a{color:var(--acc)}
  .logbox{
    background:#060a0f;border:1px solid #1a2434;border-radius:12px;
    max-height:52vh;overflow:auto;font-family:"JetBrains Mono",ui-monospace,
    SFMono-Regular,Menlo,Consolas,monospace;font-size:12.3px;line-height:1.65;
  }
  .logbox .empty{padding:22px 16px;color:#51627c;font-family:inherit;font-size:13px;text-align:center}
  .logbox .more{padding:10px 14px;color:var(--warn);font-family:inherit;font-size:12px;
    text-align:center;border-top:1px solid var(--line)}
  .ln{padding:4px 12px;border-bottom:1px solid rgba(255,255,255,.035);
    white-space:pre-wrap;word-break:break-all;cursor:pointer;position:relative}
  .ln:hover{background:rgba(34,211,238,.07)}
  .ln:hover::after{content:"copy";position:absolute;right:10px;top:4px;
    font-size:10px;color:var(--acc);letter-spacing:.5px}
  .ln .u{color:#7dd3fc} .ln .p{color:#fca5a5}
  .ln .s{color:#475569}
  #toast{
    position:fixed;left:50%;bottom:26px;transform:translate(-50%,20px);
    background:#0f1b28;border:1px solid var(--acc);color:var(--txt);
    padding:10px 18px;border-radius:99px;font-size:13px;opacity:0;
    pointer-events:none;transition:.22s;z-index:99;max-width:86vw;
    overflow:hidden;text-overflow:ellipsis;white-space:nowrap;
    box-shadow:0 8px 30px rgba(0,0,0,.5)
  }
  #toast.on{opacity:1;transform:translate(-50%,0)}
  .spin{display:inline-block;width:13px;height:13px;border:2px solid rgba(34,211,238,.25);
    border-top-color:var(--acc);border-radius:50%;animation:sp .7s linear infinite;
    vertical-align:-2px;margin-right:7px}
  @keyframes sp{to{transform:rotate(360deg)}}
  footer{text-align:center;color:#3f4c61;font-size:11px;margin-top:22px}
</style>
</head>
<body>
<div class="wrap">

  <header>
    <div class="logo">☠</div>
    <div>
      <h1>LOG<span>HUNTER</span></h1>
      <div class="sub">localhost tool · url:user:pass filter · Termux ready</div>
    </div>
  </header>

  <!-- ============ UPLOAD ============ -->
  <div class="card">
    <h2><span class="dot"></span> Log File Upload</h2>
    <div id="drop">
      <span class="ico">📂</span>
      <b>Log file upload korte tap korun</b>
      <small>log.txt / .txt / combo list — url:user:pass format</small>
      <input type="file" id="file" class="hide" accept=".txt,.log,.csv,text/plain">
    </div>
    <div class="bar" id="bar"><i id="barfill"></i></div>
    <div class="status" id="upstatus">Kono file upload hoyni.</div>
    <div class="meta hide" id="filemeta">
      <div>File: <b id="m-name">—</b></div>
      <div>Size: <b id="m-size">—</b></div>
      <div>Lines: <b id="m-lines">—</b></div>
    </div>
  </div>

  <!-- ============ TARGET BOX ============ -->
  <div class="card hide" id="searchcard">
    <h2><span class="dot"></span> What domain / path?</h2>
    <div class="field">
      <input type="text" id="q"
             placeholder=".bd/admin   .in/admin   facebook.com   .pk   /admin"
             autocomplete="off" spellcheck="false">
    </div>
    <div class="chips" id="chips">
      <span class="chip">.bd</span>
      <span class="chip">.in</span>
      <span class="chip">.bd/admin</span>
      <span class="chip">.in/admin</span>
      <span class="chip">.pk</span>
      <span class="chip">.gov.bd</span>
      <span class="chip">facebook.com</span>
      <span class="chip">/admin</span>
    </div>
    <div class="help">
      <code>facebook.com</code> host ·
      <code>.bd</code> sob .bd site ·
      <code>.bd/admin</code> .bd + path ·
      <code>.in/admin</code> ·
      <code>/admin</code> jekono host ·
      <code>*.gov.bd</code> wildcard ·
      <code>*paypal</code> keyword ·
      <code>re:^https?://</code> regex ·
      ekadhik target <code>,</code> diye alada korun
    </div>
    <div class="chips hide" id="recentwrap"></div>
    <div class="row mt">
      <button id="gobtn">🔍 Search</button>
      <button class="ghost" id="resetbtn">↺ New file</button>
      <label class="opt"><input type="checkbox" id="uniq" checked> unique only</label>
      <label class="opt"><input type="checkbox" id="hidens"> hide [NOT_SAVED]</label>
    </div>
  </div>

  <!-- ============ RESULTS ============ -->
  <div class="card hide" id="resultcard">
    <h2><span class="dot"></span> Result <span id="cnt" style="color:var(--acc)"></span></h2>

    <div class="statgrid" id="statgrid"></div>
    <div class="chips" id="breakdown" style="margin-bottom:10px"></div>
    <div class="chips" id="tophosts" style="margin-bottom:12px"></div>

    <div class="row" style="margin-bottom:10px">
      <input type="text" id="rfilter" placeholder="filter results… (host, user, path)"
             style="flex:1;min-width:180px;padding:10px 13px;font-size:13px">
      <button class="sm" id="copyall">⧉ Copy All</button>
      <button class="ghost sm" id="dl">⤓ .txt</button>
      <button class="ghost sm" id="dlcsv">⤓ .csv</button>
      <button class="ghost sm" id="clear">✕</button>
    </div>

    <div class="logbox" id="logbox"></div>
    <div class="meta" id="rmeta"></div>
  </div>

  <footer>LogHunter · 127.0.0.1 only · your file never leaves this device</footer>
</div>
<div id="toast">Copied!</div>

<script>
const $ = s => document.querySelector(s);
const RENDER_CAP = 2000;
let UPLOADED = false;
let RESULTS = [];
let VIEW = [];
let LASTQ = '';

/* ---------- helpers ---------- */
function toast(msg){
  const t = $('#toast');
  t.textContent = msg || 'Copied!';
  t.classList.add('on');
  clearTimeout(t._h);
  t._h = setTimeout(()=>t.classList.remove('on'), 1800);
}
function human(n){
  if(n < 1024) return n + ' B';
  const u = ['KB','MB','GB','TB']; let i = -1;
  do { n /= 1024; i++; } while(n >= 1024 && i < u.length-1);
  return n.toFixed(n < 10 ? 2 : 1) + ' ' + u[i];
}
function num(n){ return (n || 0).toLocaleString(); }
async function copyText(txt){
  try{
    if(navigator.clipboard && window.isSecureContext){
      await navigator.clipboard.writeText(txt); return true;
    }
  }catch(e){}
  try{
    const ta = document.createElement('textarea');
    ta.value = txt; ta.style.position='fixed'; ta.style.opacity='0';
    document.body.appendChild(ta); ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta); return ok;
  }catch(e){ return false; }
}
function escapeHtml(s){
  return String(s).replace(/[&<>"']/g, c =>
    ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

/* ---------- recent searches ---------- */
function loadRecent(){
  let arr = [];
  try { arr = JSON.parse(localStorage.getItem('lh_recent') || '[]'); } catch(e){}
  const wrap = $('#recentwrap');
  wrap.innerHTML = '';
  if(!arr.length){ wrap.classList.add('hide'); return; }
  wrap.classList.remove('hide');
  const lab = document.createElement('span');
  lab.className = 'chip';
  lab.style.cursor = 'default';
  lab.style.opacity = '.65';
  lab.textContent = 'recent:';
  wrap.appendChild(lab);
  arr.forEach(q => {
    const c = document.createElement('span');
    c.className = 'chip';
    c.textContent = q;
    c.addEventListener('click', ()=>{ $('#q').value = q; doSearch(); });
    wrap.appendChild(c);
  });
}
function saveRecent(q){
  let arr = [];
  try { arr = JSON.parse(localStorage.getItem('lh_recent') || '[]'); } catch(e){}
  arr = arr.filter(x => x !== q);
  arr.unshift(q);
  arr = arr.slice(0, 8);
  try { localStorage.setItem('lh_recent', JSON.stringify(arr)); } catch(e){}
  loadRecent();
}

/* ---------- upload ---------- */
const drop = $('#drop'), fileInput = $('#file');

drop.addEventListener('click', ()=> fileInput.click());
drop.addEventListener('dragover', e=>{ e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', ()=> drop.classList.remove('over'));
drop.addEventListener('drop', e=>{
  e.preventDefault(); drop.classList.remove('over');
  if(e.dataTransfer.files.length) startUpload(e.dataTransfer.files[0]);
});
fileInput.addEventListener('change', ()=>{
  if(fileInput.files.length) startUpload(fileInput.files[0]);
});

function startUpload(file){
  const bar = $('#bar'), fill = $('#barfill'), st = $('#upstatus');
  bar.classList.add('on'); fill.style.width = '0%';
  st.className = 'status'; st.innerHTML = '<span class="spin"></span>Uploading ' + human(file.size) + ' ...';
  drop.style.pointerEvents = 'none';

  const xhr = new XMLHttpRequest();
  xhr.open('POST', '/upload');
  xhr.setRequestHeader('X-Filename', encodeURIComponent(file.name));
  xhr.upload.onprogress = e => {
    if(e.lengthComputable) fill.style.width = (e.loaded / e.total * 100).toFixed(1) + '%';
  };
  xhr.onload = () => {
    drop.style.pointerEvents = '';
    let r = {};
    try { r = JSON.parse(xhr.responseText); } catch(e){}
    if(xhr.status === 200 && r.ok){
      fill.style.width = '100%';
      UPLOADED = true;
      st.className = 'status ok';
      st.textContent = '✓ Upload done — ekhon domain/path likhun.';
      $('#m-name').textContent = r.name;
      $('#m-size').textContent = human(r.size);
      $('#m-lines').textContent = num(r.lines);
      $('#filemeta').classList.remove('hide');
      $('#searchcard').classList.remove('hide');
      $('#searchcard').scrollIntoView({behavior:'smooth', block:'center'});
      $('#q').focus();
      setTimeout(()=>bar.classList.remove('on'), 900);
    } else {
      st.className = 'status err';
      st.textContent = '✕ Upload fail: ' + (r.error || xhr.status);
    }
  };
  xhr.onerror = () => {
    drop.style.pointerEvents = '';
    st.className = 'status err'; st.textContent = '✕ Network error — server cholche?';
  };
  xhr.send(file);
}

/* ---------- search ---------- */
$('#chips').addEventListener('click', e=>{
  if(e.target.classList.contains('chip')){
    $('#q').value = e.target.textContent.trim();
    doSearch();
  }
});
$('#q').addEventListener('keydown', e=>{ if(e.key === 'Enter') doSearch(); });
$('#gobtn').addEventListener('click', doSearch);
$('#uniq').addEventListener('change', ()=>{ if(RESULTS.length) doSearch(); });
$('#hidens').addEventListener('change', ()=>{ if(RESULTS.length) doSearch(); });
$('#rfilter').addEventListener('input', applyFilter);

function doSearch(){
  if(!UPLOADED){ toast('Age file upload korun'); return; }
  const q = $('#q').value.trim();
  if(!q){ $('#q').focus(); toast('Domain / path likhun'); return; }

  LASTQ = q;
  const btn = $('#gobtn');
  btn.disabled = true; btn.innerHTML = '<span class="spin"></span>Searching';
  $('#resultcard').classList.remove('hide');
  $('#logbox').innerHTML = '<div class="empty"><span class="spin"></span>Scanning log file ...</div>';
  $('#cnt').textContent = '';
  $('#statgrid').innerHTML = '';
  $('#breakdown').innerHTML = '';
  $('#tophosts').innerHTML = '';
  $('#rmeta').innerHTML = '';

  const url = '/search?q=' + encodeURIComponent(q)
            + '&unique=' + ($('#uniq').checked ? 1 : 0)
            + '&hide_ns=' + ($('#hidens').checked ? 1 : 0);

  fetch(url).then(r => r.json()).then(d => {
    if(!d.ok){ throw new Error(d.error || 'search failed'); }
    RESULTS = d.results || [];
    renderResults(d);
    saveRecent(q);
  }).catch(err => {
    $('#logbox').innerHTML = '<div class="empty" style="color:var(--err)">Search error: '
                           + escapeHtml(err.message || err) + '</div>';
  }).finally(()=>{
    btn.disabled = false; btn.innerHTML = '🔍 Search';
  });
}

function renderResults(d){
  const st = d.stats || {};
  $('#statgrid').innerHTML =
      '<div class="stat"><span>hits</span><b class="a">' + num(d.count) + '</b></div>'
    + '<div class="stat"><span>users</span><b>' + num(st.users) + '</b></div>'
    + '<div class="stat"><span>hosts</span><b>' + num(st.hosts) + '</b></div>'
    + '<div class="stat"><span>passwords</span><b>' + num(st.passes) + '</b></div>'
    + '<div class="stat"><span>time</span><b>' + num(d.took_ms) + 'ms</b></div>';

  const bd = $('#breakdown');
  bd.innerHTML = '';
  if((d.breakdown || []).length > 1){
    d.breakdown.forEach(b => {
      const c = document.createElement('span');
      c.className = 'chip';
      c.innerHTML = '<span></span> <b></b>';
      c.children[0].textContent = b.target;
      c.children[1].textContent = num(b.count);
      c.title = 'search only this target';
      c.addEventListener('click', ()=>{ $('#q').value = b.target; doSearch(); });
      bd.appendChild(c);
    });
  }

  const th = $('#tophosts');
  th.innerHTML = '';
  (st.top_hosts || []).forEach(h => {
    const c = document.createElement('span');
    c.className = 'chip';
    c.innerHTML = '<span></span> <b></b>';
    c.children[0].textContent = h[0];
    c.children[1].textContent = num(h[1]);
    c.title = 'filter results by this host';
    c.addEventListener('click', ()=>{
      $('#rfilter').value = h[0];
      applyFilter();
    });
    th.appendChild(c);
  });

  $('#cnt').textContent = num(d.count) + ' hit';
  $('#rmeta').innerHTML =
      '<div>Matched: <b>' + num(d.count) + '</b></div>'
    + '<div>Showing: <b>' + num(d.shown) + '</b></div>'
    + '<div>Query: <b>' + escapeHtml((d.targets || []).join(', ')) + '</b></div>'
    + (d.truncated ? '<div style="color:var(--warn)">limit reached — Download .txt for everything</div>' : '');

  $('#rfilter').value = '';
  applyFilter();
}

function applyFilter(){
  const f = ($('#rfilter').value || '').trim().toLowerCase();
  VIEW = f ? RESULTS.filter(l => l.toLowerCase().indexOf(f) >= 0) : RESULTS;

  const box = $('#logbox');
  box.innerHTML = '';
  if(!VIEW.length){
    box.innerHTML = '<div class="empty">Kono match pai ni — <b>'
      + escapeHtml(LASTQ) + '</b><br><span style="font-size:11.5px">'
      + 'onno domain/path try korun (e.g. .bd, .bd/admin, /admin)</span></div>';
    $('#cnt').textContent = '0 hit';
    return;
  }

  const frag = document.createDocumentFragment();
  VIEW.slice(0, RENDER_CAP).forEach(line => {
    const div = document.createElement('div');
    div.className = 'ln';
    div.title = 'tap to copy';

    const first = line.indexOf('://');
    let split = first >= 0 ? line.indexOf(':', first + 3) : line.indexOf(':');
    if(split < 0) split = line.indexOf(':');
    const urlPart = line.slice(0, split);
    const rest = line.slice(split + 1);
    const c2 = rest.indexOf(':');
    const userPart = c2 >= 0 ? rest.slice(0, c2) : rest;
    const passPart = c2 >= 0 ? rest.slice(c2 + 1) : '';

    div.innerHTML = '<span class="u"></span><span class="s">:</span>'
                  + '<span></span><span class="s">:</span><span class="p"></span>';
    div.children[0].textContent = urlPart;
    div.children[2].textContent = userPart;
    div.children[4].textContent = passPart;

    div.addEventListener('click', async ()=>{
      const ok = await copyText(line);
      toast(ok ? 'Copied: ' + line.slice(0, 46) + '…' : 'Copy fail');
    });
    frag.appendChild(div);
  });
  box.appendChild(frag);

  if(VIEW.length > RENDER_CAP){
    const more = document.createElement('div');
    more.className = 'more';
    more.textContent = 'First ' + num(RENDER_CAP) + ' of ' + num(VIEW.length)
                     + ' shown — filter korun ba Download .txt korun.';
    box.appendChild(more);
  }
  $('#cnt').textContent = num(VIEW.length) + ' hit' + (f ? ' (filtered)' : '');
}

/* ---------- actions ---------- */
$('#copyall').addEventListener('click', async ()=>{
  if(!VIEW.length){ toast('Kichu nai'); return; }
  const ok = await copyText(VIEW.join('\n'));
  toast(ok ? '✓ ' + num(VIEW.length) + ' line copied' : 'Copy fail');
});
function downloadUrl(fmt){
  return '/download?q=' + encodeURIComponent(LASTQ)
       + '&unique=' + ($('#uniq').checked ? 1 : 0)
       + '&hide_ns=' + ($('#hidens').checked ? 1 : 0)
       + '&fmt=' + fmt;
}
$('#dl').addEventListener('click', ()=>{
  if(!UPLOADED){ toast('Age file upload korun'); return; }
  if(!LASTQ){ toast('Domain likhun'); return; }
  window.location = downloadUrl('txt');
});
$('#dlcsv').addEventListener('click', ()=>{
  if(!UPLOADED){ toast('Age file upload korun'); return; }
  if(!LASTQ){ toast('Domain likhun'); return; }
  window.location = downloadUrl('csv');
});
$('#clear').addEventListener('click', ()=>{
  RESULTS = []; VIEW = []; LASTQ = '';
  $('#resultcard').classList.add('hide');
  $('#logbox').innerHTML = '';
  $('#q').value = '';
  $('#q').focus();
});
$('#resetbtn').addEventListener('click', ()=>{
  $('#searchcard').classList.add('hide');
  $('#resultcard').classList.add('hide');
  $('#filemeta').classList.add('hide');
  UPLOADED = false; RESULTS = []; VIEW = []; LASTQ = '';
  $('#upstatus').className = 'status';
  $('#upstatus').textContent = 'Notun file upload korun.';
  fileInput.value = '';
  $('#bar').classList.remove('on');
  window.scrollTo({top:0, behavior:'smooth'});
});

loadRecent();
</script>
</body>
</html>
"""


# ----------------------------------------------------------------------------
# HTTP server
# ----------------------------------------------------------------------------

def split_targets(raw):
    """Split a query string into individual targets."""
    if not raw:
        return []
    parts = re.split(r"[\n,]+", raw)
    if not any(p.strip().lower().startswith("re:") for p in parts):
        expanded = []
        for p in parts:
            expanded.extend(p.split())
        parts = expanded
    return [p.strip() for p in parts if p.strip()]


class Handler(BaseHTTPRequestHandler):
    server_version = "LogHunter/1.0"

    def log_message(self, fmt, *args):
        pass  # keep terminal clean

    # ---------- helpers ----------
    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def _err(self, msg, code=400):
        self._json({"ok": False, "error": msg}, code)

    # ---------- routes ----------
    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            self._send(200, HTML_PAGE, "text/html; charset=utf-8")
            return
        if path == "/state":
            with STATE_LOCK:
                self._json({"ok": True, **STATE})
            return
        if path == "/search":
            qs = parse_qs(parsed.query)
            targets = split_targets(qs.get("q", [""])[0])
            unique = qs.get("unique", ["1"])[0] != "0"
            hide_ns = qs.get("hide_ns", ["0"])[0] == "1"
            try:
                limit = int(qs.get("limit", [str(DEFAULT_LIMIT)])[0])
                limit = max(1, min(limit, 200000))
            except ValueError:
                limit = DEFAULT_LIMIT
            with STATE_LOCK:
                fp = STATE["file"]
            if not fp or not os.path.exists(fp):
                self._err("no file uploaded", 409)
                return
            if not targets:
                self._err("empty target")
                return
            try:
                res = search(fp, targets, unique=unique, hide_ns=hide_ns, limit=limit)
            except Exception as exc:
                self._err("search failed: %s" % exc, 500)
                return
            res["ok"] = True
            self._json(res)
            return
        if path == "/download":
            qs = parse_qs(parsed.query)
            targets = split_targets(qs.get("q", [""])[0])
            unique = qs.get("unique", ["1"])[0] != "0"
            hide_ns = qs.get("hide_ns", ["0"])[0] == "1"
            fmt = qs.get("fmt", ["txt"])[0].lower()
            with STATE_LOCK:
                fp = STATE["file"]
            if not fp or not os.path.exists(fp):
                self._err("no file uploaded", 409)
                return
            if not targets:
                self._err("empty target")
                return
            res = search(fp, targets, unique=unique, hide_ns=hide_ns, limit=1000000)
            safe = re.sub(r"[^A-Za-z0-9._-]+", "_", "_".join(targets))[:48] or "result"
            if fmt == "csv":
                body = to_csv(res["results"])
                self._send(200, body, "text/csv; charset=utf-8", {
                    "Content-Disposition": 'attachment; filename="%s.csv"' % safe
                })
            else:
                body = "\n".join(res["results"]) + ("\n" if res["results"] else "")
                self._send(200, body, "text/plain; charset=utf-8", {
                    "Content-Disposition": 'attachment; filename="%s.txt"' % safe
                })
            return
        self._err("not found", 404)

    def do_POST(self):
        path = urlparse(self.path).path
        if path == "/upload":
            self._handle_upload()
            return
        if path == "/reset":
            with STATE_LOCK:
                for k in ("file", "name", "time"):
                    STATE[k] = None
                STATE["size"] = STATE["lines"] = 0
            self._json({"ok": True})
            return
        self._err("not found", 404)

    def _handle_upload(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            self._err("empty upload")
            return
        if length > MAX_UPLOAD:
            self._err("file too large (max 4 GB)")
            return

        raw_name = self.headers.get("X-Filename", "log.txt")
        try:
            name = unquote(raw_name)
        except Exception:
            name = raw_name
        name = os.path.basename(name) or "log.txt"

        tmp = os.path.join(DATA_DIR, "upload.part")
        newlines = 0
        written = 0
        try:
            with open(tmp, "wb") as fh:
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(1 << 20, remaining))
                    if not chunk:
                        break
                    fh.write(chunk)
                    newlines += chunk.count(b"\n")
                    written += len(chunk)
                    remaining -= len(chunk)
        except Exception as exc:
            self._err("write failed: %s" % exc, 500)
            return

        if written == 0:
            self._err("empty upload")
            return
        if written != length:
            self._err("incomplete upload (%d/%d bytes)" % (written, length))
            return

        try:
            os.replace(tmp, CURRENT_FILE)
        except Exception as exc:
            self._err("save failed: %s" % exc, 500)
            return

        with STATE_LOCK:
            STATE.update({
                "file": CURRENT_FILE,
                "name": name,
                "size": written,
                "lines": newlines + (0 if written == 0 else 1),
                "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            })
        self._json({"ok": True, "name": name, "size": written,
                    "lines": STATE["lines"], "time": STATE["time"]})


def find_port(host, port, tries=20):
    for p in range(port, port + tries):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, p))
            s.close()
            return p
        except OSError:
            s.close()
    return None


def open_browser(url):
    for cmd in (["termux-open-url", url],
                ["am", "start", "-a", "android.intent.action.VIEW", "-d", url]):
        try:
            subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except FileNotFoundError:
            continue
        except Exception:
            continue
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main():
    ap = argparse.ArgumentParser(description="LogHunter — localhost url:user:pass filter")
    ap.add_argument("-p", "--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()

    port = find_port(args.host, args.port)
    if port is None:
        print("[!] No free port found near %d" % args.port)
        sys.exit(1)

    url = "http://%s:%d" % (args.host if args.host != "0.0.0.0" else "127.0.0.1", port)
    httpd = ThreadingHTTPServer((args.host, port), Handler)
    httpd.daemon_threads = True

    print("")
    print("  ┌─────────────────────────────────────────────┐")
    print("  │   ☠  L O G H U N T E R   —  localhost       │")
    print("  └─────────────────────────────────────────────┘")
    print("   Link   : %s" % url)
    print("   Data   : %s" % DATA_DIR)
    print("   Stop   : Ctrl+C")
    print("")
    print("   Upload → .bd / .in / .bd/admin → url:user:pass + Copy")
    print("")

    if not args.no_browser:
        threading.Timer(0.6, open_browser, args=(url,)).start()

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\n[+] bye")
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
