#!/usr/bin/env python3
"""Generate synthetic Apache JSON access logs for trying Churn out without real traffic.

One log file is written per virtual host, in the same format the real machines use:
a `<%JSON:apache_access%>` marker followed by one JSON object per line. The visitors
are a mix of real browsers, honest crawlers, command-line tools and several kinds of
faked user agent, plus one address that hammers the server, so that every part of
the dashboard has something to show.

Examples:
  # today's traffic so far (what a freshly approved client would backfill), then stop
  python3 tools/genlog.py --dir /tmp/churn-logs --today --per-day 40000

  # keep appending ~25 requests a second, rotating the files every two minutes the
  # way logrotate would (rename, then a fresh file)
  python3 tools/genlog.py --dir /tmp/churn-logs --live --rate 25 --rotate-every 120
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import string
import time

# (servername, weight, Host headers seen for it)
VHOSTS = [
    ("gitbox.apache.org", 0.55, ["gitbox.apache.org", "git-wip-us.apache.org"]),
    ("lists.apache.org", 0.30, ["lists.apache.org"]),
    ("svn.apache.org", 0.12, ["svn.apache.org", "svn.eu.apache.org"]),
    ("default.example.org", 0.03, ["203.0.113.10", "example.com", "localhost"]),
]
COUNTRIES = ["US", "US", "US", "DE", "DE", "BR", "CN", "CN", "IN", "FR", "GB", "NL", "JP", "SG", "-"]
MARKER = "<%JSON:apache_access%> "
IP_POOLS = [
    # (weight, generator, client profile) - mix of crawlers, clouds, ISPs and a few IPv6 clients
    (0.18, lambda r: f"66.249.{r.randint(64, 79)}.{r.randint(1, 254)}", "googlebot"),      # Google
    (0.10, lambda r: f"173.255.{r.randint(160, 163)}.{r.randint(1, 254)}", "impostor"),    # Clouvider
    (0.12, lambda r: f"52.{r.randint(0, 95)}.{r.randint(0, 255)}.{r.randint(1, 254)}", "scraper"),  # Amazon
    (0.08, lambda r: f"157.55.39.{r.randint(1, 254)}", "bingbot"),                         # Microsoft (bing)
    (0.07, lambda r: f"40.77.{r.randint(160, 190)}.{r.randint(1, 254)}", "azure"),          # Microsoft
    (0.06, lambda r: f"85.{r.randint(200, 230)}.{r.randint(0, 255)}.{r.randint(1, 254)}", "people"),
    (0.08, lambda r: f"2a01:4f8:{r.randint(0, 0xfff):x}:{r.randint(0, 0xffff):x}::{r.randint(1, 0xffff):x}", "mismatch"),
    (0.05, lambda r: f"2001:4860:4801:{r.randint(0, 0xff):x}::{r.randint(1, 0xff):x}", "googlebot"),
    (0.03, lambda r: r.choice(["116.203.166.180", "100.25.124.88", "107.22.250.51"]), "monitor"),  # known hosts
    (0.07, lambda r: "45.148.10.77", "scraper"),                                           # one address, flooding
    (0.05, lambda r: f"47.82.11.{r.randint(1, 60)}", "impostor"),                          # a /24 working together
    (0.11, lambda r: f"{r.randint(1, 223)}.{r.randint(0, 255)}.{r.randint(0, 255)}.{r.randint(1, 254)}", "people"),
]
GREASE = ['"Not_A Brand";v="24"', '"Not)A;Brand";v="8"', '"Not/A)Brand";v="99"']
GOOGLEBOT = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
GOOGLEBOT_MOBILE = ("Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/{v}.0.{b}.{p} Mobile Safari/537.36 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
BINGBOT = ("Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm) "
           "Chrome/116.0.1938.76 Safari/537.36")
CHROME = "Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v} {mobile}Safari/537.36"
DESKTOPS = ["Windows NT 10.0; Win64; x64", "Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10_15_7", "X11; Linux x86_64"]
SAFARI_MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/{v} Safari/605.1.15"
SAFARI_IOS = ("Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) "
              "Version/{v} Mobile/15E148 Safari/604.1")
FIREFOX = "Mozilla/5.0 ({os}; rv:{v}.0) Gecko/20100101 Firefox/{v}.0"
# Scrapers rotate through user agents copied from lists of real (often old) browsers.
OLD_LISTS = [CHROME.format(os=o, v=f"{v}.0.{b}.{p}", mobile="") for o, v, b, p in [
    ("Windows NT 10.0; Win64; x64", 120, 6099, 109), ("Windows NT 10.0; Win64; x64", 119, 6045, 160),
    ("Windows NT 6.1; Win64; x64", 109, 5414, 120), ("Macintosh; Intel Mac OS X 10_15_7", 118, 5993, 88),
    ("Windows NT 10.0; Win64; x64", 41, 2228, 0), ("X11; Linux x86_64", 74, 3729, 157)]]


def chrome_now(ts: float) -> int:
    return 131 + int((ts - 1731369600) // (28 * 86400))     # Chrome 131: 12 Nov 2024


def hints(r: random.Random, v: int, brand: str = "Google Chrome") -> str:
    brands = [f'"{brand}";v="{v}"', f'"Chromium";v="{v}"', r.choice(GREASE)]
    r.shuffle(brands)
    return ", ".join(brands)


def user_agent(r: random.Random, profile: str, ts: float) -> tuple[str, str]:
    """Returns (User-Agent, Sec-CH-UA) for a client of the given profile ("-" = no header)."""
    cur = chrome_now(ts)
    v = cur - (0 if r.random() < 0.7 else r.choice([1, 1, 2]))
    x = r.random()
    if profile == "googlebot":
        if x < 0.6:
            return GOOGLEBOT, "-"
        return GOOGLEBOT_MOBILE.format(v=cur, b=7000 + r.randint(0, 99), p=r.randint(1, 200)), "-"
    if profile == "bingbot":
        return BINGBOT, "-"
    if profile == "azure":
        return r.choice(["Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2; +https://openai.com/gptbot)",
                         BINGBOT]), "-"
    if profile == "impostor":   # claims to be Googlebot, or drives headless Chrome
        if x < 0.6:
            return GOOGLEBOT, "-"
        ua = CHROME.format(os=DESKTOPS[0], v=f"{cur}.0.0.0", mobile="")
        return ua, hints(r, cur, "HeadlessChrome") if x < 0.8 else hints(r, cur)
    if profile == "scraper":    # cloud hosts copying browser user agents, no client hints
        if x < 0.25:
            return r.choice(["python-requests/2.32.3", "Go-http-client/2.0", "Scrapy/2.13.3 (+https://scrapy.org)"]), "-"
        if x < 0.40:
            return r.choice(OLD_LISTS), "-"
        if x < 0.45:
            return "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", "-"
        os_ = r.choice(DESKTOPS)
        return CHROME.format(os=os_, v=f"{r.randint(cur - 30, cur)}.0.0.0", mobile=""), "-"
    if profile == "mismatch":   # headless browsers with a spoofed User-Agent but their real hints
        if x < 0.45:
            return CHROME.format(os=DESKTOPS[0], v=f"{cur}.0.0.0", mobile=""), hints(r, cur - r.randint(3, 12))
        if x < 0.75:
            return SAFARI_MAC.format(v="26.1"), hints(r, cur - 2)
        if x < 0.85:
            return FIREFOX.format(os="Windows NT 10.0; Win64; x64", v=cur + 1), hints(r, cur)
        return "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)", "-"
    if profile == "monitor":
        return r.choice(["curl/8.5.0", "Go-http-client/1.1", "UptimeRobot/2.0 (http://www.uptimerobot.com/)"]), "-"
    # people: mostly real browsers, plus a few clumsy fakes from home connections
    if x < 0.34:
        return CHROME.format(os=r.choice(DESKTOPS), v=f"{v}.0.0.0", mobile=""), hints(r, v)
    if x < 0.46:
        return CHROME.format(os="Linux; Android 10; K", v=f"{v}.0.0.0", mobile="Mobile "), hints(r, v)
    if x < 0.56:
        return CHROME.format(os=DESKTOPS[0], v=f"{v}.0.0.0", mobile="") + f" Edg/{v}.0.0.0", hints(r, v, "Microsoft Edge")
    if x < 0.70:
        return SAFARI_IOS.format(v=r.choice(["26.1", "26.0", "18.6"])), "-"
    if x < 0.78:
        return SAFARI_MAC.format(v=r.choice(["26.1", "18.6"])), "-"
    if x < 0.88:
        fv = cur + 2 - r.choice([0, 0, 1])
        return FIREFOX.format(os=r.choice(["Windows NT 10.0; Win64; x64", "X11; Linux x86_64"]), v=fv), "-"
    if x < 0.92:
        return ("Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) "
                f"SamsungBrowser/28.0 Chrome/{v - 6}.0.0.0 Mobile Safari/537.36"), hints(r, v - 6, "Samsung Internet")
    if x < 0.96:
        return CHROME.format(os=r.choice(DESKTOPS), v=f"{v}.0.0.0", mobile=""), "-"   # stripped hints: flagged
    return CHROME.format(os="Linux; Android 13; Pixel 7", v=f"{v}.0.0.0", mobile="Mobile "), "-"
LISTS = ["dev@httpd.apache.org", "users@kafka.apache.org", "dev@spark.apache.org", "commits@airflow.apache.org"]


def rand_id(r: random.Random) -> str:
    return "".join(r.choice(string.ascii_lowercase + string.digits) for _ in range(32))


def make_request(r: random.Random):
    """Returns (uri, query, base_ms, bytes)."""
    x = r.random()
    if x < 0.30:
        tid = rand_id(r)
        return "/api/thread.json", f"?id={tid}&find_parent=true", 25, r.randint(2000, 60000)
    if x < 0.45:
        return "/api/email.json", f"?id={rand_id(r)}", 12, r.randint(1500, 20000)
    if x < 0.55:
        lst = r.choice(LISTS)
        return "/api/stats.json", f"?list={lst.split('@')[0]}&domain={lst.split('@')[1]}", 180, r.randint(10000, 400000)
    if x < 0.62:
        return f"/thread/{rand_id(r)}", "", 3, r.randint(1500, 4000)
    if x < 0.70:
        return "/api/preferences.json", "", 4, r.randint(300, 1200)
    if x < 0.76:
        return "/api/mbox.lua", f"?list={r.choice(LISTS)}&date=2026-{r.randint(1, 11):02d}", 900, r.randint(50000, 5000000)
    if x < 0.82:
        return "/list.html", f"?{r.choice(LISTS)}", 2, r.randint(2000, 3000)
    if x < 0.90:
        return r.choice(["/js/ponymail.js", "/css/scaffolding.css", "/images/logo.png", "/favicon.ico"]), "", 0.4, r.randint(500, 90000)
    if x < 0.96:
        return "/", "", 1, 2300
    return f"/api/oauth.json", "", 60, 400


def pick_weighted(r: random.Random, items):
    x = r.random()
    acc = 0.0
    for w, *item in items:
        acc += w
        if x <= acc:
            return item[0] if len(item) == 1 else item
    item = items[-1][1:]
    return item[0] if len(item) == 1 else item


def entry(r: random.Random, ts: float, with_hints: bool = True) -> str:
    uri, query, base_ms, nbytes = make_request(r)
    servername, hosts = pick_weighted(r, [(w, v, h) for v, w, h in VHOSTS])
    vhost = r.choice(hosts)
    gen, profile = pick_weighted(r, IP_POOLS)
    ip = gen(r)
    ua, ch = user_agent(r, profile, ts)
    dur_us = max(50, int(base_ms * 1000 * math.exp(r.gauss(0, 0.6))))
    x = r.random()
    status = 200
    if x < 0.04:
        status = 304
        nbytes = 0
    elif x < 0.07:
        status = 404
        nbytes = 196
    elif x < 0.075:
        status = 500
        nbytes = 530
        dur_us *= 4
    elif x < 0.08:
        status = 302
    method = "POST" if uri == "/api/oauth.json" else ("HEAD" if r.random() < 0.01 else "GET")
    stamp = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(ts))
    e = {
        "time": stamp, "client_ip": ip, "duration": dur_us, "status": status,
        "request": uri + query, "uri": uri, "remote_user": "-", "query_string": query,
        "document": f"proxy:http://localhost:8080{uri}{query}", "bytes": nbytes,
        "request_method": method, "https_protocol": "-", "referer": f"https://{vhost}/",
        "useragent": ua, "sec_ch_ua": ch,
        "sec_ch_ua_platform": "-", "sec_ch_ua_mobile": "-",
        "vhost": vhost, "servername": servername, "geo_country": r.choice(COUNTRIES),
        "port": 443, "protocol": r.choice(["HTTP/1.1", "HTTP/1.1", "HTTP/2.0"]),
    }
    return servername, MARKER + json.dumps(e)


def diurnal(ts: float) -> float:
    hour = time.localtime(ts).tm_hour + time.localtime(ts).tm_min / 60
    return 0.55 + 0.45 * math.sin((hour - 8) / 24 * 2 * math.pi)


def log_path(directory: str, servername: str) -> str:
    return os.path.join(directory, f"{servername}_access.log")


def write_today(directory: str, per_day: int, r: random.Random):
    """Writes today's traffic so far, one file per virtual host."""
    now = time.time()
    lt = time.localtime(now)
    midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    wanted = int(per_day * (now - midnight) / 86400)
    stamps = []
    while len(stamps) < wanted:
        ts = r.uniform(midnight, now)
        if r.random() < diurnal(ts):
            stamps.append(ts)
    stamps.sort()
    files: dict[str, list[str]] = {}
    for ts in stamps:
        servername, line = entry(r, ts)
        files.setdefault(servername, []).append(line)
    for servername, lines in files.items():
        path = log_path(directory, servername)
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        print(f"wrote {path} ({len(lines)} lines)")


def live(directory: str, rate: float, rotate_every: float, r: random.Random):
    last_rotate = time.time()
    handles: dict[str, object] = {}
    print(f"appending ~{rate}/s to {directory}" + (f", rotating every {rotate_every}s" if rotate_every else ""))
    try:
        while True:
            t0 = time.time()
            n = int(rate * diurnal(t0) * 2 * (0.7 + 0.6 * r.random()))
            if r.random() < 0.02:
                n *= 6  # burst
            for _ in range(n):
                servername, line = entry(r, t0 - r.random() * 0.5)
                fh = handles.get(servername)
                if fh is None:
                    fh = handles[servername] = open(log_path(directory, servername), "a", buffering=1)
                fh.write(line + "\n")
            if rotate_every and t0 - last_rotate > rotate_every:
                for servername, fh in handles.items():
                    path = log_path(directory, servername)
                    os.rename(path, path + ".1")
                    # Apache keeps writing to the old file until its graceful restart is done.
                    fh.write(entry(r, time.time())[1] + "\n")
                    fh.close()
                handles.clear()
                last_rotate = t0
                print("rotated")
            time.sleep(max(0.0, 1.0 - (time.time() - t0)))
    except KeyboardInterrupt:
        pass


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", required=True, help="directory to write the .log files into")
    ap.add_argument("--today", action="store_true", help="write today's traffic so far, replacing the files")
    ap.add_argument("--per-day", type=int, default=20000, help="requests in a full day, for --today")
    ap.add_argument("--live", action="store_true", help="keep appending new entries until interrupted")
    ap.add_argument("--rate", type=float, default=20.0, help="average requests per second, for --live")
    ap.add_argument("--rotate-every", type=float, default=0, help="seconds between simulated rotations")
    ap.add_argument("--seed", type=int, default=None)
    args = ap.parse_args()
    r = random.Random(args.seed)
    os.makedirs(args.dir, exist_ok=True)
    if args.today:
        write_today(args.dir, args.per_day, r)
    if args.live:
        live(args.dir, args.rate, args.rotate_every, r)


if __name__ == "__main__":
    main()
