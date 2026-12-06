"""User agents: what each request claims to be, and whether that claim holds up.

Every request gets one verdict:

  browser  claims to be a browser, and nothing contradicts it
  bot      says what it is: a crawler, link preview, monitor, scanner or headless browser
  tool     an HTTP library or command-line tool (curl, python-requests, ...), or no user agent
  fake     the claim is contradicted, for one of the REASONS below
  other    not recognised (an app, or a bare "Mozilla/5.0")

The strongest evidence is the Sec-CH-UA request header (User-Agent Client Hints).
Every Chromium browser since version 89 (Chrome, Edge, Opera, Brave, Vivaldi,
Samsung Internet, ...) sends it on HTTPS requests, naming its real engine version.
Firefox and Safari never send it, and neither does any iOS browser, since they are
all Safari underneath. A scraper that copies a browser's User-Agent string seldom
gets this header right: it leaves it out, sends the one for a different version,
or sends it while claiming to be Safari or Firefox.

Without the header (old log lines, or plain HTTP) the remaining checks still apply.
Real Chrome 120+ only sends "reduced" user agents (version N.0.0.0, Windows 10.0,
macOS 10_15_7, Android "10; K"); versions are checked against the release calendar;
and declared crawlers from Google, Microsoft, Apple, Meta and Amazon must come from
those companies' own networks.
"""

from __future__ import annotations

import datetime as dt
import math
import re
import zlib

BROWSER, BOT, TOOL, FAKE, OTHER = range(5)
VERDICTS = ("browser", "bot", "tool", "fake", "other")

# (code, short label, explanation), in the order they are checked: a request gets the first that applies.
REASONS = (
    ("headless", "Headless Chrome",
     "Sec-CH-UA names HeadlessChrome: an automated browser posing as a normal one"),
    ("hints-mismatch", "Hints disagree",
     "Sec-CH-UA disagrees with the User-Agent: a different engine version, browser brand or platform"),
    ("hints-not-chromium", "Hints from non-Chromium",
     "Sec-CH-UA sent by a 'Firefox', 'Safari' or iOS browser, which never send it"),
    ("no-hints", "No client hints",
     "Claims Chrome, Edge or Opera 90+ over HTTPS, but without the Sec-CH-UA header those always send"),
    ("frozen", "Not a reduced UA",
     "Real Chrome 120+ reports version N.0.0.0, Windows 10.0, macOS 10_15_7 and Android \"10; K\""),
    ("future", "Unreleased version",
     "Browser version newer than any released so far"),
    ("outdated", "Ancient version",
     "Browser more than 5 years out of date, or one discontinued long ago"),
    ("inconsistent", "Inconsistent UA",
     "Version numbers inside the User-Agent contradict each other"),
    ("wrong-network", "Crawler off-network",
     "Declared crawler (Googlebot, bingbot, ...) not coming from its operator's network"),
)
R = {code: i for i, (code, _, _) in enumerate(REASONS)}

# AS numbers the big crawlers fetch from. Crawlers not listed here are not verified.
NETWORKS = {
    "google": frozenset({15169, 396982, 19527, 36040, 36492, 43515}),
    "microsoft": frozenset({8075, 8068, 8069, 8070, 8071, 8072, 8073, 8074, 3598, 12076}),
    "apple": frozenset({714, 6185}),
    "meta": frozenset({32934, 54115, 63293}),
    "amazon": frozenset({16509, 14618, 7224, 8987}),
}

# (lower-case token, name, network to verify against or None). First match wins.
_BOTS = [
    ("googlebot", "Googlebot", "google"),
    ("google-inspectiontool", "Google-InspectionTool", "google"),
    ("googleother", "GoogleOther", "google"),
    ("adsbot-google", "AdsBot-Google", "google"),
    ("mediapartners-google", "Mediapartners-Google", "google"),
    ("storebot-google", "Storebot-Google", "google"),
    ("apis-google", "APIs-Google", "google"),
    ("feedfetcher-google", "FeedFetcher-Google", "google"),
    ("google-read-aloud", "Google-Read-Aloud", "google"),
    ("google-safety", "Google-Safety", "google"),
    ("google favicon", "Google Favicon", "google"),
    ("bingbot", "bingbot", "microsoft"),
    ("bingpreview", "BingPreview", "microsoft"),
    ("msnbot", "msnbot", "microsoft"),
    ("adidxbot", "adidxbot", "microsoft"),
    ("microsoftpreview", "MicrosoftPreview", "microsoft"),
    ("applebot", "Applebot", "apple"),
    ("facebookexternalhit", "facebookexternalhit", "meta"),
    ("meta-externalagent", "meta-externalagent", "meta"),
    ("meta-externalfetcher", "meta-externalfetcher", "meta"),
    ("facebookbot", "FacebookBot", "meta"),
    ("amazonbot", "Amazonbot", "amazon"),
    ("headlesschrome", "HeadlessChrome", None),
    ("phantomjs", "PhantomJS", None),
    ("lighthouse", "Lighthouse", None),
    ("gptbot", "GPTBot", None),
    ("chatgpt-user", "ChatGPT-User", None),
    ("oai-searchbot", "OAI-SearchBot", None),
    ("claudebot", "ClaudeBot", None),
    ("claude-user", "Claude-User", None),
    ("claude-searchbot", "Claude-SearchBot", None),
    ("anthropic-ai", "anthropic-ai", None),
    ("perplexitybot", "PerplexityBot", None),
    ("perplexity-user", "Perplexity-User", None),
    ("ccbot", "CCBot", None),
    ("bytespider", "Bytespider", None),
    ("petalbot", "PetalBot", None),
    ("ahrefsbot", "AhrefsBot", None),
    ("ahrefssiteaudit", "AhrefsSiteAudit", None),
    ("semrushbot", "SemrushBot", None),
    ("mj12bot", "MJ12bot", None),
    ("dotbot", "DotBot", None),
    ("dataforseobot", "DataForSeoBot", None),
    ("blexbot", "BLEXBot", None),
    ("serpstatbot", "serpstatbot", None),
    ("barkrowler", "Barkrowler", None),
    ("yandex.com/bots", "YandexBot", None),
    ("yandexbot", "YandexBot", None),
    ("baiduspider", "Baiduspider", None),
    ("duckduckbot", "DuckDuckBot", None),
    ("duckassistbot", "DuckAssistBot", None),
    ("seznambot", "SeznamBot", None),
    ("sogou", "Sogou spider", None),
    ("exabot", "Exabot", None),
    ("mojeekbot", "MojeekBot", None),
    ("qwantbot", "Qwantbot", None),
    ("coccocbot", "coccocbot", None),
    ("naver.me/spd", "Yeti (Naver)", None),
    ("twitterbot", "Twitterbot", None),
    ("linkedinbot", "LinkedInBot", None),
    ("slackbot", "Slackbot", None),
    ("slack-imgproxy", "Slackbot", None),
    ("discordbot", "Discordbot", None),
    ("telegrambot", "TelegramBot", None),
    ("whatsapp", "WhatsApp", None),
    ("pinterest", "Pinterestbot", None),
    ("redditbot", "redditbot", None),
    ("mastodon", "Mastodon", None),
    ("ia_archiver", "Internet Archive", None),
    ("archive.org_bot", "Internet Archive", None),
    ("uptimerobot", "UptimeRobot", None),
    ("pingdom", "Pingdom", None),
    ("statuscake", "StatusCake", None),
    ("site24x7", "Site24x7", None),
    ("betteruptime", "Better Stack", None),
    ("better uptime", "Better Stack", None),
    ("censysinspect", "CensysInspect", None),
    ("zgrab", "zgrab", None),
    ("masscan", "masscan", None),
    ("nmap scripting engine", "Nmap", None),
    ("nuclei", "Nuclei", None),
    ("expanse", "Expanse", None),
    ("scrapy", "Scrapy", None),
    ("feedly", "Feedly", None),
    ("inoreader", "Inoreader", None),
    ("newsblur", "NewsBlur", None),
]

# (regex on the lower-case user agent, name)
_TOOLS = [(re.compile(p), name) for p, name in [
    (r"^curl/", "curl"),
    (r"^wget/", "Wget"),
    (r"^python-requests/", "python-requests"),
    (r"^python-urllib", "Python urllib"),
    (r"^python-httpx/", "httpx"),
    (r"aiohttp/", "aiohttp"),
    (r"^python/", "Python"),
    (r"^go-http-client/", "Go-http-client"),
    (r"okhttp/", "okhttp"),
    (r"^java/", "Java"),
    (r"^apache-httpclient/", "Apache-HttpClient"),
    (r"^axios/", "axios"),
    (r"^node-fetch", "node-fetch"),
    (r"^undici", "undici"),
    (r"^node$", "Node.js"),
    (r"^ruby", "Ruby"),
    (r"guzzlehttp/", "Guzzle"),
    (r"^php/", "PHP"),
    (r"^libwww-perl/", "libwww-perl"),
    (r"^lwp::", "libwww-perl"),
    (r"^postmanruntime/", "Postman"),
    (r"^insomnia/", "Insomnia"),
    (r"^httpie/", "HTTPie"),
    (r"^dart[/:]", "Dart"),
    (r"^deno/", "Deno"),
    (r"^reqwest", "reqwest"),
    (r"^faraday", "Faraday"),
    (r"^restsharp/", "RestSharp"),
    (r"windowspowershell/", "PowerShell"),
    (r"^winhttp", "WinHTTP"),
    (r"cfnetwork/", "Apple app (CFNetwork)"),
    (r"^dalvik/", "Android app (Dalvik)"),
]]

_GENERIC_BOT = re.compile(
    r"([A-Za-z][\w.\-]*?(?:bot|crawler|spider|slurp|scraper|fetcher|scanner|checker|archiver))(?![a-z])", re.I)
_PRODUCT = re.compile(r"([A-Za-z][\w.\-]{0,39})/\d")
_CHROME = re.compile(r"(?:Chrome|Chromium)/(\d+)(?:\.(\d+)\.(\d+)\.(\d+))?")
_FIREFOX = re.compile(r"Firefox/(\d+)")
_RV = re.compile(r"rv:(\d+)")
_VERSION = re.compile(r"Version/(\d+)")
_MSIE = re.compile(r"MSIE (\d+)")
_BRAND = re.compile(r'"([^"]*)"\s*;\s*v\s*=\s*"(\d+)')
_GREASE = re.compile(r"not.?a.?brand", re.I)
_PURE_CHROME = re.compile(
    r"^Mozilla/5\.0 \([^()]*\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/[\d.]+ (?:Mobile )?Safari/537\.36$")
_FORK_SKIP = {"Mozilla", "AppleWebKit", "Chrome", "Chromium", "Safari", "Version", "Mobile", "Gecko", "KHTML"}

# Release calendars: (date of a known release, its major version), one major every 4 weeks.
_CHROME_REF = (dt.date(2024, 11, 12), 131)
_FIREFOX_REF = (dt.date(2024, 11, 26), 133)
FUTURE_MARGIN = 4           # Canary / Nightly run up to ~3 versions ahead of stable
OUTDATED_MAJORS = 65        # about 5 years of releases

# Distinct user agents per client are estimated from a 63-bit sketch: each user agent
# sets one bit, chosen by a hash of its text. One word fits a SQLite INTEGER, so rows
# can be combined with a plain bitwise OR.
SKETCH_BITS = 63

_CHROMIUM, _GECKO, _WEBKIT, _OLD, _NONE = range(5)   # rendering engine a browser claims
_STRICT = frozenset(("Chrome", "Edge", "Opera"))     # always send Sec-CH-UA (v90+, HTTPS)


def _major(s: str, token: str) -> int:
    i = s.find(token)
    if i < 0:
        return 0
    j = i + len(token)
    k = j
    while k < len(s) and s[k].isdigit():
        k += 1
    return int(s[j:k]) if k > j else 0


def _os(s: str) -> str | None:
    if "Windows" in s:
        return "Windows"
    if "Android" in s:
        return "Android"
    if "CrOS" in s:
        return "Chrome OS"
    if "Macintosh" in s or "Mac OS X" in s:
        return "macOS"
    if "Linux" in s or "X11" in s:
        return "Linux"
    return None


def parse_hints(h: str) -> dict[str, int]:
    """'"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"' -> {brand: major}, GREASE dropped."""
    return {b: int(v) for b, v in _BRAND.findall(h) if not _GREASE.search(b)}


def distinct_estimate(mask: int) -> tuple[int, bool]:
    """Distinct user agents behind a sketch (linear counting). Returns (estimate, saturated).

    Accurate to within one or two up to about twenty user agents and within about 15%
    up to a hundred. Past roughly 150 the sketch is full and only says "a lot".
    """
    ones = (mask & ((1 << SKETCH_BITS) - 1)).bit_count()
    zeros = SKETCH_BITS - ones
    if zeros <= 1:
        return int(round(-SKETCH_BITS * math.log(1 / SKETCH_BITS))), True
    return int(round(-SKETCH_BITS * math.log(zeros / SKETCH_BITS))), False


def key_of(text: str) -> str:
    """The form a user agent string is stored and looked up in: its first 300 characters."""
    return text[:300] if len(text) > 300 else text


class UAClassifier:
    """Classifies (User-Agent, Sec-CH-UA, HTTPS) combinations; results are cached."""

    CACHE_MAX = 20_000

    def __init__(self, today: dt.date | None = None):
        self._cache: dict = {}
        self._day: dt.date | None = None
        self.tick(today)

    def tick(self, today: dt.date | None = None):
        today = today or dt.date.today()
        if today == self._day:
            return
        self._day = today
        self.chrome_now = _CHROME_REF[1] + (today - _CHROME_REF[0]).days // 28
        self.firefox_now = _FIREFOX_REF[1] + (today - _FIREFOX_REF[0]).days // 28
        # Safari's major version follows the year since Safari 26 (September 2025).
        self.safari_now = max(18, today.year - 2000 + (1 if today.month >= 9 else 0))
        self._cache.clear()

    def classify(self, ua: str, hints: str | None = None, secure: bool = True,
                 platform: str | None = None, mobile: str | None = None) -> tuple:
        """Returns (ua_key, family, agent, kind, reason, networks, sketch_mask).

        hints is None when the log has no sec-ch-ua field at all (then no hint checks apply),
        and "-" or "" when the field is there but the request had no such header. reason is
        an index into REASONS or -1; networks is the set of AS numbers a declared crawler
        must come from, else None.
        """
        key = (ua, hints, secure, platform, mobile)
        hit = self._cache.get(key)
        if hit is not None:
            return hit
        if len(self._cache) >= self.CACHE_MAX:
            self._cache.clear()
        ua_key = key_of(ua)
        family, agent, kind, reason, nets = self._classify(ua_key, hints, secure, platform, mobile)
        bit = zlib.crc32(ua_key.encode("utf-8", "replace")) % SKETCH_BITS
        hit = (ua_key, family, agent or family, kind, reason, nets, 1 << bit)
        self._cache[key] = hit
        return hit

    # -- the rules -------------------------------------------------------------------

    def _classify(self, s: str, hints, secure, platform, mobile):
        s = s.strip()
        if not s or s == "-":
            return "No user agent", None, TOOL, -1, None
        low = s.lower()
        for tok, name, net in _BOTS:
            if tok in low:
                return name, None, BOT, -1, NETWORKS.get(net) if net else None
        for rx, name in _TOOLS:
            if rx.search(low):
                return name, None, TOOL, -1, None
        if not s.startswith("Mozilla/") or "compatible" in low or "http" in low or "@" in s:
            m = _GENERIC_BOT.search(s)
            if m:
                return m.group(1)[:40], None, BOT, -1, None
        return self._browser(s, hints, secure, platform, mobile)

    def _browser(self, s: str, hints, secure, platform, mobile):
        ios = "iPhone" in s or "iPad" in s or "iPod" in s
        cm = _CHROME.search(s)
        cmajor = int(cm.group(1)) if cm else 0
        major = 0
        engine = _CHROMIUM
        outdated = inconsistent = False
        kind = BROWSER

        if ios:
            engine = _WEBKIT
            if "CriOS/" in s:
                family, major = "Chrome (iOS)", _major(s, "CriOS/")
            elif "FxiOS/" in s:
                family, major = "Firefox (iOS)", _major(s, "FxiOS/")
            elif "EdgiOS/" in s:
                family, major = "Edge (iOS)", _major(s, "EdgiOS/")
            elif "OPiOS/" in s or "OPT/" in s:
                family = "Opera (iOS)"
            elif "Version/" in s and "Safari/" in s:
                family, major = "Safari", _major(s, "Version/")
                outdated = 0 < major < 10
            elif "AppleWebKit" in s:
                family = "iOS app"            # in-app browser (WKWebView)
            else:
                family, kind, engine = "Other", OTHER, _NONE
        elif "Edg/" in s or "EdgA/" in s:
            family, major = "Edge", _major(s, "Edg/") or _major(s, "EdgA/")
        elif "Edge/" in s:
            family, major, engine, outdated = "Edge Legacy", _major(s, "Edge/"), _OLD, True
        elif "OPR/" in s or "OPT/" in s:
            family, major = "Opera", _major(s, "OPR/") or _major(s, "OPT/")
        elif "Opera Mini" in s or "OPiOS" in s:
            family, engine = "Opera Mini", _NONE   # pages are rendered on Opera's servers
        elif s.startswith("Opera/") or "Presto/" in s:
            family, engine, outdated = "Opera (Presto)", _OLD, True
        elif "SamsungBrowser/" in s:
            family, major = "Samsung Internet", _major(s, "SamsungBrowser/")
        elif "YaBrowser/" in s:
            family, major = "Yandex Browser", _major(s, "YaBrowser/")
        elif "UCBrowser/" in s or "UCWEB" in s:
            family, engine = "UC Browser", _NONE
        elif "Electron/" in s:
            family, kind, engine = "Electron app", OTHER, _NONE
        elif cm and "Android" in s and ("; wv)" in s or "Version/4.0" in s):
            family, major = "Android WebView", cmajor   # in-app browsers, Chinese OEM browsers
        elif "Firefox/" in s:
            family, major, engine = "Firefox", _major(s, "Firefox/"), _GECKO
            if cm:
                inconsistent = True
        elif cm:
            if _PURE_CHROME.match(s):
                family, major = "Chrome", cmajor        # also Brave, Vivaldi, Chromium
            else:
                fork = next((p for p in _PRODUCT.findall(s) if p not in _FORK_SKIP), None)
                family = fork or "Other Chromium"
        elif "Safari/" in s and "Version/" in s and "Macintosh" in s:
            family, major, engine = "Safari", _major(s, "Version/"), _WEBKIT
            outdated = 0 < major < 10
        elif "Safari/" in s and "Version/" in s and "Windows" in s:
            family, major, engine, outdated = "Safari (Windows)", _major(s, "Version/"), _OLD, True
        elif "Android" in s and "Version/" in s and "Safari/" in s:
            family, engine, outdated = "Android Browser", _OLD, True   # pre-Chrome stock browser
        elif "Trident/" in s or "MSIE " in s:
            m = _MSIE.search(s)
            family, engine = "Internet Explorer", _OLD
            major = int(m.group(1)) if m else 11
            outdated = major <= 10
        elif s.startswith("Mozilla/"):
            return "Other", None, OTHER, -1, None
        else:
            p = _PRODUCT.search(s)
            return (p.group(1) if p else s.split(" ", 1)[0][:40]) or "Other", None, OTHER, -1, None

        agent = f"{family} {major}" if major else family
        if kind != BROWSER:
            return family, agent, kind, -1, None
        reason = self._check(s, family, engine, cm, cmajor, major, ios, hints, secure, platform, mobile)
        if reason < 0 and inconsistent:
            reason = R["inconsistent"]
        if reason < 0 and outdated:
            reason = R["outdated"]
        return family, agent, BROWSER, reason, None

    def _check(self, s, family, engine, cm, cmajor, major, ios, hints, secure, platform, mobile) -> int:
        has_hints = hints is not None and hints not in ("", "-")
        if engine == _NONE:
            return -1
        if has_hints and engine != _CHROMIUM:
            return R["hints-not-chromium"]
        if engine == _CHROMIUM and not ios:
            if has_hints:
                r = self._check_hints(s, family, cmajor, parse_hints(hints), platform, mobile)
                if r >= 0:
                    return r
            elif hints is not None and secure and family in _STRICT and cmajor >= 90:
                return R["no-hints"]
            if family in ("Chrome", "Edge") and cmajor >= 120:
                if cm.group(2) is not None and (cm.group(2), cm.group(3), cm.group(4)) != ("0", "0", "0"):
                    return R["frozen"]
                if "Windows NT" in s and "Windows NT 10.0" not in s:
                    return R["frozen"]
                if "Mac OS X" in s and "Mac OS X 10_15_7" not in s:
                    return R["frozen"]
                if family == "Chrome" and "Android" in s and "Android 10; K)" not in s:
                    return R["frozen"]
            if cmajor:
                if cmajor > self.chrome_now + FUTURE_MARGIN:
                    return R["future"]
                if cmajor < self.chrome_now - OUTDATED_MAJORS:
                    return R["outdated"]
        elif engine == _GECKO:
            rv = _RV.search(s)
            if rv and major:
                r = int(rv.group(1))
                if r != major and not (r == 109 and 110 <= major <= 119):  # rv was frozen at 109 for 110-119
                    return R["inconsistent"]
            if major > self.firefox_now + FUTURE_MARGIN:
                return R["future"]
            if 0 < major < self.firefox_now - OUTDATED_MAJORS:
                return R["outdated"]
        elif engine == _WEBKIT and family == "Safari" and major > self.safari_now + 1:
            return R["future"]
        return -1

    def _check_hints(self, s, family, cmajor, brands, platform, mobile) -> int:
        bad = R["hints-mismatch"]
        if any("headless" in b.lower() for b in brands):
            return R["headless"]
        engine_v = brands.get("Chromium") or brands.get("Google Chrome")
        if family in _STRICT and engine_v is None:
            return bad
        if engine_v is not None and cmajor and engine_v != cmajor:
            return bad
        has_edge = any("Edge" in b for b in brands)
        has_opera = any("Opera" in b for b in brands)
        if family == "Edge" and not has_edge or family == "Opera" and not has_opera:
            return bad
        if family == "Chrome" and (has_edge or has_opera):
            return bad
        if platform and platform not in ("-", ""):
            p = platform.strip().strip('"')
            o = _os(s)
            if o and p and (o in ("Windows", "macOS", "Android") or p in ("Windows", "macOS")) and p != o:
                return bad
        if mobile in ("?0", "?1") and (mobile == "?1") != ("Mobile" in s):
            return bad
        return -1
