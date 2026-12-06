"""YAML configuration for the client and the server.

Both programs work the same way: a dictionary of defaults is defined here, the YAML
file is laid over it, and the result is handed around as a `Config` whose keys can be
read as attributes (`cfg.logs.directories`). A key in the file that the defaults do not
know about is reported, since it is nearly always a typo.
"""

from __future__ import annotations

import copy
import logging
import os
import socket

import yaml

log = logging.getLogger("churn.config")

DEFAULT_DATA_DIR = "/opt/churn/data"

CLIENT_DEFAULTS: dict = {
    # Where the server lives. Clients only ever talk to this one address.
    "server": {
        "url": "https://churn.apache.org",
        "timeout": 15,          # seconds before a request to the server is given up on
        "verify_tls": True,     # set to a CA bundle path, or false for a lab setup
    },
    # Name shown in the dashboard. Empty means "use this machine's full host name".
    "name": "",
    # Keys, read positions and the spool of unsent packets live here.
    "data_dir": DEFAULT_DATA_DIR,
    "logs": {
        # Every directory is scanned for files matching `pattern`. A directory that
        # does not exist on this machine is skipped without complaint.
        "directories": ["/var/log/apache2", "/x1/logs"],
        "pattern": "*.log",
        "recursive": False,
        "rescan_interval": 30,          # seconds between looking for new log files
        "poll_interval": 1.0,           # seconds between reading new lines
        "rotation_drain_seconds": 120,  # keep reading a rotated file this long
        "max_line_bytes": 65536,        # longer lines are skipped as garbage
        "ignore_uris": [],              # skip requests whose URI contains any of these
    },
    "interval": 5,                      # seconds between packets
    "backfill": True,                   # send today's log contents once, after approval
    "limits": {
        "max_origins_per_packet": 5000,  # (site, IP, user agent) rows per packet
        "max_paths_per_packet": 5000,    # (site, IP, user agent, path) rows per packet; 0 sends none
        "max_uris_per_packet": 40,
        "max_hosts_per_packet": 30,
        "max_read_mb_per_poll": 32,      # per file, so one huge log can't starve the rest
    },
    "spool": {
        "max_age_hours": 24,
        "max_mb": 200,
    },
    "system": {
        "nic_exclude_prefixes": ["lo", "veth", "docker", "br-", "virbr"],
        "apache_process_names": ["apache2", "httpd"],
    },
    "register_retry_seconds": 30,       # how often a pending client asks again
    "log_level": "INFO",
}

SERVER_DEFAULTS: dict = {
    "listen": {
        "host": "127.0.0.1",
        "port": 8084,
    },
    # The address people and clients use. OAuth sends the browser back here.
    "public_url": "https://churn.apache.org",
    "data_dir": DEFAULT_DATA_DIR,
    # Skips the OAuth login and treats every visitor as root. The server refuses to
    # start with this on unless listen.host is a loopback address.
    "dev_login": False,
    "oauth": {
        "init_url": "https://oauth.apache.org/auth?state=%s&redirect_uri=%s",
        "callback_url": "https://oauth.apache.org/token?code=%s",
    },
    "retention": {
        "days": 30,          # 10-minute points and daily top lists
        "minute_hours": 48,  # 1-minute points and 10-minute top lists
        "raw_hours": 2,      # 5-second points
        "findings_days": 30,
    },
    "ingest": {
        "workers": 2,
        "queue_size": 4000,
        "max_packet_kb": 4096,       # compressed size as received
        "max_unpacked_mb": 64,
        "max_clock_skew": 300,       # seconds a packet's send time may differ from ours
        "flush_interval": 30,        # seconds between writing top-list tallies to disk
    },
    "registration": {
        "max_pending": 500,
        "pending_expire_days": 7,
    },
    "ipdata": {
        "directory": "",             # empty: <data_dir>/ipdata
        "pyasn_url": "https://infra-reports.apache.org/_assets/pyasn.dat",
        "asnames_url": "https://infra-reports.apache.org/_assets/asnames.json",
        "known_hosts_url": "https://svn.apache.org/repos/infra/infrastructure/trunk/dns/zones/ipdata.json",
        "max_age_days": 7,
        "refresh_check_hours": 6,
        # No AS may announce an IPv4 block wider than this. See README, "IP data".
        "min_ipv4_prefix": 8,
        "download_timeout": 60,
    },
    "tables": {
        "top_n": 25,
        "keep_ips_per_bucket": 500,
        "keep_ips_per_site": 50,
        "keep_ips_per_day": 5000,
        "keep_nets_per_site": 300,
        "keep_agents_per_site": 150,
        "keep_dims_per_site": 100,
        "keep_pairs_per_bucket": 500,
        "keep_pairs_per_day": 5000,
        "keep_paths_per_bucket": 500,
        "keep_paths_per_day": 5000,
    },
    "detection": {
        "enabled": True,
        "interval": 60,              # seconds between evaluations
        "window_minutes": 10,
        "resolve_after_minutes": 15,
        # Hard limits, as an average over the window.
        "requests_per_minute": {"ip": 300, "prefix": 1200, "asn": 3000},
        "mbytes_per_minute": {"ip": 200, "prefix": 500, "asn": 1000},
        # Comparison with the rest of the machine's traffic.
        "share_of_requests": {"ip": 0.10, "prefix": 0.20, "asn": 0.35},
        "share_min_total": 1000,     # ignore shares when the machine saw fewer requests
        "share_min_requests": 200,   # ...or the origin made fewer than this
        # Comparison with a busy, ordinary address: the one at this percentile of all
        # addresses by requests. (The median will not do: it is nearly always 1.)
        "typical_percentile": 95,
        "typical_multiple": 10,      # an IP this many times busier than that address
        "typical_floor": 5,          # no comparison if that address sent fewer requests than this
        "typical_min_requests": 200,
        "faked_min_requests": 50,
        "error_ratio": 0.8,          # mostly 4xx responses: probing or a broken scraper
        "error_min_requests": 200,
        "exempt_known_hosts": True,
        "exempt_asns": [],
    },
    "webhook": {
        "url": "",
        "min_interval_seconds": 30,  # never post more often than this
        "timeout": 10,
    },
    "log_level": "INFO",
}


class Config(dict):
    """A dict whose keys can also be read as attributes, recursively."""

    def __getattr__(self, name):
        try:
            value = self[name]
        except KeyError:
            raise AttributeError(name) from None
        return value

    def __setattr__(self, name, value):
        self[name] = value


def _wrap(value):
    if isinstance(value, dict):
        return Config({k: _wrap(v) for k, v in value.items()})
    return value


def _overlay(base: dict, extra: dict, path: str, unknown: list[str]) -> None:
    for key, value in extra.items():
        where = f"{path}.{key}" if path else str(key)
        if key not in base:
            unknown.append(where)
            continue
        if isinstance(base[key], dict) and isinstance(value, dict):
            _overlay(base[key], value, where, unknown)
        elif isinstance(base[key], dict) and value is not None:
            raise ValueError(f"{where} must be a mapping, not {type(value).__name__}")
        elif value is not None:
            base[key] = value


def load(path: str | None, defaults: dict) -> Config:
    """Reads a YAML file over the defaults. A missing file means "all defaults"."""
    merged = copy.deepcopy(defaults)
    if path:
        if not os.path.isfile(path):
            raise FileNotFoundError(f"configuration file {path} does not exist")
        with open(path, encoding="utf-8") as handle:
            data = yaml.safe_load(handle) or {}
        if not isinstance(data, dict):
            raise ValueError(f"{path} must contain a YAML mapping at the top level")
        unknown: list[str] = []
        _overlay(merged, data, "", unknown)
        for key in unknown:
            log.warning("%s: unknown setting %r ignored (check the spelling)", path, key)
    return _wrap(merged)


def load_client(path: str | None) -> Config:
    cfg = load(path, CLIENT_DEFAULTS)
    cfg.server.url = str(cfg.server.url).rstrip("/")
    if not cfg.name:
        cfg.name = fqdn()
    cfg.interval = max(1, int(cfg.interval))
    return cfg


def load_server(path: str | None) -> Config:
    cfg = load(path, SERVER_DEFAULTS)
    cfg.public_url = str(cfg.public_url).rstrip("/")
    if not cfg.ipdata.directory:
        cfg.ipdata.directory = os.path.join(cfg.data_dir, "ipdata")
    return cfg


def fqdn() -> str:
    """The full host name of this machine, the same way sg2.py works it out."""
    try:
        local = socket.gethostname()
        names = [a[3] for a in socket.getaddrinfo(local, None, 0, socket.SOCK_DGRAM, 0, socket.AI_CANONNAME) if a[3]]
        prefix = local + "."
        for name in names:
            if name.startswith(prefix):
                return name
        if names:
            return names[0]
    except OSError:
        pass
    return socket.getfqdn()


def setup_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, str(level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
