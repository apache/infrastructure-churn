"""Shared helpers for the tests.

Nothing here touches the network. The IP datasets are replaced by a small stand-in
with a handful of made-up prefixes, and log lines are built in the same shape Apache
writes them.
"""

from __future__ import annotations

import copy
import datetime as dt
import json

import pytest

from churn import config

# This file is shared by the client's and the server's tests, and the client's are
# also run on their own, without the server's dependencies installed. So nothing in
# here may import from churn.server. Helpers that need the server live in browsers.py.

MARKER = b"<%JSON:apache_access%> "


def log_line(when: float, ip: str = "192.0.2.10", status: int = 200, uri: str = "/index.html",
             site: str = "www.example.org", agent: str = "curl/8.5.0", duration: int = 1500,
             size: int = 1000, marker: bool = True, **extra) -> bytes:
    entry = {
        "time": dt.datetime.fromtimestamp(when, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+0000"),
        "client_ip": ip, "duration": duration, "status": status, "request": uri, "uri": uri,
        "remote_user": "-", "query_string": "", "bytes": size, "request_method": "GET",
        "https_protocol": "TLSv1.3", "referer": "-", "useragent": agent, "sec_ch_ua": "-",
        "sec_ch_ua_platform": "-", "sec_ch_ua_mobile": "-", "vhost": site, "servername": site,
        "geo_country": "DK", "port": 443, "protocol": "HTTP/1.1",
    }
    entry.update(extra)
    body = json.dumps(entry).encode()
    return (MARKER + body) if marker else body


class FakeIPData:
    """Answers like churn.server.asn.IPData, from a fixed table."""

    NETS = {"192.0.2.": (64500, "192.0.2.0/24"), "198.51.100.": (64501, "198.51.100.0/24"),
            "203.0.113.": (64502, "203.0.113.0/24")}
    NAMES = {64500: "EXAMPLE-ONE", 64501: "EXAMPLE-TWO", 64502: "EXAMPLE-THREE"}

    def lookup(self, address: str):
        for start, answer in self.NETS.items():
            if address.startswith(start):
                return answer
        return 0, address.rsplit(".", 1)[0] + ".0/24"

    def as_name(self, asn: int) -> str:
        return self.NAMES.get(asn, "Unrouted or unknown network")

    def known_host(self, address: str) -> str:
        return ""


@pytest.fixture
def client_cfg(tmp_path):
    cfg = config._wrap(copy.deepcopy(config.CLIENT_DEFAULTS))
    cfg.data_dir = str(tmp_path / "client")
    cfg.logs.directories = [str(tmp_path / "logs")]
    (tmp_path / "logs").mkdir()
    cfg.logs.rotation_drain_seconds = 0
    cfg.name = "web1.example.org"
    return cfg


@pytest.fixture
def server_cfg(tmp_path):
    cfg = config._wrap(copy.deepcopy(config.SERVER_DEFAULTS))
    cfg.data_dir = str(tmp_path / "server")
    (tmp_path / "server").mkdir()
    return cfg


@pytest.fixture
def ipdata():
    return FakeIPData()
