"""The web side of the Churn server.

Two very different audiences use it:

  * Clients post signed packets to /api/client/*. They are never asked to log in;
    their signature is their identity.
  * Admins use everything else through a browser. Every one of those routes demands
    an ASF OAuth session that carries root access, and nothing less will do.

The event loop that serves both is kept deliberately idle. Handling a packet here
means reading it and putting it on a queue (see ingest.py), and anything that reads
a database is pushed onto a thread.
"""

from __future__ import annotations

import asyncio
import functools
import ipaddress
import logging
import os
import threading
import time

import asfquart
import asfquart.auth
import asfquart.generics
import asfquart.session
import quart

from .. import __version__, wire
from . import asn, ingest, queries, registry as reg

log = logging.getLogger("churn.server.app")

STATIC_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "static")

# Nothing on a dashboard page may come from, or go to, anywhere but this server.
SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Permissions-Policy": "geolocation=(), camera=(), microphone=()",
}


class QuietClientPosts(logging.Filter):
    """Keeps accepted client packets out of the access log.

    A hundred clients make twenty of those requests a second. Logging each one would
    bury everything else in the journal; refused ones are still logged.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        return not (wire.PATH_DATA in message and " 202 " in message)


def is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Server:
    """Holds the long-lived pieces and builds the application around them."""

    def __init__(self, cfg):
        self.cfg = cfg
        if cfg.dev_login and not is_loopback(str(cfg.listen.host)):
            raise SystemExit(
                "dev_login is on but listen.host is not a loopback address. dev_login lets anyone who "
                "can reach the port in as root, so the server refuses to start like this.")
        os.makedirs(cfg.data_dir, exist_ok=True)
        self.registry = reg.Registry(
            os.path.join(cfg.data_dir, "registry.json"),
            int(cfg.registration.max_pending), float(cfg.registration.pending_expire_days))
        self.ipdata = asn.IPData(cfg)
        self.live = ingest.LiveState()
        self.notifier = ingest.Notifier(cfg)
        self.pool = ingest.IngestPool(cfg, self.registry, self.ipdata, self.live, self.notifier)
        self.started = time.time()
        self.stopping = threading.Event()
        self.max_skew = float(cfg.ingest.max_clock_skew)
        self.app = self._build()

    # -- lifecycle -----------------------------------------------------------------

    def start_background(self) -> None:
        # Load whatever IP data is already on disk before taking packets, so the first
        # ones are not filed as "unknown network". Downloading can wait for a thread.
        self.ipdata.load()
        self.pool.start()
        self.notifier.start()
        threading.Thread(target=self._housekeeping, name="churn-housekeeping", daemon=True).start()

    def _housekeeping(self) -> None:
        check_every = float(self.cfg.ipdata.refresh_check_hours) * 3600
        next_refresh = 0.0
        while not self.stopping.is_set():
            if time.monotonic() >= next_refresh:
                try:
                    self.ipdata.refresh()
                except Exception:
                    log.exception("IP data refresh failed")
                next_refresh = time.monotonic() + check_every
            try:
                self.registry.save()
            except OSError:
                log.exception("could not save the client registry")
            self.stopping.wait(30)

    def shutdown(self) -> None:
        if self.stopping.is_set():
            return
        self.stopping.set()
        log.info("stopping: flushing client databases")
        self.notifier.stop()
        self.pool.stop()
        self.registry.save(force=True)

    # -- helpers -------------------------------------------------------------------

    def _client_rows(self) -> list[tuple[str, str, str]]:
        return [(rec["id"], reg.display_name(rec), self.pool.db_path(rec["id"]))
                for rec in self.registry.by_status(reg.APPROVED, reg.SUSPENDED)]

    def _resolve_client(self, client_id: str) -> dict:
        record = self.registry.get(client_id)
        if record is None or record["status"] not in (reg.APPROVED, reg.SUSPENDED):
            quart.abort(404, "no such client")
        return record

    @staticmethod
    def _range() -> str:
        key = quart.request.args.get("range", queries.DEFAULT_RANGE)
        if key not in queries.RANGES:
            quart.abort(400, "unknown range")
        return key

    @staticmethod
    def _focus() -> queries.Focus | None:
        """The origin or user agent the dashboard is zoomed in on, if any."""
        try:
            return queries.parse_focus(quart.request.args.get("focus", ""))
        except ValueError:
            quart.abort(400, "unknown filter")

    # -- the application -----------------------------------------------------------

    def _build(self):  # noqa: C901 - one long list of routes
        cfg = self.cfg
        asfquart.generics.OAUTH_URL_INIT = cfg.oauth.init_url
        asfquart.generics.OAUTH_URL_CALLBACK = cfg.oauth.callback_url
        if not cfg.dev_login:
            asfquart.generics.OAUTH_CALLBACK_HOST = cfg.public_url
        # The app directory is where asfquart keeps the secret that signs session
        # cookies (apptoken.txt), so it has to be the data directory.
        app = asfquart.construct("churn", app_dir=cfg.data_dir, static_folder=None)
        app.config["MAX_CONTENT_LENGTH"] = int(cfg.ingest.max_packet_kb) * 1024
        app.logger.addFilter(QuietClientPosts())
        server = self

        def root_only(func):
            """Lets a request through only for a logged-in user with root access."""
            guarded = asfquart.auth.require({asfquart.auth.Requirements.root})(func)

            @functools.wraps(func)
            async def wrapper(*args, **kwargs):
                if cfg.dev_login:
                    # Development only. A request that arrived through a proxy is
                    # refused, in case this was ever left on behind Apache.
                    headers = quart.request.headers
                    if "X-Forwarded-For" in headers or "Forwarded" in headers or "X-Forwarded-Host" in headers:
                        return quart.Response("dev_login is not available through a proxy\n", status=403,
                                              content_type="text/plain; charset=utf-8")
                    return await func(*args, **kwargs)
                return await guarded(*args, **kwargs)

            return wrapper

        async def admin_name() -> str:
            if cfg.dev_login:
                return "dev"
            session = await asfquart.session.read()
            return (session.uid if session else None) or "unknown"

        def changes_state(func):
            """State-changing admin calls must come from the dashboard's own script."""
            @functools.wraps(func)
            async def wrapper(*args, **kwargs):
                if quart.request.headers.get("X-Churn-Admin") != "1":
                    return quart.jsonify(error="missing X-Churn-Admin header"), 400
                return await func(*args, **kwargs)
            return wrapper

        @app.after_request
        async def security_headers(response):
            for name, value in SECURITY_HEADERS.items():
                response.headers.setdefault(name, value)
            if quart.request.path.startswith("/api/"):
                response.headers["Cache-Control"] = "no-store"
            return response

        @app.after_serving
        async def stop_workers():
            await asyncio.to_thread(server.shutdown)

        # ---- clients -------------------------------------------------------------

        def remote_address() -> str:
            forwarded = quart.request.headers.get("X-Forwarded-For", "")
            if forwarded:
                return forwarded.split(",")[-1].strip()
            return quart.request.remote_addr or ""

        def signed_headers() -> tuple[str, int, str] | None:
            headers = quart.request.headers
            client_id = headers.get(wire.HEADER_CLIENT, "")
            signature = headers.get(wire.HEADER_SIGNATURE, "")
            try:
                seq = int(headers.get(wire.HEADER_SEQ, ""))
            except ValueError:
                return None
            if len(client_id) != 64 or not all(c in "0123456789abcdef" for c in client_id):
                return None
            if not signature or len(signature) > 400:
                return None
            return client_id, seq, signature

        def check_registration(client_id: str, seq: int, signature: str, body: bytes) -> dict:
            """Runs on a thread: proves the sender holds the key it claims."""
            if abs(time.time() * 1000 - seq) > server.max_skew * 1000:
                raise ValueError("the request's send time is too far from the server's clock")
            info = wire.unpack(body, 64 * 1024)
            pem = info.get("public_key")
            if not isinstance(pem, str) or len(pem) > 2000:
                raise ValueError("no public key")
            key = wire.load_public_key(pem)
            if wire.client_id(key) != client_id:
                raise ValueError("client id does not match the public key")
            if not wire.verify(key, wire.PATH_REGISTER, seq, body, signature):
                raise ValueError("bad signature")
            return info

        @app.route(wire.PATH_REGISTER, methods=["POST"])
        async def client_register():
            signed = signed_headers()
            if signed is None:
                return quart.jsonify(status="error", detail="missing or malformed headers"), 400
            client_id, seq, signature = signed
            body = await quart.request.get_data(cache=False, as_text=False, parse_form_data=False)
            try:
                info = await asyncio.to_thread(check_registration, client_id, seq, signature, body)
            except Exception as exc:
                return quart.jsonify(status="error", detail=str(exc)[:200]), 400
            try:
                record = server.registry.register(client_id, info["public_key"], info, remote_address())
            except OverflowError as exc:
                return quart.jsonify(status="error", detail=str(exc)), 429
            backfill = record["status"] == reg.APPROVED and server.registry.claim_backfill(client_id)
            return quart.jsonify(status=record["status"], backfill=bool(backfill))

        @app.route(wire.PATH_DATA, methods=["POST"])
        async def client_data():
            signed = signed_headers()
            if signed is None:
                return quart.jsonify(status="error", detail="missing or malformed headers"), 400
            client_id, seq, signature = signed
            status = server.registry.status(client_id)
            if status != reg.APPROVED:
                # Not approved: the packet is not even read, let alone stored.
                return quart.jsonify(status=status or "unknown"), 403
            body = await quart.request.get_data(cache=False, as_text=False, parse_form_data=False)
            if not server.pool.submit(client_id, seq, signature, body):
                return quart.jsonify(status="busy"), 503
            return quart.jsonify(status=reg.APPROVED), 202

        # ---- dashboard pages -----------------------------------------------------

        async def page_file(name: str):
            """One file of the dashboard itself.

            Browsers may keep a copy, but have to ask whether it is still current
            before using it (they get a short "not modified" answer when it is).
            Without this they would hold on to the old scripts for hours after an
            upgrade and show a dashboard that no longer matches the server.
            """
            response = await quart.send_from_directory(STATIC_DIR, name)
            response.cache_control.max_age = None
            response.cache_control.public = False
            response.cache_control.private = True
            response.cache_control.no_cache = True
            return response

        @app.route("/")
        @root_only
        async def index():
            return await page_file("index.html")

        @app.route("/static/<path:name>")
        @root_only
        async def static_file(name: str):
            return await page_file(name)

        @app.route("/api/me")
        @root_only
        async def me():
            return quart.jsonify(uid=await admin_name(), dev_login=bool(cfg.dev_login), version=__version__)

        # ---- dashboard data ------------------------------------------------------

        def overview_data() -> dict:
            now = time.time()
            clients = []
            for record in server.registry.by_status(reg.APPROVED, reg.SUSPENDED):
                client_id = record["id"]
                live = server.live.snapshot(client_id)
                last = live["last"] or {}
                span = max(1, last.get("span", 5))
                interval = int(record.get("interval") or 5)
                seen = live["last_seen"] or record.get("last_seen") or 0
                counts = queries.cache.get(("fc", client_id), 20, lambda cid=client_id: queries.finding_counts(
                    server.pool.db_path(cid)))
                clients.append({
                    "id": client_id,
                    "name": reg.display_name(record),
                    "hostname": record.get("name", ""),
                    "status": record["status"],
                    "online": bool(seen) and now - seen < max(30, interval * 6),
                    "last_seen": seen,
                    "version": record.get("version", ""),
                    "rps": round(last.get("r", 0) / span, 2) if last else None,
                    "bps": round(last.get("b", 0) / span, 1) if last else None,
                    "e4": round(last.get("e4", 0) / span, 2) if last else None,
                    "e5": round(last.get("e5", 0) / span, 2) if last else None,
                    "unique": last.get("u"),
                    "cpu": last.get("cpu"),
                    "mem": last.get("mem"),
                    "load": last.get("load"),
                    "rx": last.get("rx"),
                    "tx": last.get("tx"),
                    "recent": live["recent"],
                    "findings": counts,
                    "client_stats": last.get("stats", {}),
                    "rejected": live["rejected"],
                    "reject_reason": live["reject_reason"],
                })
            return {
                "now": int(now),
                "clients": clients,
                "pending": len(server.registry.by_status(reg.PENDING)),
            }

        @app.route("/api/overview")
        @root_only
        async def overview():
            return quart.jsonify(await asyncio.to_thread(overview_data))

        @app.route("/api/series")
        @root_only
        async def series():
            range_key = self._range()
            client_id = quart.request.args.get("client", "all")
            site = quart.request.args.get("site", "")[:120]
            now = time.time()
            if client_id == "all":
                rows = self._client_rows()
                data = await asyncio.to_thread(
                    queries.cache.get, ("fleet", range_key), queries.ttl_for(range_key),
                    lambda: queries.fleet_series(rows, range_key, now))
            else:
                record = self._resolve_client(client_id)
                path = server.pool.db_path(client_id)
                interval = int(record.get("interval") or 5)
                data = await asyncio.to_thread(
                    queries.cache.get, ("series", client_id, site, range_key), queries.ttl_for(range_key),
                    lambda: queries.series(path, site, range_key, now, interval))
            return quart.jsonify(data)

        @app.route("/api/tables")
        @root_only
        async def tables():
            range_key = self._range()
            client_id = quart.request.args.get("client", "all")
            site = quart.request.args.get("site", "")[:120]
            top_n = int(cfg.tables.top_n)
            now = time.time()
            if client_id == "all":
                paths = [row[2] for row in self._client_rows()]
                site = ""
            else:
                self._resolve_client(client_id)
                paths = [server.pool.db_path(client_id)]
            if not paths:
                return quart.jsonify(queries.finish_tables(queries.raw_tables("", "", range_key, now, top_n), top_n))
            ttl = max(10.0, queries.ttl_for(range_key)) * (3 if client_id == "all" else 1)
            data = await asyncio.to_thread(
                queries.cache.get, ("tables", client_id, site, range_key), ttl,
                lambda: queries.tables(paths, site, range_key, now, top_n))
            return quart.jsonify(data)

        @app.route("/api/origins")
        @root_only
        async def origins():
            """One list of where requests come from, in the order the dashboard asks for."""
            range_key = self._range()
            args = quart.request.args
            client_id = args.get("client", "all")
            site = args.get("site", "")[:120]
            level = args.get("level", "ips")
            sort = args.get("sort", "reqs")
            order = args.get("order", "desc")
            if level not in queries.ORIGIN_LEVELS:
                quart.abort(400, "unknown level")
            if sort not in queries.ORIGIN_SORTS or order not in ("asc", "desc"):
                quart.abort(400, "unknown sort order")
            focus = self._focus()
            top_n = int(cfg.tables.top_n)
            now = time.time()
            if client_id == "all":
                paths = [row[2] for row in self._client_rows()]
                site = ""
            else:
                self._resolve_client(client_id)
                paths = [server.pool.db_path(client_id)]
            ttl = max(10.0, queries.ttl_for(range_key)) * (3 if client_id == "all" else 1)
            data = await asyncio.to_thread(
                queries.cache.get, ("origins", client_id, site, range_key, level, sort, order, focus), ttl,
                lambda: queries.origins(paths, site, range_key, now, level, sort, order == "desc", top_n,
                                        server.ipdata, focus))
            return quart.jsonify(data)

        @app.route("/api/focus")
        @root_only
        async def focus_activity():
            """Everything about one origin or one user agent: the zoomed-in view."""
            range_key = self._range()
            args = quart.request.args
            client_id = args.get("client", "all")
            site = args.get("site", "")[:120]
            focus = self._focus()
            if focus is None:
                quart.abort(400, "no filter given")
            top_n = int(cfg.tables.top_n)
            now = time.time()
            if client_id == "all":
                clients = self._client_rows()
                site = ""
            else:
                record = self._resolve_client(client_id)
                clients = [(client_id, reg.display_name(record), server.pool.db_path(client_id))]
            ttl = max(10.0, queries.ttl_for(range_key)) * (3 if client_id == "all" else 1)
            data = await asyncio.to_thread(
                queries.cache.get, ("focus", client_id, site, range_key, focus), ttl,
                lambda: queries.focus_activity(clients, site, range_key, now, focus, top_n, server.ipdata))
            return quart.jsonify(data)

        @app.route("/api/sites")
        @root_only
        async def sites():
            # Only the sites that had requests in the period being looked at.
            client_id = quart.request.args.get("client", "")
            range_key = self._range()
            self._resolve_client(client_id)
            return quart.jsonify(range=range_key, sites=await asyncio.to_thread(
                queries.sites, server.pool.db_path(client_id), range_key, time.time()))

        def findings_data(client_id: str, active_only: bool) -> list[dict]:
            rows = []
            for cid, name, path in self._client_rows():
                if client_id not in ("all", cid):
                    continue
                for finding in queries.findings(path, active_only):
                    finding["client"] = cid
                    finding["client_name"] = name
                    rows.append(finding)
            rows.sort(key=lambda f: (f["active"], f["last_seen"]), reverse=True)
            return rows[:1000]

        @app.route("/api/findings")
        @root_only
        async def findings():
            client_id = quart.request.args.get("client", "all")
            active_only = quart.request.args.get("state", "active") == "active"
            rows = await asyncio.to_thread(
                queries.cache.get, ("findings", client_id, active_only), 10,
                lambda: findings_data(client_id, active_only))
            return quart.jsonify(findings=rows)

        # ---- administration ------------------------------------------------------

        def public_record(record: dict) -> dict:
            out = {k: v for k, v in record.items() if k != "public_key"}
            out["fingerprint"] = wire.fingerprint(record["id"])
            out["display_name"] = reg.display_name(record)
            return out

        def admin_data() -> dict:
            approved = []
            for record in server.registry.by_status(reg.APPROVED, reg.SUSPENDED):
                row = public_record(record)
                live = server.live.snapshot(record["id"])
                row["last_seen"] = live["last_seen"] or record.get("last_seen") or 0
                row["packets"] = live["packets"]
                row["rejected"] = live["rejected"]
                row["reject_reason"] = live["reject_reason"]
                row["db_bytes"] = queries.file_size(server.pool.db_path(record["id"]))
                approved.append(row)
            return {
                "approved": approved,
                "pending": [public_record(r) for r in server.registry.by_status(reg.PENDING)],
                "denied": [public_record(r) for r in server.registry.by_status(reg.DENIED)],
            }

        @app.route("/api/admin/clients")
        @root_only
        async def admin_clients():
            return quart.jsonify(await asyncio.to_thread(admin_data))

        TRANSITIONS = {
            "approve": ((reg.PENDING, reg.DENIED), reg.APPROVED),
            "deny": ((reg.PENDING,), reg.DENIED),
            "suspend": ((reg.APPROVED,), reg.SUSPENDED),
            "resume": ((reg.SUSPENDED,), reg.APPROVED),
        }

        @app.route("/api/admin/clients/<client_id>/<action>", methods=["POST"])
        @root_only
        @changes_state
        async def admin_action(client_id: str, action: str):
            record = server.registry.get(client_id)
            if record is None:
                return quart.jsonify(error="no such client"), 404
            who = await admin_name()
            if action == "label":
                body = await quart.request.get_json(silent=True) or {}
                updated = await asyncio.to_thread(server.registry.set_label, client_id, str(body.get("label", "")))
                return quart.jsonify(client=public_record(updated))
            if action not in TRANSITIONS:
                return quart.jsonify(error="unknown action"), 404
            allowed_from, target = TRANSITIONS[action]
            if record["status"] not in allowed_from:
                return quart.jsonify(error=f"a {record['status']} client cannot be told to {action}"), 409
            updated = await asyncio.to_thread(server.registry.set_status, client_id, target, who)
            return quart.jsonify(client=public_record(updated))

        @app.route("/api/admin/clients/<client_id>", methods=["DELETE"])
        @root_only
        @changes_state
        async def admin_remove(client_id: str):
            record = server.registry.get(client_id)
            if record is None:
                return quart.jsonify(error="no such client"), 404
            purge = quart.request.args.get("purge") == "1"
            who = await admin_name()
            had_data = record["status"] in (reg.APPROVED, reg.SUSPENDED)
            await asyncio.to_thread(server.registry.remove, client_id, who)
            if had_data:
                # The database is closed (and deleted, if asked) by the worker that owns it.
                server.pool.forget(client_id, purge)
            return quart.jsonify(removed=client_id, purged=bool(purge and had_data))

        @app.route("/api/health")
        @root_only
        async def health():
            return quart.jsonify(
                version=__version__,
                uptime=int(time.time() - server.started),
                queue_depth=server.pool.depth(),
                packets_accepted=server.pool.accepted,
                packets_dropped_queue_full=server.pool.dropped_full,
                ipdata=server.ipdata.status(),
                webhook={"configured": bool(server.notifier.url), "sent": server.notifier.sent,
                         "failed": server.notifier.failed},
                clients={state: len(server.registry.by_status(state)) for state in reg.STATES},
            )

        return app
