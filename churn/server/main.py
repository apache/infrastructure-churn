"""Entry point for the Churn server."""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import sys

from .. import __version__, config

log = logging.getLogger("churn.server")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="churn-server", description="Churn server: collector and dashboard.")
    parser.add_argument("--config", "-c", default=os.environ.get("CHURN_CONFIG", "/opt/churn/server.yaml"),
                        help="path to the server's YAML configuration (default: %(default)s)")
    parser.add_argument("--refresh-ipdata", action="store_true",
                        help="download fresh copies of the IP datasets, then exit")
    parser.add_argument("--version", action="version", version=f"churn-server {__version__}")
    args = parser.parse_args(argv)

    try:
        cfg = config.load_server(args.config)
    except (OSError, ValueError) as exc:
        print(f"churn-server: {exc}", file=sys.stderr)
        return 2
    config.setup_logging(cfg.log_level)

    # Imported late so that `--help` works on a machine without the server extras.
    from . import app as webapp
    from . import asn

    if args.refresh_ipdata:
        asn.IPData(cfg).refresh(force=True)
        return 0

    server = webapp.Server(cfg)
    if cfg.dev_login:
        log.warning("dev_login is ON: no login is required and every visitor is treated as root. "
                    "Never run a production server like this.")
    server.start_background()
    log.info("Churn server %s listening on %s:%s, data in %s",
             __version__, cfg.listen.host, cfg.listen.port, cfg.data_dir)
    try:
        serve(server.app, str(cfg.listen.host), int(cfg.listen.port))
    finally:
        server.shutdown()
    return 0


def serve(app, host: str, port: int) -> None:
    """Runs the application until SIGTERM or SIGINT.

    asfquart's own runx() is not used: besides serving, it watches every loaded
    source file and restarts the process when one changes. That is handy on a
    developer's laptop, but on a server it means a `git pull` restarts the collector
    halfway through an update. Restarts are systemd's job here.
    """
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    stop = asyncio.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)
    try:
        loop.run_until_complete(app.run_task(host=host, port=port, debug=False, shutdown_trigger=stop.wait))
    finally:
        pending = [task for task in asyncio.all_tasks(loop) if not task.done()]
        for task in pending:
            task.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.run_until_complete(loop.shutdown_asyncgens())
        asyncio.set_event_loop(None)
        loop.close()


if __name__ == "__main__":
    sys.exit(main())
