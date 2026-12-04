# Changelog

What changed in Churn, newest release first. Each commit adds its own lines here.

## 0.1.0 (in progress)

### Project

- Set up as a uv project: one Python package, `churn`, with the server's extra
  dependencies (asfquart, pyasn) behind a `server` extra so that client machines do
  not install the web framework. Python is pinned to 3.13 in `.python-version`.
- YAML configuration for both halves (`churn/config.py`) with defaults for every
  setting and a warning for settings that are not recognised.
- The wire format both halves share (`churn/wire.py`): ECDSA P-384 keys, request
  signing and verification, gzip-compressed JSON packets with a size limit on
  unpacking, and the latency histogram.
- The design decisions the project was built from are recorded in
  `docs/bbq/2026-12-04-churn.md`.

### Client

- Follows Apache access logs (JSON per line, with or without the
  `<%JSON:apache_access%>` marker) in the configured directories, through daily
  rotation by rename, truncation, and restarts. Files are tracked by inode, a rotated
  file is drained before it is let go, and read positions are saved every 15 seconds
  and on shutdown.
- Counts requests per site (`servername`), per origin (site, address, user agent) and
  per path, Host header and country, and samples CPU, memory, load, network, disk
  and Apache's own processes.
- Sends one signed packet every five seconds. Older log entries are sent as
  one-minute tallies. Packets that cannot be delivered are spooled to disk (24 hours
  or 200 MB) and delivered when the server is back.
- Generates its key on first start, registers with the server and waits for approval
  before reading any logs. After the first approval it backfills what today's log
  files already contained, once.
