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

### Server

- asfquart application behind OAuth. Every page, asset and API call requires a login
  with root access; the legacy `oauth.apache.org` endpoints are used. Listens on
  loopback for Apache to proxy to. A `dev_login` switch for development is refused
  on non-loopback addresses and for proxied requests.
- Client registry with pending, approved, suspended and denied states, kept in
  `registry.json`. Admin actions: approve, deny, suspend, resume, rename, remove
  (keeping or deleting the stored data).
- Packets are accepted on the web loop and verified, unpacked and stored by worker
  threads. Replayed, forged and badly timed packets are refused, and the reason is
  shown per client and logged.
- One SQLite file per client. Time series at three levels of detail (5 seconds for
  2 hours, 1 minute for 48 hours, 10 minutes for 30 days) and top lists per
  10 minutes and per day, trimmed once a period has closed.
- IP data loaded the way `sg2.py` does it (pyasn routing table, AS names, ASF host
  list), including its rule that IPv4 announcements wider than a /8 are ignored and
  that unrouted addresses are grouped by their own /24 or /64.
- User agents are sorted into browser, bot, tool, faked and other, with the reason
  recorded for every faked one.
- Detection of origins (address, prefix, AS) with unusually many requests or bytes,
  an outsized share, many faked user agents or mostly error responses; findings open
  and close on their own and can be posted to a webhook.
- Started with its own runner instead of asfquart's `runx()`, so that changing source
  files does not restart a running server.

### Dashboard

- Five views: Fleet, Machine (optionally one site), Findings, Clients and Pending
  approvals, with periods from 15 minutes to 30 days, a table behind every chart,
  and light and dark themes.
- Hand-written JavaScript and canvas charts with no framework and no build step.
  Every asset is served by the Churn server itself, and a Content-Security-Policy
  forbids requests to any other host.
- Dashboard files are sent with `Cache-Control: no-cache`, so browsers pick up a new
  version on the next reload after an upgrade.

### Running it

- `bin/churn-launch` starts the server on a machine whose host name contains
  `churn-server` and the client everywhere else; `CHURN_ROLE` overrules the name.
- `systemd/churn.service` runs the launcher as root from `/opt/churn`.
- `churn.example.yaml` and `server.example.yaml` list every setting with its default
  and an explanation.

### Tests and tools

- `tools/genlog.py` writes realistic access logs for trying Churn out, including a
  flooding address and a group of clients with faked user agents.
- A pytest suite (108 tests) covering signing, log following, tallying, the path from
  a log line to a dashboard query, detection, the registry, the client's restart
  behaviour and the web layer's access rules. It uses no network.
- Fixed while writing the tests: a complete log line longer than `max_line_bytes`
  was still delivered; a clean client shutdown saved empty read positions, so the
  next start skipped whatever was logged in between; a backfill could read the wrong
  file if a rotation happened before it started; and two top lists (slowest paths,
  addresses with faked agents) were filtered on the wrong column.

### Documentation

- `README.md` explains what Churn is and how each part works, with diagrams of the
  client, the server, the path a request takes and the registration handshake.
- `RUNBOOK.md` has the procedures: installing the server and clients, approving,
  upgrading, backups, moving machines, and what to do for each kind of problem.
- The decision record notes that no ADRs were written for its candidates for now.

### Type checks and continuous integration

- mypy is part of the development tools and is configured in `pyproject.toml`. The
  23 complaints it had about the existing code are fixed, by adding the missing
  annotations and, in a few places, by making the code say what it means more
  plainly; nothing changes in behaviour.
- The tests are sorted into `tests/client/`, `tests/server/` and two shared files,
  and the client's tests no longer import anything from the server.
- Two GitHub Actions workflows, `Client` and `Server`, run the tests and the type
  checks when files in their part of the tree change. The client's jobs run without
  the server's dependencies installed, and one extra client job checks that the
  server still reads the packets the client builds.

### Origin lists, client types and site names

- The three lists of where requests come from (networks, prefixes, addresses) can
  be put in order by requests, by traffic, by the share of errors, or by client
  types, on the Fleet view and on the Machine view. Click a column heading to sort
  by it and click it again to turn the order around. The sorting is done by the
  server, through a new `/api/origins` call, so that each order shows its own top
  of the list.
- The order by client types uses a score per origin: +1.0 for each real browser
  request, 0.0 for a tool or script, -0.5 for a bot or crawler, -1.0 for a faked
  user agent, divided by the origin's requests. The lowest scores come first.
- The orders by errors and by client types leave out origins with fewer than 10
  requests in the period, and the card says so.
- A legend above the lists explains the colours of the client type bars.
- The address list can be grouped by /24 (IPv4) and /56 (IPv6), with the number of
  different addresses seen in each block.
- The address list runs across the full width, below networks and prefixes, to make
  room for a new Errors column. Its "By requests / By traffic / Faked agents" switch
  is gone; the column headings do that job now.
- The User agents section starts with a bar that shows each client type's share of
  the period, by requests or by traffic.
- The share an origin has of a period is now worked out against everything the
  machine served, not against what happened to be in the user agent lists.
- Fleet-wide origin lists look every listed origin up on every machine, so its
  figures are complete. The number of prefixes of a network and of addresses in a
  block is counted across machines instead of added up, which used to count the
  same prefix once per machine.
- The client takes the site name from `servername` only. It used to fall back to
  the Host header when a line had no `servername`, which let every invented Host
  header become a site in the dashboard's Site menu. Such lines are now filed under
  `(no servername)`, and the client logs one warning per log file.
- The Site menu only lists the sites that had requests in the period being looked
  at, so it follows the Period buttons. A site that is selected stays in the menu
  when it has gone quiet, marked as having no requests in the period. This also
  takes the names the old Host header fallback left behind out of the menu once
  their last request is older than the period, without waiting for them to expire.

### Looking at one origin or one user agent

- Every network, prefix, address and block in the origin lists, every user agent in
  the user agent lists and the origin of every finding has a looking glass. Clicking
  it narrows the Fleet or Machine view to that one thing: its totals, its activity
  over time, the sites or machines it was seen on, and for a network, prefix or
  block the prefixes and addresses it is made of.
- The filter is shown next to the Machine and Site menus with a × to clear it, and
  it is part of the page address.
- To make the filter worth having, the server now records which user agent each
  address sent. A filtered origin lists its user agents, and a filtered user agent
  lists the networks, prefixes and addresses that send it. A user agent can be
  looked at as one exact string or as everything read as the same agent.
- New settings `tables.keep_pairs_per_bucket` (500) and `tables.keep_pairs_per_day`
  (5000) bound how many of those pairs a closed period keeps. On top of them the
  three busiest pairs of every address and user agent still in the top lists stay.
  Expect each machine's file to grow; by how much has not been measured.
- Error responses and processing time are now counted per user agent as well.
- Existing data files get the new tables and columns the first time the server
  stores a packet for that machine. Nothing is recorded backwards: for the time
  before the upgrade a filtered page has no user agents per origin, no origins per
  user agent, and no errors or processing time per user agent.
- New API routes behind the same root-only login: `/api/focus`, and a `focus`
  parameter on `/api/origins`.
- A filtered page also lists the paths that were asked for, with requests,
  processing time, traffic and errors per path, for an origin and for a user agent
  alike. For this the client reports which address asked for which path with which
  user agent (new packet fields `paths` and `path_names`, new client setting
  `limits.max_paths_per_packet`, 5000; 0 switches it off), and the server keeps the
  busiest of those per period (`tables.keep_paths_per_bucket` 500,
  `tables.keep_paths_per_day` 5000) plus the most requested path of every listed
  address. The clients on the web servers have to be upgraded for the list to fill;
  an older client keeps working and its machines show an empty list. Packets get
  larger, and so does each machine's data file.

### Findings

- The "far above typical" rule no longer compares an address with the median
  address. On a web server the median address sends one request, so the rule fired
  for anything with 200 requests in the window and reported it as "345 times as
  busy as the typical address here, which sent 1 request". It now compares with the
  address at the 95th percentile and fires at ten times that; when even that
  address sent fewer than 5 requests the rule stays silent. Findings read "25 times
  as busy as a busy address here: 95% of addresses sent 12 requests or fewer".
- The settings `detection.median_multiple` and `detection.median_min_requests` are
  replaced by `typical_percentile` (95), `typical_multiple` (10),
  `typical_min_requests` (200) and `typical_floor` (5). The old names are ignored
  with a warning in the journal.
- The number of addresses the percentile is taken over comes from the unique-client
  count, not from the address list, which only holds the busiest addresses of a
  closed period and would put the percentile far too high right after a period ends.
