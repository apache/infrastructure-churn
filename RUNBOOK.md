# Churn runbook

This is the practical companion to the [README](README.md). The README explains how
Churn works; this file tells you what to type, in which order, and what to look at
when something is not right. It is written so that somebody who did not set Churn up
can still operate it.

Throughout, commands are run as root, and Churn lives in `/opt/churn`.

## Contents

- [Things that are true on every machine](#things-that-are-true-on-every-machine)
- [Installing the server](#installing-the-server)
- [Installing a client](#installing-a-client)
- [Approving, and the other things you do in the dashboard](#approving-and-the-other-things-you-do-in-the-dashboard)
- [Everyday checks](#everyday-checks)
- [Upgrading](#upgrading)
- [Changing configuration](#changing-configuration)
- [Backups, and moving things](#backups-and-moving-things)
- [When something is wrong: the server](#when-something-is-wrong-the-server)
- [When something is wrong: a client](#when-something-is-wrong-a-client)
- [Reference](#reference)

## Things that are true on every machine

The same checkout, the same systemd unit and the same start script go onto every
machine. What differs is one configuration file and the host name.

```
/opt/churn/                      the checkout
/opt/churn/bin/churn-launch      decides: server or client?
/opt/churn/churn.yaml            client configuration   (web servers)
/opt/churn/server.yaml           server configuration   (the Churn server)
/opt/churn/data/                 keys, state, stored data
/etc/systemd/system/churn.service
/etc/default/churn               optional: CHURN_ROLE=server or CHURN_ROLE=client
```

`churn-launch` starts the **server** when the machine's host name (short or fully
qualified) contains `churn-server`, and the **client** otherwise. The first line it
writes to the journal says which it chose:

```
churn-launch: host name says server; starting churn-server with /opt/churn/server.yaml
churn-launch: starting churn-client with /opt/churn/churn.yaml
```

If a machine's name does not fit that rule, create `/etc/default/churn` containing
`CHURN_ROLE=server` (or `client`) and restart the service.

### Getting the software onto a machine

1. Install uv, as root. Its installer puts the binary in `/root/.local/bin`, which is
   one of the places `churn-launch` looks.

   ```bash
   curl -LsSf https://astral.sh/uv/install.sh | sh
   ```

2. Put the checkout in `/opt/churn`, by `git clone`, by your configuration
   management, or by copying it. The repository contains `uv.lock`, which pins the
   exact version of every dependency, and `.python-version`, which pins Python 3.13.

3. Install the unit file.

   ```bash
   cp /opt/churn/systemd/churn.service /etc/systemd/system/
   ```

   ```bash
   systemctl daemon-reload
   ```

Do not enable the service yet. The next two sections cover what each kind of machine
needs first.

The first start on a machine downloads the dependencies (and Python 3.13, if the
system's Python is another version), so it needs outbound HTTPS to PyPI (pypi.org
and files.pythonhosted.org) and to github.com once. Later starts use what is already
there and work offline.

## Installing the server

You need a machine whose host name contains `churn-server`, a DNS name for the
dashboard (the default is `churn.apache.org`) and a TLS certificate for it.

### 1. Packages

```bash
apt install build-essential python3-dev apache2
```

The compiler and headers are needed because one dependency, `pyasn`, is built from
source during installation.

### 2. Configuration

```bash
cp /opt/churn/server.example.yaml /opt/churn/server.yaml
```

For a standard installation the only setting to check is `public_url`. It must be the
address people type into their browser, because the OAuth login sends them back
there. Everything else can stay as it is. The example file explains each setting.

### 3. A first start by hand

Before involving systemd, run it once in the foreground so that you see what
happens:

```bash
/opt/churn/bin/churn-launch
```

The first time, uv builds the environment, which takes a minute or so. Then you
should see lines like these:

```
churn.server.asn: downloading pyasn.dat from https://infra-reports.apache.org/_assets/pyasn.dat
churn.server.asn: pyasn.dat: 28.4 MiB
churn.server.asn: IP data loaded: routing table ready, 339 known hosts
churn.server: Churn server 0.1.0 listening on 127.0.0.1:8084, data in /opt/churn/data
```

The IP data comes from `infra-reports.apache.org` and `svn.apache.org`, so the server
needs outbound HTTPS to those two, and to `oauth.apache.org` for logins. Stop it
again with Ctrl-C.

### 4. Apache in front

Churn listens on the loopback address only and speaks plain HTTP. Apache provides
TLS and passes requests on.

```bash
a2enmod proxy proxy_http ssl headers
```

A virtual host along these lines, in `/etc/apache2/sites-available/churn.conf`:

```apache
<VirtualHost *:443>
    ServerName churn.apache.org

    SSLEngine on
    SSLCertificateFile    /etc/ssl/certs/churn.apache.org.pem
    SSLCertificateKeyFile /etc/ssl/private/churn.apache.org.key

    # Churn wants to know the name the visitor used, and that TLS was in play.
    ProxyPreserveHost On
    RequestHeader set X-Forwarded-Proto "https"

    ProxyPass        / http://127.0.0.1:8084/
    ProxyPassReverse / http://127.0.0.1:8084/

    # Clients post compressed packets of up to 4 MB (ingest.max_packet_kb).
    LimitRequestBody 8388608
</VirtualHost>

<VirtualHost *:80>
    ServerName churn.apache.org
    Redirect permanent / https://churn.apache.org/
</VirtualHost>
```

```bash
a2ensite churn && apachectl configtest && systemctl reload apache2
```

Two paths need to be reachable by the web servers without a login:
`/api/client/register` and `/api/client/data`. Churn handles that itself. If you
want to narrow it further, you can restrict those two paths in Apache to the address
ranges your web servers live in, but it is not required: nothing is stored from a
client nobody approved.

### 5. Start it for real

```bash
systemctl enable --now churn
```

```bash
journalctl -u churn -f
```

Open `https://churn.apache.org/`. You are sent to the ASF login and come back to an
empty Fleet view. If you get a "403" page instead, your account does not have root
access; Churn admits nobody else.

At the first login the journal shows one warning from asfquart about the OAuth code
being sent in the URL of a GET request. That belongs to the legacy OAuth endpoint
Churn is configured for, and is expected.

## Installing a client

On each web server, after the common steps above:

### 1. Configuration

```bash
cp /opt/churn/churn.example.yaml /opt/churn/churn.yaml
```

On most machines the file can stay untouched. The defaults send to
`https://churn.apache.org`, look for `*.log` in `/var/log/apache2` and `/x1/logs`,
and report under the machine's full host name. Change `logs.directories` if this
machine keeps its access logs somewhere else. The client needs outbound HTTPS to the
Churn server and to nothing else.

### 2. Start it

```bash
systemctl enable --now churn
```

```bash
journalctl -u churn -f
```

On the very first start the client creates its key and says so:

```
churn.client: generated a new client key in /opt/churn/data/client.key
churn.client: client id 4f1c...9a2e (fingerprint 4f1c:22ab:90de:7c31), reporting as 'web7.example.org'
churn.client: waiting for an admin to approve this client at https://churn.apache.org (Pending approvals; fingerprint 4f1c:22ab:90de:7c31)
```

It now asks the server every 30 seconds and does nothing else. It does not read any
logs until it has been approved.

### 3. Approve it

In the dashboard, open **Pending approvals**. Find the machine, check that the
fingerprint is the one from the client's log, and press **Approve**. Within half a
minute the client's journal continues:

```
churn.client: the server has approved this client
churn.client.tailer: following /var/log/apache2/www.example.org_access.log from byte 48211930
churn.client: backfill: reading 14 files, 212.6 MiB
churn.client: backfill: finished, 212.6 MiB read
```

The machine appears in the Fleet view straight away. Its history from earlier today
fills in over the next minutes as the backfill is delivered.

If you ever need the fingerprint again without searching the journal:

```bash
/opt/churn/.venv/bin/churn-client --show-id
```

(`/opt/churn/.venv` is the environment uv built at the first start. The commands in
it can be run directly.)

### Machines made from an image or a snapshot

A client's identity is the file `/opt/churn/data/client.key`. Two machines with the
same key look like one machine to the server, and their numbers get mixed together
while each makes the server reject part of what the other sends. If you build web
servers from an image, make sure `/opt/churn/data/` is **not** in the image, or
delete it on the new machine before Churn starts for the first time.

## Approving, and the other things you do in the dashboard

| You want to | Where | What happens |
|-------------|-------|--------------|
| let a new machine in | Pending approvals → Approve | data is accepted; today's logs are backfilled once |
| keep a machine out | Pending approvals → Deny | its key goes on the denied list and stays refused |
| undo a denial | Pending approvals → Denied → Approve after all | as if approved in the first place |
| let a denied machine ask again | Pending approvals → Denied → Forget | the key is forgotten; the next request shows up as pending |
| stop a machine's data for a while | Clients → Suspend | packets are refused; stored data stays and stays visible |
| take it back | Clients → Resume | packets are accepted again |
| give a machine a nicer name | Clients → Rename | only changes what the dashboard shows |
| get rid of a machine | Clients → Remove | you choose: keep the data file, or delete it |

A few things that are not obvious:

- **A suspended or removed client keeps running.** It notices it is no longer
  welcome, stops sending, and asks every 30 seconds whether that has changed. What
  it would have reported in the meantime is not kept for later. To really stop it,
  run `systemctl disable --now churn` on that machine.
- **Removing a client that is still running** makes it reappear under Pending
  approvals, because from the server's point of view it is a stranger again. Stop
  the client first if you want it gone for good, or deny it.
- **Removing with "keep the data file"** leaves
  `/opt/churn/data/clients/<client id>.sqlite` on disk, but the machine no longer
  appears in the dashboard. If the same key is approved again later, it picks its
  old file up again. The file is not cleaned out while its client is not on the
  list, so delete it by hand when you are sure.
- **Decommissioning a web server:** stop Churn on it, then Remove it in the
  dashboard and choose whether its history should go too.

## Everyday checks

Most of the time the dashboard itself tells you whether Churn is healthy.

- The top right corner says how many machines are reporting. A machine counts as
  reporting if a packet from it arrived in the last 30 seconds; otherwise the Fleet
  table shows it as "silent since ...".
- The **Client** column in the Fleet table shows the client's version and anything
  unusual about it: "backfilling", "catching up" (it has more log to read than it
  can keep up with at the moment), "3 spooled" (packets waiting on disk),
  "lines not understood" (log lines that were not valid JSON), "packets refused".
- The **Clients** tab shows when each machine was last heard from, how many packets
  were refused and why (hover over the count), and how much disk its data uses.
- `https://churn.apache.org/api/health`, opened in a browser where you are logged
  in, shows the queue depth, how old the IP data files are, and whether webhook
  deliveries are failing.

On any machine, the service state and the recent log:

```bash
systemctl status churn
```

```bash
journalctl -u churn --since "1 hour ago"
```

## Upgrading

Churn keeps no state in its code directory, so an upgrade is: new code, restart.

```bash
cd /opt/churn && git pull
```

```bash
systemctl restart churn
```

On start, uv compares the environment with `uv.lock` and installs what changed. If
`churn.service` itself changed, copy it to `/etc/systemd/system/` again and run
`systemctl daemon-reload` before restarting.

Upgrade the server before the clients. The server is written to keep accepting what
older clients send; the other way round is not promised.

What a restart costs:

- **Client restart.** It saves its position in every log file on the way down and
  continues from there. Nothing is lost and nothing is counted twice.
- **Server restart.** It writes its in-memory tallies to disk before exiting.
  Clients notice the server is gone, keep their packets in the spool, and deliver
  them when it is back. Those are the same five-second packets they would have sent
  anyway, so the charts show no gap afterwards. While the server is down the
  dashboard is, of course, unavailable.

After upgrading the server, reload the dashboard in your browser. Browsers check
with the server whether their copy of the scripts is current, so a normal reload is
enough.

## Changing configuration

Edit `/opt/churn/server.yaml` or `/opt/churn/churn.yaml` and restart the service.
There is no reload; a restart is cheap on both sides.

After the restart, look at the first lines in the journal. A setting that Churn does
not recognise is reported there, for example:

```
churn.config: /opt/churn/server.yaml: unknown setting 'detection.request_per_minute' ignored (check the spelling)
```

Some changes worth knowing how to make:

**The detection rules are too noisy, or too quiet.** They are in the `detection`
section of `server.yaml`. Raise `requests_per_minute` if legitimate crawlers keep
tripping it, or add their AS numbers to `exempt_asns`. Findings already on record
are not re-judged; open ones close on their own once the rule stops firing.

If "times as busy as a busy address here" fires too often, raise `typical_multiple`
(how many times busier than the 95th-percentile address) or `typical_percentile`
itself. These replace `median_multiple` and `median_min_requests`, which compared
against the median address and so, in practice, against a single request. A
`server.yaml` that still has the old two names starts fine: they are reported as
unknown settings in the journal and the new defaults apply.

**Sending findings to a chat channel.** Set `webhook.url` to an incoming-webhook
address. The server needs outbound HTTPS to that host.

**A machine has a health check that drowns out real traffic.** On that client, list
the path under `logs.ignore_uris`. Matching requests are skipped entirely.

**Keeping less history.** Lower the values in `retention`. Each client's file is
cleaned every ten minutes while that client is sending, and the next clean-up removes
what is now too old. The database files do not shrink on disk when rows are
deleted; the freed space is reused for new data. To actually give the space back,
see [the disk is filling up](#the-disk-is-filling-up).

## Backups, and moving things

### What is worth backing up

On the server, in `/opt/churn/data/`:

| File | Lose it and... | Back it up? |
|------|----------------|-------------|
| `registry.json` | every client is unknown again and has to be re-approved | yes |
| `clients/*.sqlite` | the history is gone | if you care about the history |
| `apptoken.txt` | everybody has to log in again; nothing else | not needed |
| `ipdata/` | it is downloaded again at the next start | no |

`registry.json` is small and is rewritten in one piece, so copying it at any time is
fine. The SQLite files are being written to constantly. Either stop the service
while you copy them, or use SQLite's own backup, which takes a consistent copy of a
live file:

```bash
sqlite3 /opt/churn/data/clients/<client id>.sqlite ".backup /backup/churn/<client id>.sqlite"
```

On a client, the only thing of lasting value is `/opt/churn/data/client.key`.

### Moving the server to another machine

1. Install Churn on the new machine as described above, but do not start it.
2. Stop it on the old machine: `systemctl stop churn`. Clients start spooling.
3. Copy `/opt/churn/data/` and `/opt/churn/server.yaml` to the new machine.
4. Start Churn on the new machine and point the DNS name (or the Apache proxy) at it.
5. Clients deliver what they spooled as soon as they can reach the name again. They
   hold up to 24 hours or 200 MB by default.

### Rebuilding a web server

If you keep `/opt/churn/data/client.key` across the rebuild, the server recognises
the machine and nothing needs to be approved again. Copy `client-state.json` as well
only if the log files survive the rebuild too; it holds the positions in them.

If the key is lost, the machine comes back as a new, unknown client. Approve it, and
remove the old entry (it will show as silent). The old history stays under the old
entry until you remove it; the two cannot be merged.

## When something is wrong: the server

### The dashboard does not load at all

Work from the outside in.

```bash
systemctl status churn
```

If the service is not running, the journal says why. The usual reasons:

- `configuration file /opt/churn/server.yaml does not exist`: copy the example.
- `cannot find uv`: uv is not installed for root, or lives somewhere unusual. Set
  `UV=/path/to/uv` in `/etc/default/churn`.
- `dev_login is on but listen.host is not a loopback address`: somebody left
  `dev_login: true` in the configuration. Remove it.
- An error mentioning `address already in use`: something else has port 8084. Change
  `listen.port` and the two `ProxyPass` lines to match.
- A build error mentioning `pyasn` or `Python.h` on the first start: the compiler or
  headers are missing. `apt install build-essential python3-dev`.

If the service is running, ask it directly, bypassing Apache:

```bash
curl -si http://127.0.0.1:8084/ | head -5
```

A redirect to `/auth` means Churn is fine and the problem is in Apache (the virtual
host, the certificate, the proxy modules). No answer means Churn is not listening
where Apache expects it.

### Login goes round in circles, or the OAuth page complains

- `public_url` in `server.yaml` must be exactly the address in the browser,
  including `https://`.
- Apache must have `ProxyPreserveHost On`.
- The server must be able to reach `oauth.apache.org` itself, since it exchanges the
  login code there.
- The session cookie is only sent over HTTPS. Opening the dashboard over plain HTTP,
  for instance straight on port 8084 from another machine, cannot work.

### "403" after logging in

The account is fine but does not have root access. That is the access rule, not a
fault.

To log out, for instance to switch accounts, open `https://churn.apache.org/auth?logout`.

### Every network is "Unrouted or unknown network"

The routing table is not loaded. Check the journal for lines from `churn.server.asn`;
a failed download is reported there with its reason. Fetch the files by hand with:

```bash
/opt/churn/.venv/bin/churn-server --refresh-ipdata
```

```bash
systemctl restart churn
```

Requests that were stored while the table was missing stay filed as unknown. Only
new data gets proper names.

The same applies in a smaller way if only `ipdata.json` is missing: everything works,
but ASF hosts are not labelled as such.

### A machine's packets are refused

The Clients tab shows a "refused" count; hovering over it shows the reason. The
server's journal has it as well:

```
churn.server.ingest: refused a packet from client 4f1c:22ab:90de:7c31: send time too far from the server's clock (1 refused so far)
```

| Reason | What it means | What to do |
|--------|---------------|------------|
| send time too far from the server's clock | the two clocks differ by more than five minutes | fix NTP on whichever is wrong |
| bad signature | the request was not signed by the key on record | see below |
| packet time is outside the window that is kept | it describes a time more than 30 days ago, or in the future | usually a wrong clock at the time the log was written |
| packet is too large once unpacked | larger than `ingest.max_unpacked_mb` | lower `limits.max_origins_per_packet` on that client |

"Bad signature" should not happen in normal operation. It means something between
client and server altered the request, or that two machines are using one identity
in a way that confuses the picture. Check for a cloned `client.key` first.

### Clients report "HTTP 503" and the dashboard lags

The ingest queue is full: packets arrive faster than the workers store them. Look at
`queue_depth` and `packets_dropped_queue_full` on `/api/health`. Raise
`ingest.workers` (one worker per CPU core is a sensible ceiling) and restart. Nothing
is lost meanwhile; clients keep refused packets in their spool and try again.

### The disk is filling up

The Clients tab lists the size of each machine's file. Options, mildest first:

1. Remove machines that no longer exist, choosing "delete its data".
2. Delete data files of clients that were removed with "keep the data file". They
   are the `.sqlite` files in `/opt/churn/data/clients/` whose id no longer appears
   in the Clients tab (hover over a fingerprint to see the full id).
3. Shorten `retention`, or lower the `tables.keep_*` settings, which bound how many
   addresses, networks and user agents are remembered per closed period. The largest
   of these lists is usually the one behind the dashboard's looking glass, which
   user agent each address sent (`keep_pairs_per_bucket`, `keep_pairs_per_day`),
   together with which paths it asked for (`keep_paths_per_bucket`,
   `keep_paths_per_day`). Lowering them makes a filtered page show fewer user agents
   and paths per address, and nothing else.
4. Give freed space back to the file system. SQLite reuses freed pages but does not
   shrink the file by itself:

   ```bash
   systemctl stop churn
   ```

   ```bash
   for f in /opt/churn/data/clients/*.sqlite; do sqlite3 "$f" "VACUUM;"; done
   ```

   ```bash
   systemctl start churn
   ```

   Clients spool while the server is down, so nothing is lost.

### One client's database is damaged

Symptoms are errors from `churn.server.ingest` naming one client, while all others
work. Because each client has its own file, the fix is local: stop the service, move
that client's `.sqlite`, `.sqlite-wal` and `.sqlite-shm` files out of the way, start
the service. The client stays approved and starts a fresh file; its earlier history
is gone unless you restore the file from a backup.

### Webhook messages do not arrive

`/api/health` shows `webhook.sent` and `webhook.failed`. A failure is also logged as
`webhook delivery failed`. Check that `webhook.url` is right and that the server can
reach that host. Remember that only new findings are posted: a finding that has been
open since before you configured the webhook does not produce a message.

## When something is wrong: a client

Start with the journal on that machine. The client says plainly what it is waiting
for or failing at.

### It stays "waiting for an admin to approve this client"

Nobody has approved it yet. Look under Pending approvals. If it is not listed there
either, it is not reaching the server; see the next item.

If the log says `the server has denied this client`, it is on the denied list. Use
"Approve after all" or "Forget" in the dashboard.

### "could not register with https://...": followed by an error

The client cannot talk to the server. The text after the colon is the underlying
error.

- A name resolution or connection error: DNS, routing or a firewall. Test with
  `curl -sI https://churn.apache.org/` from that machine; any HTTP answer at all
  means the path is open.
- A certificate error: the machine does not trust the server's certificate. Fix the
  CA store, or point `server.verify_tls` at the right CA bundle.
- `too many clients are waiting for approval`: the pending list on the server is
  full. Approve or deny some, or wait for old ones to expire after seven days.

### The machine shows as "silent" in the dashboard

```bash
systemctl status churn
```

If the client is running, its journal will show
`cannot reach the server (...); spooling packets until it is back`. It retries on its
own, backing off to once a minute, and logs `server is reachable again` when it
succeeds. Nothing needs doing on the client; find out why the server is unreachable
from there.

If it logged `the server no longer accepts our data (status: suspended)` or
`(status: pending)`, somebody suspended or removed it in the dashboard.

### System charts are there, but no requests

The client is running and approved but is not finding or not understanding the logs.

- `no log files found yet in /var/log/apache2, /x1/logs (pattern *.log)`: the logs
  are somewhere else or named differently. Set `logs.directories` and `logs.pattern`.
- Files are found (`following ... from byte ...`) but nothing is counted: the lines
  are probably not JSON. The dashboard shows "lines not understood" for that client.
  Look at one line: it must contain a JSON object with at least a `time` field in the
  form `2026-12-04T09:52:46+0000`.
- Remember that a freshly started client follows files from their end. On a quiet
  site there may simply have been no request yet.

### The Site menu lists "(no servername)"

Some log lines on that machine have no `servername` field, so Churn cannot tell
which virtual host they belong to. Their requests are counted (they are in the
machine's totals) and filed under this one name. The client's journal says which
log file it is:

```
... has lines without a "servername" field. Their requests are filed under the site "(no servername)" ...
```

Add `\"servername\": \"%v\"` to that virtual host's log format. Churn deliberately
does not use the Host header (`vhost`) in its place: visitors can put anything
there, and every invented name would become a site.

### The Site menu still lists names that are not sites

Clients before this change used the Host header as the site name for lines without
a `servername`. Nothing new is added to those names once the client on that machine
has been upgraded, and the menu only lists sites that had requests in the period
you are looking at. So they are gone from "1 h" an hour after the upgrade, from
"24 h" a day after it, and so on; under "30 d" they stay until the server forgets
them, 30 days (`retention.days`) after they were last seen. The requests behind
them are real and are part of the machine's totals.

If such names keep turning up in the short periods after the upgrade, they are in
the `servername` field itself. Look at one of the log lines.

### A site is missing from the Site menu

The menu follows the Period buttons: it holds the sites that had at least one
request in that period. A site nobody visited in the last 15 minutes is not offered
for "15 min". Pick a longer period and it is there again. If it is missing from
"30 d" as well, the server has not received a request for it in 30 days, or its log
is not among the files the client follows (see "System charts are there, but no
requests").

### A filtered page shows less than expected

After clicking a looking glass, the page is drawn from the top lists, and those keep
only the busiest entries of every closed period.

- The lists of user agents (for an origin) or of origins (for a user agent) add up
  to less than the total at the top: normal. Only the busiest combinations of
  address and user agent are kept. Raise `tables.keep_pairs_per_bucket` and
  `tables.keep_pairs_per_day` if you want more of them, at the cost of disk space.
- Those lists are empty for older days: which user agent an address sent has been
  recorded since the server version that introduced the looking glass. A machine's
  file gets the new tables the first time the server stores a packet from it after
  the upgrade; nothing has to be done by hand.
- The charts have gaps: the origin or user agent was too small in those periods to
  be kept. The totals of the machine still include its requests.
- "Paths it asked for" is empty: the client on that web server is from before paths
  were reported per address, or `limits.max_paths_per_packet` is 0 in its
  `churn.yaml`. Upgrade the client; the list fills from then on, not backwards.
- "Paths it asked for" adds up to far less than the requests: a crawler that asks
  for thousands of different pages once each has no busiest paths, and only some of
  them are kept. `tables.keep_paths_per_bucket` and `tables.keep_paths_per_day` on
  the server decide how many.

### Numbers look too low on a very busy machine

If the dashboard says "catching up" for a long time, the client cannot read the logs
as fast as Apache writes them. If it says "origin list capped", more than 5000
distinct combinations of site, address and user agent occurred in five seconds; the
totals are still exact, but the per-address lists miss the overflow. Raise
`limits.max_origins_per_packet` (and, on the server, make sure
`ingest.max_unpacked_mb` leaves room). "path list capped" is the same thing for the
list of which address asked for which path: more than 5000 different combinations
in one packet. Only the "Paths it asked for" list of a filtered page misses the
overflow; the setting is `limits.max_paths_per_packet`.

### The spool keeps growing

`ls /opt/churn/data/spool | wc -l` shows how many packets are waiting. It grows while
the server is unreachable and drains afterwards, oldest first. It cannot grow beyond
`spool.max_mb`. If it is not draining although the server is reachable, look for
`server refused a packet` in the client's journal.

### After log rotation, numbers dropped to zero

This should not happen; the client follows rotations by inode. If it does, check the
journal around the rotation time for `was rotated; draining the old file` followed
by `new log file ...`. If the first line is there and the second is not, Apache did
not create the new file under the expected name. Files that are compressed during
rotation cannot be finished (a compressed copy is a different file), which matters
only if compression happens immediately and the client was stopped at that moment.
Use `delaycompress` in logrotate, which is the Debian and Ubuntu default for Apache.

### Starting a client over

To make a machine forget everything and register as new:

```bash
systemctl stop churn && rm -rf /opt/churn/data && systemctl start churn
```

It generates a new key and has to be approved again. Remove its old entry in the
dashboard.

## Reference

### Files in `/opt/churn/data/` on the server

| File | Purpose |
|------|---------|
| `registry.json` | every known client: key, name, state, who approved it and when |
| `clients/<id>.sqlite` | one client's stored data (plus `-wal` and `-shm` while open) |
| `ipdata/pyasn.dat` | the routing table |
| `ipdata/asnames.json` | AS numbers to names |
| `ipdata/ipdata.json` | the ASF's own hosts |
| `apptoken.txt` | the secret that signs login cookies |

### Files in `/opt/churn/data/` on a client

| File | Purpose |
|------|---------|
| `client.key` | the private key; this is the machine's identity |
| `client-state.json` | positions in the log files, and the last sequence number used |
| `spool/*.pkt` | packets waiting to be delivered |

### Commands

| Command (from `/opt/churn`) | What it does |
|-----------------------------|--------------|
| `bin/churn-launch` | starts whichever half belongs on this machine, in the foreground |
| `.venv/bin/churn-client --show-id` | prints this client's id and fingerprint |
| `.venv/bin/churn-client --config FILE` | runs the client with another configuration |
| `.venv/bin/churn-server --config FILE` | runs the server with another configuration |
| `.venv/bin/churn-server --refresh-ipdata` | downloads the IP datasets now, then exits |
| `uv run --extra server pytest` | runs the tests (on a development checkout) |
| `uv run --extra server mypy` | runs the type checks (on a development checkout) |

Both programs read `/opt/churn/churn.yaml` or `/opt/churn/server.yaml` unless told
otherwise with `--config` or the `CHURN_CONFIG` environment variable.

### What the server answers to a client

| Answer | Meaning | What the client does |
|--------|---------|----------------------|
| 202 | queued for storing | sends the next one |
| 403 with `pending`, `denied`, `suspended` or `unknown` | not allowed to send | stops sending, re-registers every 30 s |
| 400, 413 | malformed or too large | drops that packet, logs a warning |
| 503 | the server is busy | keeps the packet, tries again |
| anything else, or no answer | trouble on the way | keeps the packet, tries again |

### Network access each side needs

| From | To | Why |
|------|----|-----|
| every client | the Churn server, port 443 | registering and sending |
| the server | infra-reports.apache.org, svn.apache.org | IP data, weekly |
| the server | oauth.apache.org | logins |
| the server | your webhook host | only if `webhook.url` is set |
| any machine, at first start | pypi.org, files.pythonhosted.org, github.com | dependencies and Python, once |
