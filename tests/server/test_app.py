"""The web application: who gets in, and what the client endpoints accept.

These run the real asfquart application through Quart's test client. No OAuth server
is contacted; a login is imitated by writing the session the way asfquart does after
a successful OAuth round trip.
"""

import time

import pytest

from churn import wire
from churn.server import app as webapp
from churn.server import registry

ADMIN = {"X-Churn-Admin": "1"}
API = {"X-No-Redirect": "1"}


@pytest.fixture
def server(server_cfg):
    return webapp.Server(server_cfg)


@pytest.fixture
def dev_server(server_cfg):
    server_cfg.dev_login = True
    return webapp.Server(server_cfg)


async def login(client, app, uid: str, root: bool):
    now = time.time()
    async with client.session_transaction(scheme="https") as session:
        session[app.app_id] = {"uid": uid, "isRoot": root, "cts": now, "uts": now}


def signed(key, path: str, payload: dict, seq: int | None = None, cid: str | None = None) -> tuple[bytes, dict]:
    body = wire.pack(payload)
    seq = int(time.time() * 1000) if seq is None else seq
    headers = {
        wire.HEADER_CLIENT: cid or wire.client_id(key),
        wire.HEADER_SEQ: str(seq),
        wire.HEADER_SIGNATURE: wire.sign(key, path, seq, body),
        "Content-Type": "application/json", "Content-Encoding": "gzip",
    }
    return body, headers


async def register(client, key, **kwargs):
    info = {"public_key": wire.public_pem(key), "name": "web1.example.org", "version": "0.1.0", "interval": 5}
    body, headers = signed(key, wire.PATH_REGISTER, info, **kwargs)
    return await client.post(wire.PATH_REGISTER, data=body, headers=headers)


# ------------------------------------------------------------------ logins --

def test_dev_login_is_refused_on_a_public_address(server_cfg):
    server_cfg.dev_login = True
    server_cfg.listen.host = "0.0.0.0"
    with pytest.raises(SystemExit):
        webapp.Server(server_cfg)


async def test_nothing_of_the_dashboard_is_served_without_a_login(server):
    client = server.app.test_client()
    page = await client.get("/", scheme="https")
    assert page.status_code in (302, 303, 307)
    assert "/auth" in page.headers["Location"]
    for path in ("/static/js/dashboard.js", "/static/css/dashboard.css", "/api/overview", "/api/me",
                 "/api/admin/clients", "/api/findings", "/api/health", "/api/tables", "/api/origins",
                 "/api/sites", "/api/focus?focus=ip:192.0.2.10"):
        response = await client.get(path, headers=API, scheme="https")
        assert response.status_code in (401, 403), path
        assert b"Churn" not in await response.get_data()


async def test_a_login_without_root_gets_nothing(server):
    client = server.app.test_client()
    await login(client, server.app, "alice", root=False)
    for path in ("/", "/static/js/dashboard.js", "/api/overview", "/api/admin/clients", "/api/origins",
                 "/api/sites", "/api/focus?focus=ip:192.0.2.10"):
        response = await client.get(path, headers=API, scheme="https")
        assert response.status_code == 403, path
    response = await client.post("/api/admin/clients/" + "0" * 64 + "/approve", headers={**API, **ADMIN},
                                 scheme="https")
    assert response.status_code == 403


async def test_a_root_login_gets_the_dashboard(server):
    client = server.app.test_client()
    await login(client, server.app, "rootuser", root=True)
    page = await client.get("/", scheme="https")
    assert page.status_code == 200
    assert b"<title>Churn</title>" in await page.get_data()
    me = await (await client.get("/api/me", headers=API, scheme="https")).get_json()
    assert me["uid"] == "rootuser" and me["dev_login"] is False
    overview = await (await client.get("/api/overview", headers=API, scheme="https")).get_json()
    assert overview["clients"] == [] and overview["pending"] == 0


async def test_origin_lists_only_come_in_the_orders_that_exist(server):
    client = server.app.test_client()
    await login(client, server.app, "rootuser", root=True)

    async def ask(query):
        return await client.get("/api/origins?" + query, headers=API, scheme="https")

    # With no clients yet every list is empty, but it says what it would have held.
    for level in ("asns", "prefixes", "ips", "blocks"):
        for sort in ("reqs", "bytes", "errors", "types"):
            answer = await (await ask(f"level={level}&sort={sort}&order=asc")).get_json()
            assert (answer["level"], answer["sort"], answer["order"], answer["rows"]) == (level, sort, "asc", [])
    assert (await (await ask("")).get_json())["sort"] == "reqs"
    # Anything else is refused rather than guessed at; none of it ever reaches SQL.
    for bad in ("level=cities", "sort=dur", "sort=reqs;--", "order=sideways", "range=1y", "focus=city:Paris"):
        assert (await ask(bad)).status_code == 400, bad


async def test_zooming_in_needs_something_to_zoom_in_on(server):
    client = server.app.test_client()
    await login(client, server.app, "rootuser", root=True)

    async def ask(query):
        return await client.get("/api/focus?" + query, headers=API, scheme="https")

    answer = await (await ask("focus=ua:curl/8.5.0&range=6h")).get_json()
    assert (answer["kind"], answer["key"], answer["totals"], answer["machines"]) == ("ua", "curl/8.5.0", None, [])
    assert (await (await ask("focus=asn:64500")).get_json())["about"]["asn"] == 64500
    # A narrowed origin list says what it was narrowed to.
    listing = await client.get("/api/origins?focus=prefix:192.0.2.0/24", headers=API, scheme="https")
    assert (await listing.get_json())["focus"] == "prefix:192.0.2.0/24"
    for bad in ("", "focus=", "focus=192.0.2.10", "focus=asn:google", "focus=prefix:somewhere", "focus=ip:192.0.2.10&range=1y"):
        assert (await ask(bad)).status_code == 400, bad


async def test_pages_forbid_talking_to_any_other_host(server):
    client = server.app.test_client()
    await login(client, server.app, "rootuser", root=True)
    for path in ("/", "/static/js/dashboard.js", "/api/me"):
        response = await client.get(path, headers=API, scheme="https")
        policy = response.headers["Content-Security-Policy"]
        assert "default-src 'none'" in policy and "connect-src 'self'" in policy
        assert "http:" not in policy and "https:" not in policy and "unsafe" not in policy
        assert response.headers["X-Content-Type-Options"] == "nosniff"
    # Nothing in the page itself points anywhere else either.
    for path in ("/", "/static/js/dashboard.js", "/static/js/charts.js", "/static/css/dashboard.css"):
        text = (await (await client.get(path, scheme="https")).get_data()).decode()
        for needle in ('src="http', 'href="http', "url(http", "//cdn", "fonts.googleapis"):
            assert needle not in text, f"{path} refers to another host: {needle}"


async def test_dev_login_does_not_work_through_a_proxy(dev_server):
    client = dev_server.app.test_client()
    assert (await client.get("/api/me")).status_code == 200
    proxied = await client.get("/api/me", headers={"X-Forwarded-For": "203.0.113.5"})
    assert proxied.status_code == 403


# ------------------------------------------------------- client endpoints --

async def test_register_wait_approve_and_send(dev_server):
    server, client = dev_server, dev_server.app.test_client()
    key = wire.generate_key()
    cid = wire.client_id(key)

    answer = await (await register(client, key)).get_json()
    assert answer == {"status": "pending", "backfill": False}
    assert (await (await client.get("/api/overview")).get_json())["pending"] == 1
    listing = await (await client.get("/api/admin/clients")).get_json()
    assert [c["id"] for c in listing["pending"]] == [cid]
    assert "public_key" not in listing["pending"][0]
    assert listing["pending"][0]["fingerprint"] == wire.fingerprint(cid)

    # Until somebody approves it, its data is refused without being read.
    body, headers = signed(key, wire.PATH_DATA, {"kind": "live"})
    refused = await client.post(wire.PATH_DATA, data=body, headers=headers)
    assert refused.status_code == 403 and (await refused.get_json())["status"] == "pending"
    assert server.pool.depth() == 0

    # Approving needs the header only the dashboard's own script sends.
    assert (await client.post(f"/api/admin/clients/{cid}/approve")).status_code == 400
    assert server.registry.status(cid) == registry.PENDING
    assert (await client.post(f"/api/admin/clients/{cid}/approve", headers=ADMIN)).status_code == 200
    assert server.registry.status(cid) == registry.APPROVED

    # The client finds out the next time it asks, and is told to backfill exactly once.
    assert await (await register(client, key)).get_json() == {"status": "approved", "backfill": True}
    assert await (await register(client, key)).get_json() == {"status": "approved", "backfill": False}

    body, headers = signed(key, wire.PATH_DATA, {"kind": "live"})
    accepted = await client.post(wire.PATH_DATA, data=body, headers=headers)
    assert accepted.status_code == 202
    assert server.pool.depth() == 1

    # The Site menu is asked for per period. Nothing has been stored for this machine
    # yet, so it is empty, but a period that does not exist is turned away.
    menu = await (await client.get(f"/api/sites?client={cid}&range=6h")).get_json()
    assert menu == {"range": "6h", "sites": []}
    assert (await client.get(f"/api/sites?client={cid}&range=1y")).status_code == 400
    assert (await client.get("/api/sites?client=" + "0" * 64)).status_code == 404


async def test_deny_suspend_and_remove(dev_server):
    server, client = dev_server, dev_server.app.test_client()
    key = wire.generate_key()
    cid = wire.client_id(key)
    await register(client, key)

    await client.post(f"/api/admin/clients/{cid}/deny", headers=ADMIN)
    assert (await (await register(client, key)).get_json())["status"] == "denied"
    listing = await (await client.get("/api/admin/clients")).get_json()
    assert [c["id"] for c in listing["denied"]] == [cid] and listing["pending"] == []

    await client.post(f"/api/admin/clients/{cid}/approve", headers=ADMIN)
    await client.post(f"/api/admin/clients/{cid}/suspend", headers=ADMIN)
    body, headers = signed(key, wire.PATH_DATA, {"kind": "live"})
    refused = await client.post(wire.PATH_DATA, data=body, headers=headers)
    assert refused.status_code == 403 and (await refused.get_json())["status"] == "suspended"
    await client.post(f"/api/admin/clients/{cid}/resume", headers=ADMIN)
    assert server.registry.status(cid) == registry.APPROVED

    await client.post(f"/api/admin/clients/{cid}/label", headers=ADMIN, json={"label": "Front door"})
    listing = await (await client.get("/api/admin/clients")).get_json()
    assert listing["approved"][0]["display_name"] == "Front door"

    assert (await client.delete(f"/api/admin/clients/{cid}")).status_code == 400       # no admin header
    assert (await client.delete(f"/api/admin/clients/{cid}", headers=ADMIN)).status_code == 200
    assert server.registry.get(cid) is None
    # A removed client that is still running simply shows up as pending again.
    assert (await (await register(client, key)).get_json())["status"] == "pending"


async def test_registration_has_to_prove_it_holds_the_key(dev_server):
    client = dev_server.app.test_client()
    key, other = wire.generate_key(), wire.generate_key()
    info = {"public_key": wire.public_pem(key), "name": "web1"}

    # Signed with a different key than the one presented.
    body = wire.pack(info)
    seq = int(time.time() * 1000)
    headers = {wire.HEADER_CLIENT: wire.client_id(key), wire.HEADER_SEQ: str(seq),
               wire.HEADER_SIGNATURE: wire.sign(other, wire.PATH_REGISTER, seq, body)}
    assert (await client.post(wire.PATH_REGISTER, data=body, headers=headers)).status_code == 400

    # An id that does not belong to the key.
    assert (await register(client, key, cid=wire.client_id(other))).status_code == 400
    # A request that was signed long ago (somebody replaying a captured one).
    assert (await register(client, key, seq=int((time.time() - 3600) * 1000))).status_code == 400
    # Headers missing altogether.
    assert (await client.post(wire.PATH_REGISTER, data=body)).status_code == 400

    assert dev_server.registry.by_status(registry.PENDING) == []


async def test_unknown_clients_and_oversized_bodies_are_turned_away(dev_server):
    client = dev_server.app.test_client()
    key = wire.generate_key()
    body, headers = signed(key, wire.PATH_DATA, {"kind": "live"})
    unknown = await client.post(wire.PATH_DATA, data=body, headers=headers)
    assert unknown.status_code == 403 and (await unknown.get_json())["status"] == "unknown"

    await register(client, key)
    await client.post(f"/api/admin/clients/{wire.client_id(key)}/approve", headers=ADMIN)
    limit = int(dev_server.cfg.ingest.max_packet_kb) * 1024
    seq = int(time.time() * 1000)
    huge = b"x" * (limit + 1024)
    headers = {wire.HEADER_CLIENT: wire.client_id(key), wire.HEADER_SEQ: str(seq),
               wire.HEADER_SIGNATURE: wire.sign(key, wire.PATH_DATA, seq, huge)}
    assert (await client.post(wire.PATH_DATA, data=huge, headers=headers)).status_code == 413
    assert dev_server.pool.depth() == 0
