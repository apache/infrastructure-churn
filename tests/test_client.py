"""The client as a whole: what it remembers between runs."""

import json
import os

from churn.client import main as client_main
from churn.client import tailer, transport


def append(path, text: str):
    with open(path, "ab") as handle:
        handle.write(text.encode())


def started_client(client_cfg):
    """A client that is past approval and following its logs, without a server."""
    client = client_main.Client(client_cfg)
    client.sender.status = transport.APPROVED
    client.watcher = tailer.LogWatcher(client_cfg, client._sink, client.state.get("positions"))
    client.watcher.poll()
    return client


def test_a_clean_stop_remembers_where_every_log_was_read_to(client_cfg, tmp_path):
    path = tmp_path / "logs" / "a.log"
    append(path, "already there\n")
    client = started_client(client_cfg)
    append(path, "read before the stop\n")
    client.watcher.poll()
    client.shutdown()

    with open(os.path.join(client_cfg.data_dir, client_main.STATE_FILE)) as handle:
        state = json.load(handle)
    expected = len("already there\nread before the stop\n")
    assert state["positions"][str(path)]["pos"] == expected
    assert state["positions"][str(path)]["ino"] == os.stat(path).st_ino

    # The next run picks up exactly there: what was written in between is read,
    # and nothing that was read before is read again.
    append(path, "written while the client was down\n")
    seen = []
    again = client_main.Client(client_cfg)
    watcher = tailer.LogWatcher(client_cfg, lambda _p, lines: seen.extend(lines), again.state.get("positions"))
    watcher.poll()
    assert seen == [b"written while the client was down"]
    assert watcher.backfill_ranges == {}
    watcher.close()


def test_what_could_not_be_sent_at_shutdown_waits_in_the_spool(client_cfg, tmp_path):
    from tests.conftest import log_line
    import time

    path = tmp_path / "logs" / "a.log"
    append(path, "")
    client = started_client(client_cfg)
    with open(path, "ab") as handle:
        handle.write(log_line(time.time()) + b"\n")
    client.watcher.poll()
    client.shutdown()          # the sender thread never ran, so nothing was delivered
    spooled = os.listdir(os.path.join(client_cfg.data_dir, "spool"))
    assert len(spooled) == 1 and spooled[0].endswith(".pkt")


def test_the_key_and_identity_survive_a_restart(client_cfg):
    first = client_main.Client(client_cfg)
    second = client_main.Client(client_cfg)
    assert first.client_id == second.client_id
    key_file = os.path.join(client_cfg.data_dir, client_main.KEY_FILE)
    assert os.stat(key_file).st_mode & 0o777 == 0o600
