"""Following log files through appends, rotation, truncation and restarts."""

import os

from churn.client.tailer import LogWatcher


class Sink:
    def __init__(self):
        self.lines: list[tuple[str, bytes]] = []

    def __call__(self, path, lines):
        self.lines.extend((os.path.basename(path), line) for line in lines)

    def take(self):
        got, self.lines = [line for _, line in self.lines], []
        return got


def append(path, text: str):
    with open(path, "ab") as handle:
        handle.write(text.encode())


def test_existing_file_is_followed_from_its_end(client_cfg, tmp_path):
    path = tmp_path / "logs" / "site_access.log"
    append(path, "old one\nold two\n")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink)
    watcher.poll()
    # What was already there is left to the backfill, which is told exactly how much.
    assert sink.take() == []
    assert watcher.backfill_ranges == {str(path): len("old one\nold two\n")}

    append(path, "new one\nnew two\n")
    watcher.poll()
    assert sink.take() == [b"new one", b"new two"]
    watcher.close()


def test_half_written_line_waits_for_its_newline(client_cfg, tmp_path):
    path = tmp_path / "logs" / "a.log"
    append(path, "")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink)
    watcher.poll()
    append(path, "first\nsecond half")
    watcher.poll()
    assert sink.take() == [b"first"]
    # The saved position must not include the half line, or a restart would lose it.
    assert watcher.positions()[str(path)]["pos"] == len("first\n")
    append(path, " done\n")
    watcher.poll()
    assert sink.take() == [b"second half done"]
    watcher.close()


def test_only_matching_files_are_followed(client_cfg, tmp_path):
    append(tmp_path / "logs" / "a.log", "")
    append(tmp_path / "logs" / "a.log.1", "")
    append(tmp_path / "logs" / "notes.txt", "")
    watcher = LogWatcher(client_cfg, Sink())
    watcher.poll()
    assert [os.path.basename(p) for p in watcher.current] == ["a.log"]
    watcher.close()


def test_rotation_by_rename_reads_both_files_completely(client_cfg, tmp_path):
    path = tmp_path / "logs" / "a.log"
    append(path, "")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink)
    watcher.poll()
    append(path, "before rotation\n")
    watcher.poll()

    # logrotate renames the file; Apache keeps writing to the old one until it is
    # told to reopen, and only then does the new file appear.
    os.rename(path, str(path) + ".1")
    append(str(path) + ".1", "written after the rename\n")
    append(path, "first line of the new file\n")
    watcher.poll()
    watcher.poll()
    assert sink.take() == [b"before rotation", b"written after the rename", b"first line of the new file"]
    assert watcher.rotations == 1

    append(path, "and it keeps going\n")
    watcher.poll()
    assert sink.take() == [b"and it keeps going"]
    watcher.close()


def test_rotation_seen_while_the_new_file_is_still_missing(client_cfg, tmp_path):
    path = tmp_path / "logs" / "a.log"
    append(path, "")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink)
    watcher.poll()
    os.rename(path, str(path) + ".1")
    append(str(path) + ".1", "tail of the old file\n")
    watcher.poll()                      # the path is gone for the moment
    assert sink.take() == [b"tail of the old file"]
    append(path, "new file\n")
    watcher.scan()                      # the next rescan finds it
    watcher.poll()
    assert sink.take() == [b"new file"]
    assert watcher.rotations == 1
    watcher.close()


def test_truncated_file_is_read_from_the_start(client_cfg, tmp_path):
    path = tmp_path / "logs" / "a.log"
    append(path, "")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink)
    watcher.poll()
    append(path, "one\ntwo\nthree\n")
    watcher.poll()
    sink.take()
    with open(path, "wb") as handle:      # copytruncate-style rotation
        handle.write(b"fresh\n")
    watcher.poll()
    assert sink.take() == [b"fresh"]
    assert watcher.truncations == 1
    watcher.close()


def test_restart_resumes_where_it_stopped(client_cfg, tmp_path):
    path = tmp_path / "logs" / "a.log"
    append(path, "")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink)
    watcher.poll()
    append(path, "seen before the stop\n")
    watcher.poll()
    saved = watcher.positions()
    watcher.close()

    append(path, "written while stopped\n")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink, saved)
    watcher.poll()
    assert sink.take() == [b"written while stopped"]
    assert watcher.backfill_ranges == {}        # nothing here is news to the server
    watcher.close()


def test_rotation_while_stopped_finishes_the_old_file_first(client_cfg, tmp_path):
    path = tmp_path / "logs" / "a.log"
    append(path, "")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink)
    watcher.poll()
    append(path, "seen\n")
    watcher.poll()
    saved = watcher.positions()
    watcher.close()

    append(path, "missed, end of old file\n")
    os.rename(path, str(path) + ".1")
    append(path, "missed, start of new file\n")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink, saved)
    watcher.poll()
    assert sink.take() == [b"missed, end of old file", b"missed, start of new file"]
    watcher.close()


def test_overlong_line_is_skipped_not_delivered(client_cfg, tmp_path):
    client_cfg.logs.max_line_bytes = 50
    path = tmp_path / "logs" / "a.log"
    append(path, "")
    sink = Sink()
    watcher = LogWatcher(client_cfg, sink)
    watcher.poll()
    append(path, "short\n" + "x" * 500 + "\nalso short\n")
    watcher.poll()
    assert sink.take() == [b"short", b"also short"]
    assert watcher.oversized == 1
    watcher.close()


def test_backfill_reads_the_file_it_was_promised_even_after_a_rotation(client_cfg, tmp_path):
    path = tmp_path / "logs" / "a.log"
    append(path, "from before the client started\n")
    watcher = LogWatcher(client_cfg, Sink())
    watcher.poll()
    end = watcher.backfill_ranges[str(path)]

    with watcher.open_for_backfill(str(path)) as handle:
        assert handle.read(end) == b"from before the client started\n"

    # The file is rotated before the backfill gets to it. The path now names a new
    # file, whose first bytes must not be mistaken for the promised range.
    os.rename(path, str(path) + ".1")
    append(path, "a brand new file with different content\n")
    with watcher.open_for_backfill(str(path)) as handle:
        assert handle.read(end) == b"from before the client started\n"

    os.unlink(str(path) + ".1")
    assert watcher.open_for_backfill(str(path)) is None
    watcher.close()
