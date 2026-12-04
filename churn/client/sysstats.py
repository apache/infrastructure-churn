"""System statistics for the machine the client runs on.

Each call to sample() describes the time since the previous call: CPU as percentages
of all cores, network and disk as bytes moved in that time, memory as it is right
now. The first call after start-up has nothing to compare against and so reports
zero for anything that is a difference.
"""

from __future__ import annotations

import logging
import time

import psutil

log = logging.getLogger("churn.client.sysstats")


class SystemSampler:
    def __init__(self, cfg):
        self.nic_exclude = tuple(str(p) for p in cfg.system.nic_exclude_prefixes)
        self.apache_names = {str(n) for n in cfg.system.apache_process_names}
        self._last_at = time.monotonic()
        self._last_wall = time.time()
        self._net = self._net_totals()
        self._disk = self._disk_totals()
        self._proc_cpu: dict[int, float] = {}
        # Prime psutil's own "since last call" counters.
        psutil.cpu_times_percent(None)
        psutil.cpu_percent(None, percpu=True)
        self._apache()

    def _net_totals(self) -> tuple[int, int]:
        rx = tx = 0
        try:
            for name, io in psutil.net_io_counters(pernic=True).items():
                if name.startswith(self.nic_exclude):
                    continue
                rx += io.bytes_recv
                tx += io.bytes_sent
        except OSError:
            pass
        return rx, tx

    @staticmethod
    def _disk_totals() -> tuple[int, int]:
        try:
            io = psutil.disk_io_counters()
            return (io.read_bytes, io.write_bytes) if io else (0, 0)
        except (OSError, RuntimeError):
            return 0, 0

    def _apache(self) -> tuple[int, float, int]:
        """(process count, CPU seconds used since the last call, resident bytes)."""
        count = 0
        rss = 0
        used = 0.0
        seen: dict[int, float] = {}
        started_after = self._last_wall
        for proc in psutil.process_iter(["name", "cpu_times", "memory_info", "create_time"]):
            info = proc.info
            if info.get("name") not in self.apache_names:
                continue
            times = info.get("cpu_times")
            if times is None:
                continue
            count += 1
            memory = info.get("memory_info")
            if memory is not None:
                rss += memory.rss
            total = times.user + times.system
            seen[proc.pid] = total
            before = self._proc_cpu.get(proc.pid)
            if before is not None:
                used += max(0.0, total - before)
            elif (info.get("create_time") or 0) >= started_after:
                # A worker that was born since the last sample: all its CPU time is new.
                used += total
        self._proc_cpu = seen
        return count, used, rss

    def sample(self) -> dict:
        now = time.monotonic()
        span = max(1e-3, now - self._last_at)
        out: dict = {"span": round(span, 3)}
        try:
            cpu = psutil.cpu_times_percent(None)
            out["cpu"] = round(100.0 - cpu.idle, 2)
            out["user"] = round(cpu.user + getattr(cpu, "nice", 0.0), 2)
            out["system"] = round(cpu.system + getattr(cpu, "irq", 0.0) + getattr(cpu, "softirq", 0.0), 2)
            out["iowait"] = round(getattr(cpu, "iowait", 0.0), 2)
            out["steal"] = round(getattr(cpu, "steal", 0.0), 2)
            out["cores"] = [round(v, 1) for v in psutil.cpu_percent(None, percpu=True)]
            memory = psutil.virtual_memory()
            out["mem_total"] = memory.total
            out["mem_used"] = memory.total - memory.available
            out["mem_cached"] = getattr(memory, "cached", 0) + getattr(memory, "buffers", 0)
            swap = psutil.swap_memory()
            out["swap_total"] = swap.total
            out["swap_used"] = swap.used
            out["load"] = [round(v, 2) for v in psutil.getloadavg()]
            out["uptime"] = int(time.time() - psutil.boot_time())
        except Exception as exc:  # a statistics hiccup must never stop the client
            log.debug("system sample failed: %s", exc)
        rx, tx = self._net_totals()
        out["rx"] = max(0, rx - self._net[0])
        out["tx"] = max(0, tx - self._net[1])
        self._net = (rx, tx)
        read, write = self._disk_totals()
        out["disk_read"] = max(0, read - self._disk[0])
        out["disk_write"] = max(0, write - self._disk[1])
        self._disk = (read, write)
        try:
            count, used, rss = self._apache()
            out["apache_procs"] = count
            out["apache_cpu"] = round(used / span, 3)     # cores busy, on average
            out["apache_rss"] = rss
        except Exception as exc:
            log.debug("process sample failed: %s", exc)
        self._last_at = now
        self._last_wall = time.time()
        return out
