"""In-memory background job manager (one thread per job, one job per host)."""

import threading
import time
import uuid
import logging

log = logging.getLogger("updata.audit")


class Job:
    def __init__(self, jid: str, host: str, kind: str, host_obj=None, packages=None):
        self.id = jid
        self.host = host
        self.kind = kind  # "check" | "upgrade"
        self.host_obj = host_obj
        self.packages = packages or []
        self.status = "running"  # running | done | failed
        self.started = time.time()
        self.finished: float | None = None
        self.rc: int | None = None
        self.reboot_required = False
        # v0.95.1: set when the auto-restart chain queued this reboot, so
        # history records the real trigger instead of always "manual".
        self.auto = False
        self.verified: bool | None = None  # None = not assessed
        self.installed: list[dict] = []  # packages the upgrade stream installed
        # v0.78.0 docker.sock guard outcome (apt/qnap upgrades): set when
        # the upgrade recreated /var/run/docker.sock
        self.docker_socket: dict | None = None
        self.log: list[dict] = []
        self._lock = threading.Lock()

    def line(self, text: str) -> None:
        with self._lock:
            self.log.append({"t": round(time.time(), 1), "text": text.rstrip("\r")})
            if len(self.log) > 2000:  # cap: keep the most recent 2000 lines
                del self.log[:-2000]

    def to_dict(self) -> dict:
        with self._lock:
            log = list(self.log)
        return {
            "id": self.id,
            "host": self.host,
            "kind": self.kind,
            "packages": self.packages,
            "status": self.status,
            "started": self.started,
            "finished": self.finished,
            "rc": self.rc,
            "reboot_required": self.reboot_required,
            "verified": self.verified,
            "installed": list(self.installed),
            "docker_socket": self.docker_socket,
            "log": log,
        }


class JobManager:
    def __init__(self):
        self.jobs: dict[str, Job] = {}
        self._lock = threading.Lock()

    def submit(self, host: str, kind: str, fn, host_obj=None, packages=None) -> Job:
        with self._lock:
            # one job per host: if a job of this kind is already running,
            # reuse it instead of running two upgrades on the same host
            # concurrently (a check and an upgrade may overlap — the
            # check is read-only and the upgrade is queued from it)
            for j in self.jobs.values():
                if j.host == host and j.kind == kind and j.status == "running":
                    return j
            # prune finished jobs older than a day, and cap the total
            now = time.time()
            for jid in [jid for jid, j in self.jobs.items()
                        if j.status != "running" and j.finished
                        and now - j.finished > 86400]:
                del self.jobs[jid]
            if len(self.jobs) > 200:
                # evict the oldest FINISHED jobs only — a running job
                # must stay in the registry or the UI loses track of it
                finished = sorted(
                    (j for j in self.jobs.values()
                     if j.status != "running"),
                    key=lambda j: j.started)
                for j in finished[:len(self.jobs) - 200]:
                    del self.jobs[j.id]
            job = Job(uuid.uuid4().hex[:8], host, kind, host_obj=host_obj,
                      packages=packages)
            log.info("job started: %s %s (%s)", host, kind, job.id)
            self.jobs[job.id] = job

        def runner():
            try:
                fn(job)
                if job.status == "running":
                    job.status = "done"
            except Exception as exc:  # noqa: BLE001
                job.line(f"ERROR: {type(exc).__name__}: {exc}")
                job.status = "failed"
            finally:
                job.finished = time.time()

        threading.Thread(target=runner, daemon=True, name=f"job-{job.id}").start()
        return job

    def active_for_host(self, host: str) -> Job | None:
        with self._lock:
            jobs = list(self.jobs.values())
        running = [j for j in jobs if j.host == host and j.status == "running"]
        if not running:
            return None
        return max(running, key=lambda j: j.started)