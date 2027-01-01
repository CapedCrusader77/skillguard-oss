"""Background scans, one at a time."""

from __future__ import annotations

import queue
import secrets
import threading
from dataclasses import dataclass, field
from pathlib import Path

from skillguard.audit import TARGET, TARGET_WITH_PACKAGES, audit
from skillguard.engine import ScanError, ScanEvents, ScanOptions, scan
from skillguard.sources import open_source
from skillguard.web.store import ScanStore

_FINISHED_TO_KEEP = 50


@dataclass
class Job:
    target: str
    options: ScanOptions
    id: str = field(default_factory=lambda: secrets.token_hex(8))
    state: str = "waiting"  # waiting, running, done, failed
    message: str = "Waiting for the current scan to finish"
    scan_id: str | None = None

    def as_json(self) -> dict[str, str | None]:
        return {"id": self.id, "target": self.target, "state": self.state, "message": self.message, "scan": self.scan_id}


class JobRunner:
    """Runs scans in a worker thread so that the browser never waits on one."""

    def __init__(self, store: ScanStore):
        self.store = store
        self._jobs: dict[str, Job] = {}
        self._queue: queue.Queue[Job] = queue.Queue(maxsize=20)
        self._lock = threading.Lock()
        threading.Thread(target=self._work, name="skillguard-scans", daemon=True).start()

    def submit(self, target: str, options: ScanOptions) -> Job:
        with self._lock:
            same = next((job for job in self._jobs.values() if job.target == target and job.options == options and job.state in {"waiting", "running"}), None)
            if same:
                return same
            job = Job(target, options)
            try:
                self._queue.put_nowait(job)
            except queue.Full:
                raise ScanError("Too many scans are waiting. Try again when some have finished.") from None
            self._jobs[job.id] = job
            finished = [item.id for item in self._jobs.values() if item.state in {"done", "failed"}]
            for old in finished[:-_FINISHED_TO_KEEP]:
                del self._jobs[old]
            return job

    def get(self, job_id: str) -> Job | None:
        with self._lock:
            return self._jobs.get(job_id)

    def _work(self) -> None:
        while True:
            job = self._queue.get()
            job.state, job.message = "running", "Starting"
            try:
                job.scan_id = self._scan(job)
                job.state, job.message = "done", "Finished"
            except ScanError as error:
                job.state, job.message = "failed", str(error)
            except Exception as error:  # keep the worker alive for the next scan
                job.state, job.message = "failed", f"The scan stopped unexpectedly: {type(error).__name__}"
            finally:
                self._queue.task_done()

    def _scan(self, job: Job) -> str:
        if job.target in {TARGET, TARGET_WITH_PACKAGES}:
            report, _ = audit(Path.home(), packages=job.target == TARGET_WITH_PACKAGES, progress=lambda message: setattr(job, "message", message))
            if report is None:
                raise ScanError("No configured MCP servers or skills were found on this computer.")
            return self.store.save(report)

        def progress(name: str, index: int, total: int) -> None:
            job.message = f"Scanning {name}" + (f" ({index} of {total})" if total > 1 else "")

        def fetching() -> None:
            job.message = "Downloading"

        with open_source(job.target, fetching) as source:
            report = scan(source.path, job.options, ScanEvents(repository_started=progress), name=source.name, target=job.target, package=source.package)
        return self.store.save(report)
