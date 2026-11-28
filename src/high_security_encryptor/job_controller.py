"""In-memory serial job queue with cooperative, safe-point cancellation."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from enum import StrEnum
import threading
import time
import uuid
from typing import Callable


class JobState(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"


TERMINAL_JOB_STATES = frozenset({JobState.CANCELLED, JobState.SUCCEEDED, JobState.PARTIAL, JobState.FAILED})


class JobCancellationRequested(Exception):
    """Raised by an operation at a safe cancellation checkpoint."""


@dataclass(frozen=True)
class JobItemResult:
    name: str
    state: str


@dataclass(frozen=True)
class JobSnapshot:
    job_id: str
    title: str
    state: JobState
    completed_items: int
    total_items: int | None
    current_item: str
    message: str
    submitted_at: float
    finished_at: float | None
    item_results: tuple[JobItemResult, ...] = ()

    @property
    def progress_percent(self) -> int | None:
        if self.total_items is None or self.total_items <= 0:
            return None
        return min(100, int(self.completed_items * 100 / self.total_items))


@dataclass
class JobContext:
    """Task-owned safe-point API; labels are reduced to basenames before display."""

    job_id: str
    cancel_event: threading.Event
    _report_progress: Callable[[int, str], None] = field(repr=False)
    _report_item_completed: Callable[[int, str], None] = field(repr=False)
    _report_item_failed: Callable[[str, str], None] = field(repr=False)

    def check_cancelled(self) -> None:
        if self.cancel_event.is_set():
            raise JobCancellationRequested("Cancellation requested at a safe point.")

    def report_progress(self, completed_items: int, current_item: str = "") -> None:
        basename = current_item.replace("\\", "/").rsplit("/", 1)[-1]
        safe_label = "".join(character for character in basename if character.isprintable())
        self._report_progress(max(0, completed_items), safe_label[:160])

    def report_item_completed(self, completed_items: int, item_name: str) -> None:
        """Record a successful top-level item using only its printable basename."""

        basename = item_name.replace("\\", "/").rsplit("/", 1)[-1]
        safe_label = "".join(character for character in basename if character.isprintable())[:160]
        self._report_item_completed(max(0, completed_items), safe_label)

    def report_item_failed(self, item_name: str, error_type: str) -> None:
        """Record a failed item without retaining exception text or full paths."""

        basename = item_name.replace("\\", "/").rsplit("/", 1)[-1]
        safe_label = "".join(character for character in basename if character.isprintable())[:160]
        safe_error = "".join(character for character in error_type if character.isalnum() or character == "_")[:80]
        self._report_item_failed(safe_label, safe_error or "Error")


JobOperation = Callable[[JobContext], str | None]
JobListener = Callable[[JobSnapshot], None]


@dataclass
class _JobRecord:
    job_id: str
    title: str
    total_items: int | None
    operation: JobOperation | None = field(repr=False)
    listener: JobListener | None = field(default=None, repr=False)
    state: JobState = JobState.QUEUED
    completed_items: int = 0
    current_item: str = ""
    message: str = "等待执行"
    submitted_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event, repr=False)
    item_results: list[JobItemResult] = field(default_factory=list)

    def snapshot(self) -> JobSnapshot:
        return JobSnapshot(
            job_id=self.job_id,
            title=self.title,
            state=self.state,
            completed_items=self.completed_items,
            total_items=self.total_items,
            current_item=self.current_item,
            message=self.message,
            submitted_at=self.submitted_at,
            finished_at=self.finished_at,
            item_results=tuple(self.item_results),
        )


class JobController:
    """Run one in-memory task at a time and expose bounded, non-persistent results."""

    def __init__(self, *, history_limit: int = 30) -> None:
        if history_limit <= 0:
            raise ValueError("history_limit must be positive")
        self._history_limit = history_limit
        self._condition = threading.Condition()
        self._jobs: dict[str, _JobRecord] = {}
        self._order: deque[str] = deque()
        self._pending: deque[str] = deque()
        self._shutdown = False
        self._worker = threading.Thread(target=self._run, name="hse-job-queue", daemon=True)
        self._worker.start()

    def submit(
        self,
        title: str,
        operation: JobOperation,
        *,
        total_items: int | None = None,
        listener: JobListener | None = None,
    ) -> str:
        if not title.strip():
            raise ValueError("job title is required")
        if total_items is not None and total_items < 0:
            raise ValueError("total_items must not be negative")
        job = _JobRecord(
            job_id=uuid.uuid4().hex,
            title=title.strip()[:120],
            total_items=total_items,
            operation=operation,
            listener=listener,
        )
        with self._condition:
            if self._shutdown:
                raise RuntimeError("job controller is shut down")
            self._jobs[job.job_id] = job
            self._order.append(job.job_id)
            self._pending.append(job.job_id)
            self._trim_history_locked()
            self._condition.notify()
        self._notify(job)
        return job.job_id

    def cancel(self, job_id: str) -> bool:
        with self._condition:
            job = self._jobs.get(job_id)
            if job is None or job.state in TERMINAL_JOB_STATES:
                return False
            job.cancel_event.set()
            if job.state == JobState.QUEUED:
                job.state = JobState.CANCELLED
                job.message = "等待中的操作已取消；没有开始读写数据。"
                job.finished_at = time.time()
                job.operation = None
                listener = job.listener
                job.listener = None
            elif job.state == JobState.RUNNING:
                job.state = JobState.CANCELLING
                job.message = "正在等待安全检查点；不会强制终止当前写入。"
                listener = job.listener
            else:
                listener = job.listener
            snapshot = job.snapshot()
            self._condition.notify_all()
        self._notify_snapshot(snapshot, listener)
        return True

    def get(self, job_id: str) -> JobSnapshot | None:
        with self._condition:
            job = self._jobs.get(job_id)
            return None if job is None else job.snapshot()

    def list_snapshots(self) -> tuple[JobSnapshot, ...]:
        with self._condition:
            return tuple(self._jobs[job_id].snapshot() for job_id in self._order if job_id in self._jobs)

    def wait_for_terminal(self, job_id: str, timeout: float | None = None) -> JobSnapshot:
        deadline = None if timeout is None else time.monotonic() + timeout
        with self._condition:
            if job_id not in self._jobs:
                raise KeyError(job_id)
            while self._jobs[job_id].state not in TERMINAL_JOB_STATES:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    raise TimeoutError(f"job did not finish before timeout: {job_id}")
                self._condition.wait(remaining)
            return self._jobs[job_id].snapshot()

    def shutdown(self, *, wait: bool = True) -> None:
        with self._condition:
            self._shutdown = True
            self._condition.notify_all()
        if wait and threading.current_thread() is not self._worker:
            self._worker.join()

    def _report_progress(self, job_id: str, completed_items: int, current_item: str) -> None:
        with self._condition:
            job = self._jobs[job_id]
            if job.state in TERMINAL_JOB_STATES:
                return
            job.completed_items = min(completed_items, job.total_items) if job.total_items is not None else completed_items
            job.current_item = current_item
            snapshot = job.snapshot()
            listener = job.listener
        self._notify_snapshot(snapshot, listener)

    def _report_item_completed(self, job_id: str, completed_items: int, item_name: str) -> None:
        with self._condition:
            job = self._jobs[job_id]
            if job.state in TERMINAL_JOB_STATES:
                return
            job.completed_items = min(completed_items, job.total_items) if job.total_items is not None else completed_items
            job.current_item = item_name
            job.item_results.append(JobItemResult(name=item_name, state="已完成"))
            del job.item_results[:-30]
            snapshot = job.snapshot()
            listener = job.listener
        self._notify_snapshot(snapshot, listener)

    def _report_item_failed(self, job_id: str, item_name: str, error_type: str) -> None:
        with self._condition:
            job = self._jobs[job_id]
            if job.state in TERMINAL_JOB_STATES:
                return
            job.current_item = item_name
            job.item_results.append(JobItemResult(name=item_name, state=f"失败（{error_type}）"))
            del job.item_results[:-30]
            snapshot = job.snapshot()
            listener = job.listener
        self._notify_snapshot(snapshot, listener)

    def _run(self) -> None:
        while True:
            with self._condition:
                while not self._pending and not self._shutdown:
                    self._condition.wait()
                if self._shutdown and not self._pending:
                    return
                job_id = self._pending.popleft()
                job = self._jobs.get(job_id)
                if job is None or job.state in TERMINAL_JOB_STATES:
                    continue
                job.state = JobState.RUNNING
                job.message = "正在执行"
                context = JobContext(
                    job_id=job.job_id,
                    cancel_event=job.cancel_event,
                    _report_progress=lambda completed, label: self._report_progress(job_id, completed, label),
                    _report_item_completed=lambda completed, label: self._report_item_completed(
                        job_id,
                        completed,
                        label,
                    ),
                    _report_item_failed=lambda label, error_type: self._report_item_failed(
                        job_id,
                        label,
                        error_type,
                    ),
                )
                snapshot = job.snapshot()
                listener = job.listener
            self._notify_snapshot(snapshot, listener)
            try:
                operation = job.operation
                if operation is None:
                    continue
                result_message = operation(context) or "操作完成。"
            except JobCancellationRequested:
                with self._condition:
                    partial = job.completed_items > 0
                    job.state = JobState.PARTIAL if partial else JobState.CANCELLED
                    job.message = (
                        "已完成的项目保留；未完成项目已在安全点停止。"
                        if partial
                        else "已在安全点取消；当前未完成项目已清理。"
                    )
                    job.finished_at = time.time()
            except Exception as exc:  # noqa: BLE001 - queue records task failure without killing the worker.
                with self._condition:
                    job.state = JobState.PARTIAL if job.completed_items > 0 else JobState.FAILED
                    job.message = f"已完成 {job.completed_items} 项后失败：{type(exc).__name__}。"
                    job.finished_at = time.time()
            else:
                with self._condition:
                    job.state = JobState.SUCCEEDED
                    job.message = result_message[:400]
                    job.finished_at = time.time()
            operation = None
            with self._condition:
                job.operation = None
                snapshot = job.snapshot()
                listener = job.listener
                job.listener = None
                self._trim_history_locked()
                self._condition.notify_all()
            self._notify_snapshot(snapshot, listener)

    def _notify(self, job: _JobRecord) -> None:
        self._notify_snapshot(job.snapshot(), job.listener)

    @staticmethod
    def _notify_snapshot(snapshot: JobSnapshot, listener: JobListener | None) -> None:
        if listener is not None:
            try:
                listener(snapshot)
            except Exception:  # noqa: BLE001 - UI listeners must not break task execution.
                return

    def _trim_history_locked(self) -> None:
        while len(self._order) > self._history_limit:
            candidate_id = self._order[0]
            candidate = self._jobs[candidate_id]
            if candidate.state not in TERMINAL_JOB_STATES:
                break
            self._order.popleft()
            self._jobs.pop(candidate_id, None)
