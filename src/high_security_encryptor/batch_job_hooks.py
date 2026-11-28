"""Optional cooperative progress and cancellation hooks for batch workflows."""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar, Token
from dataclasses import dataclass
from typing import Callable, Iterator


@dataclass(frozen=True)
class BatchJobHooks:
    report_progress: Callable[[int, str], None]
    check_cancelled: Callable[[], None]
    report_item_completed: Callable[[int, str], None] | None = None
    report_item_failed: Callable[[str, str], None] | None = None


_ACTIVE_HOOKS: ContextVar[BatchJobHooks | None] = ContextVar("hse_batch_job_hooks", default=None)


@contextmanager
def batch_job_hooks(hooks: BatchJobHooks) -> Iterator[None]:
    token: Token[BatchJobHooks | None] = _ACTIVE_HOOKS.set(hooks)
    try:
        yield
    finally:
        _ACTIVE_HOOKS.reset(token)


def report_batch_checkpoint(completed_items: int, current_item: str) -> None:
    """Report one source boundary and honor cancellation before the next item."""

    hooks = _ACTIVE_HOOKS.get()
    if hooks is None:
        return
    hooks.check_cancelled()
    hooks.report_progress(completed_items, current_item)


def report_batch_completion(completed_items: int, current_item: str) -> None:
    """Report an item that finished its atomic write successfully."""

    hooks = _ACTIVE_HOOKS.get()
    if hooks is not None:
        if hooks.report_item_completed is None:
            hooks.report_progress(completed_items, current_item)
        else:
            hooks.report_item_completed(completed_items, current_item)


def report_batch_failure(current_item: str, error_type: str) -> None:
    """Record only the failed item's basename and exception class name."""

    hooks = _ACTIVE_HOOKS.get()
    if hooks is not None and hooks.report_item_failed is not None:
        hooks.report_item_failed(current_item, error_type)
