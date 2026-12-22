"""Scan files in worker processes when there is enough work to pay for starting them."""

from __future__ import annotations

import os
import sys
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import ProcessPoolExecutor
from types import TracebackType
from typing import Any

from .crossfile import FileScan
from .discovery import DiscoveredFile

MIN_BYTES = 1_500_000  # below this, one process is done before the workers have started
MAX_WORKERS = 8

ScanFile = Callable[[DiscoveredFile, Any], "FileScan | None"]

_job: tuple[ScanFile, Any] | None = None


def _init_worker(scan_file: ScanFile, ctx: Any) -> None:
    global _job
    _job = (scan_file, ctx)


def _work(item: DiscoveredFile) -> FileScan | None:
    assert _job is not None
    return _job[0](item, _job[1])


def auto_jobs() -> int:
    return min(MAX_WORKERS, os.cpu_count() or 1)


def _size(item: DiscoveredFile) -> int:
    try:
        return item.path.stat().st_size
    except OSError:
        return 0


class Scanner:
    """Runs ``scan_file`` over files, in input order. Use as a context manager."""

    def __init__(self, scan_file: ScanFile, ctx: Any, jobs: int = 1) -> None:
        self.scan_file = scan_file
        self.ctx = ctx
        self.jobs = jobs
        self._pool: ProcessPoolExecutor | None = None
        self._old_safe_path = os.environ.get("PYTHONSAFEPATH")
        # Worker interpreters start as `python -c ...`, which puts the current directory first on
        # sys.path. That is often the untrusted directory being scanned: a planted multiprocessing.py
        # would run. PYTHONSAFEPATH prevents it; if the interpreter ignores the variable, stay serial.
        if sys.flags.ignore_environment and not sys.flags.safe_path:
            self.jobs = 1

    def __enter__(self) -> Scanner:
        return self

    def __exit__(self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None) -> None:
        self._close()

    def _close(self) -> None:
        if self._pool is None:
            return
        self._pool.shutdown(cancel_futures=True)
        self._pool = None
        if self._old_safe_path is None:
            os.environ.pop("PYTHONSAFEPATH", None)
        else:
            os.environ["PYTHONSAFEPATH"] = self._old_safe_path

    def _parallel(self, items: list[DiscoveredFile]) -> list[FileScan | None]:
        if self._pool is None:
            os.environ["PYTHONSAFEPATH"] = "1"
            self._pool = ProcessPoolExecutor(self.jobs, initializer=_init_worker, initargs=(self.scan_file, self.ctx))
        return list(self._pool.map(_work, items, chunksize=4))

    def scan(self, files: Iterable[DiscoveredFile]) -> Iterator[FileScan]:
        items = list(files)
        results: Iterable[FileScan | None] | None = None
        if self.jobs > 1 and len(items) > 1 and (self._pool is not None or sum(map(_size, items)) >= MIN_BYTES):
            try:
                results = self._parallel(items)
            except (OSError, ImportError, RuntimeError):  # no process support here, or a worker was killed
                self._close()
                self.jobs = 1
        if results is None:
            results = (self.scan_file(item, self.ctx) for item in items)
        return (r for r in results if r is not None)
