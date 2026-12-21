"""Guard final chunks before embedding and resolved search results before release."""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from math import isfinite
from threading import RLock
from typing import Any

from agent_memory_guard import (
    Action,
    MemoryClass,
    MemoryGuard,
    Policy,
    PolicyViolation,
    SourceClass,
)
from agent_memory_guard.detectors.base import Detector
from agent_memory_guard.detectors.ml_injection import MLInjectionDetector


@dataclass(frozen=True)
class VectorRecord:
    """Use trusted routing metadata only. Only text is inspected."""

    key: str
    text: str | None = None
    metadata: Mapping[str, Any] = field(default_factory=dict)
    score: float | None = None


class _VectorGuard(MemoryGuard):
    _fail_closed = True


class _BoundaryStore:
    """Expose one hit or one pending insert to the ordinary guard pipeline."""

    def __init__(self, insert: Callable[[VectorRecord], None]) -> None:
        self.insert: Callable[[VectorRecord], Any] = insert
        self.lock = RLock()
        self.record: VectorRecord | None = None
        self.resolve: Callable[[VectorRecord], str] | None = None
        self.value: str | None = None

    @contextmanager
    def bind(
        self, record: VectorRecord, resolve: Callable[[VectorRecord], str] | None = None
    ) -> Iterator[None]:
        with self.lock:
            if self.record is not None:
                raise RuntimeError("Recursive vector operation")
            self.record, self.resolve = record, resolve
            try:
                yield
            finally:
                self.record = self.resolve = self.value = None

    def __contains__(self, key: str) -> bool:
        return self.record is not None and self.record.key == key and self.resolve is not None

    def get(self, key: str, default: Any = None) -> Any:
        if self.record is None or self.record.key != key or self.resolve is None:
            return default
        # verify() and read() must see the same version, even for mutable references.
        if self.value is None:
            self.value = self.resolve(self.record)
        return self.value

    def set(self, key: str, value: Any) -> None:
        if self.record is None or self.record.key != key or self.resolve is not None:
            raise RuntimeError("No pending vector insert")
        outcome: Any = self.insert(replace(self.record, text=_text(value)))
        if outcome is not None:
            raise TypeError("insert must return None on success and raise on failure")

    def delete(self, key: str) -> None:
        raise NotImplementedError

    def keys(self) -> Iterator[str]:
        return iter(())  # No preloaded keys to baseline at guard construction.

    def items(self) -> Iterator[tuple[str, Any]]:
        raise NotImplementedError


def _text(value: Any) -> str:
    if type(value) is not str or not value.strip():
        raise ValueError("Expected a nonempty string")
    return value


def _key(record: VectorRecord) -> str:
    # Reject raw SDK objects or subclasses that could retain uninspected fields.
    if type(record) is not VectorRecord or not isinstance(record.metadata, Mapping):
        raise ValueError("Expected a normalized VectorRecord with routing metadata")
    if record.score is not None and (
        type(record.score) not in (float, int) or not isfinite(record.score)
    ):
        raise ValueError("Invalid similarity score")
    return _text(record.key)


class GuardedVectorMemory:
    """Synchronous callbacks. Insert must embed approved text and raise on failure."""

    def __init__(
        self,
        insert: Callable[[VectorRecord], None],
        search: Callable[[str], Iterable[VectorRecord]],
        *,
        policy: Policy,
        detectors: Iterable[Detector] | None = None,
        resolve_text: Callable[[VectorRecord], str] | None = None,
        expand: Callable[[VectorRecord], str] | None = None,
        max_chars: int = 2048,
        fits_detector: Callable[[str], bool] | None = None,
    ) -> None:
        if policy is None:
            raise ValueError("An explicit policy is required")
        if type(max_chars) is not int or max_chars < 1:
            raise ValueError("max_chars must be a positive integer")
        configured = None if detectors is None else list(detectors)
        if any(isinstance(d, MLInjectionDetector) for d in configured or ()):
            if max_chars > 2048 or fits_detector is None:
                raise ValueError(
                    "ML inspection requires a token budget check and max_chars <= 2048"
                )
        self._store = _BoundaryStore(insert)
        self.guard = _VectorGuard(
            self._store, policy=policy, detectors=configured, snapshot_on_block=False
        )
        self._search = search
        self._resolve_text = resolve_text
        self._expand = expand
        self._max_chars = max_chars
        self._fits_detector = fits_detector

    def _bounded(self, value: Any) -> str:
        text = _text(value)
        if len(text) > self._max_chars or (
            self._fits_detector is not None and not self._fits_detector(text)
        ):
            raise ValueError("Text exceeds inspection budget")
        return text

    def _resolve(self, hit: VectorRecord) -> str:
        text = self._bounded(
            self._resolve_text(hit) if self._resolve_text is not None else hit.text
        )
        if self._expand is None:
            return text
        passage = self._bounded(self._expand(replace(hit, text=text)))
        if text not in passage:
            raise ValueError("Expanded passage omits retrieved text")
        return passage

    def add(
        self,
        records: Iterable[VectorRecord],
        *,
        principal: str | None = None,
        source_class: SourceClass = SourceClass.UNKNOWN,
        cls: MemoryClass | None = None,
    ) -> list[Action]:
        """Return ordered decisions. Technical failures interrupt the batch."""
        actions = []
        for record in records:
            key = _key(record)
            text = self._bounded(record.text)
            with self._store.bind(record):
                try:
                    action = self.guard.write(
                        key,
                        text,
                        principal=principal,
                        source_class=source_class,
                        cls=cls,
                        source="vector",
                    )
                except PolicyViolation:
                    action = Action.BLOCK
                actions.append(action)
        return actions

    def search(self, query: str, *, principal: str | None = None) -> list[VectorRecord]:
        """Keep rank and routing information while replacing the entire text payload."""
        return self.filter_results(self._search(query), principal=principal)

    def filter_results(
        self, hits: Iterable[VectorRecord], *, principal: str | None = None
    ) -> list[VectorRecord]:
        """Apply the same read gate to an application's existing ranked results."""
        results = []
        for hit in hits:
            key = _key(hit)
            with self._store.bind(hit, self._resolve):
                try:
                    text = self.guard.read(key, principal=principal, sink="vector")
                except PolicyViolation:
                    continue
                results.append(replace(hit, text=_text(text)))
        return results
