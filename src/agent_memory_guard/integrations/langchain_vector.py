"""Optional LangChain vector operations using the generic vector memory guard."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Iterable, Mapping, Sequence
from typing import Any
from uuid import uuid4

from langchain_core.documents import Document
from langchain_core.retrievers import BaseRetriever
from langchain_core.vectorstores import VectorStore
from pydantic import Field

from agent_memory_guard import Action, MemoryClass, MemoryGuard, Policy, SourceClass
from agent_memory_guard.detectors.base import Detector
from agent_memory_guard.integrations.vector_store import GuardedVectorMemory, VectorRecord


def _document(record: VectorRecord) -> Document:
    if record.text is None:
        raise ValueError("Missing approved text")
    return Document(id=record.key, page_content=record.text, metadata=dict(record.metadata))


class _GuardedRetriever(BaseRetriever):
    search: Callable[[str], list[Document]] = Field(exclude=True, repr=False)

    def _get_relevant_documents(self, query: str, **kwargs: Any) -> list[Document]:
        return self.search(query)


class GuardedVectorStore:
    """Wrap synchronous LangChain stores with stable IDs and explicit metadata selection.

    Bind one authenticated principal and trusted backend filters at construction.
    Only approved IDs are returned by additions. Async methods run in a worker thread.
    """

    def __init__(
        self,
        store: VectorStore,
        *,
        policy: Policy,
        principal: str | None = None,
        source_class: SourceClass = SourceClass.UNKNOWN,
        cls: MemoryClass | None = None,
        key_from_document: Callable[[Document], str | None] | None = None,
        metadata_keys: Iterable[str] = (),
        search_kwargs: Mapping[str, Any] | None = None,
        detectors: Iterable[Detector] | None = None,
        resolve_text: Callable[[VectorRecord], str] | None = None,
        expand: Callable[[VectorRecord], str] | None = None,
        max_chars: int = 2048,
        fits_detector: Callable[[str], bool] | None = None,
    ) -> None:
        self._store = store
        self._principal = principal
        self._source_class = source_class
        self._cls = cls
        self._key = key_from_document
        if isinstance(metadata_keys, str):
            raise ValueError("Pass a sequence of metadata keys")
        self._metadata_keys = tuple(metadata_keys)
        self._options = dict(search_kwargs or {})
        if "k" in self._options:
            raise ValueError("Pass k to the search method")
        self._memory = GuardedVectorMemory(
            self._insert,
            self._hits,
            policy=policy,
            detectors=detectors,
            resolve_text=resolve_text,
            expand=expand,
            max_chars=max_chars,
            fits_detector=fits_detector,
        )

    @property
    def guard(self) -> MemoryGuard:
        """Inspect policy events, quarantine and task state."""
        return self._memory.guard

    def _metadata(self, data: Mapping[str, Any]) -> dict[str, Any]:
        return {key: data[key] for key in self._metadata_keys if key in data}

    def _insert(self, record: VectorRecord) -> None:
        ids = self._store.add_documents([_document(record)], ids=[record.key])
        if ids != [record.key]:
            raise RuntimeError("Backend did not acknowledge the requested document ID")

    def add_texts(
        self,
        texts: Iterable[str],
        metadatas: Sequence[dict[str, Any]] | None = None,
        *,
        ids: Sequence[str] | None = None,
    ) -> list[str]:
        """Validate batch alignment before embedding any approved record."""
        if isinstance(texts, (str, bytes)) or isinstance(ids, (str, bytes)):
            raise ValueError("Pass a sequence of texts and a sequence of IDs")
        values = list(texts)
        keys = list(ids) if ids is not None else [str(uuid4()) for _ in values]
        if len(keys) != len(values) or (metadatas is not None and len(metadatas) != len(values)):
            raise ValueError("Expected one ID and metadata entry per text")
        if any(type(key) is not str or not key.strip() for key in keys):
            raise ValueError("Expected nonempty string IDs")
        if len(set(keys)) != len(keys):
            raise ValueError("Duplicate IDs in batch")
        records = [
            VectorRecord(
                key, values[i], self._metadata(metadatas[i]) if metadatas is not None else {}
            )
            for i, key in enumerate(keys)
        ]
        actions = self._memory.add(
            records, principal=self._principal, source_class=self._source_class, cls=self._cls
        )
        return [
            key for key, action in zip(keys, actions) if action in (Action.ALLOW, Action.REDACT)
        ]

    def add_documents(
        self, documents: Sequence[Document], *, ids: Sequence[str] | None = None
    ) -> list[str]:
        if ids is None:
            ids = [doc.id if doc.id is not None else str(uuid4()) for doc in documents]
        return self.add_texts(
            [doc.page_content for doc in documents], [doc.metadata for doc in documents], ids=ids
        )

    def _record(self, doc: Document, score: float | None = None) -> VectorRecord:
        key = self._key(doc) if self._key is not None else doc.id
        if key is None:
            raise ValueError("Missing document ID. Configure key_from_document for this store")
        return VectorRecord(key, doc.page_content, self._metadata(doc.metadata), score)

    def _hits(self, query: str, k: int = 4) -> Iterable[VectorRecord]:
        for doc in self._store.similarity_search(query, k=k, **self._options):
            yield self._record(doc)

    def similarity_search(self, query: str, k: int = 4) -> list[Document]:
        hits = self._memory.filter_results(self._hits(query, k), principal=self._principal)
        return [_document(hit) for hit in hits]

    def similarity_search_with_score(self, query: str, k: int = 4) -> list[tuple[Document, float]]:
        pairs = self._store.similarity_search_with_score(query, k=k, **self._options)
        hits = self._memory.filter_results(
            (self._record(doc, score) for doc, score in pairs), principal=self._principal
        )
        result = []
        for hit in hits:
            if hit.score is None:
                raise ValueError("Missing similarity score")
            result.append((_document(hit), hit.score))
        return result

    def as_retriever(self, *, k: int = 4) -> BaseRetriever:
        """Return a LangChain retriever whose invoke and ainvoke both use the guard."""
        return _GuardedRetriever(search=lambda query: self.similarity_search(query, k))

    async def aadd_texts(
        self,
        texts: Iterable[str],
        metadatas: Sequence[dict[str, Any]] | None = None,
        *,
        ids: Sequence[str] | None = None,
    ) -> list[str]:
        return await asyncio.to_thread(self.add_texts, texts, metadatas, ids=ids)

    async def aadd_documents(
        self, documents: Sequence[Document], *, ids: Sequence[str] | None = None
    ) -> list[str]:
        return await asyncio.to_thread(self.add_documents, documents, ids=ids)

    async def asimilarity_search(self, query: str, k: int = 4) -> list[Document]:
        return await asyncio.to_thread(self.similarity_search, query, k)

    async def asimilarity_search_with_score(
        self, query: str, k: int = 4
    ) -> list[tuple[Document, float]]:
        return await asyncio.to_thread(self.similarity_search_with_score, query, k)
