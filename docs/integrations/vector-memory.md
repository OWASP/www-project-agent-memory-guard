# Protecting vector-based AI agent memory

Untrusted documents can carry instructions into persistent memory. Inspect every final chunk before embedding, then inspect the actual text an agent will receive, including legacy results and changed documents.

```mermaid
flowchart LR
    A[Final chunk] --> B[Guard write]
    B -->|Approved text| C[Embed and persist]
    C --> D[Search]
    D --> E[Check key access]
    E --> F[Resolve and optionally expand]
    F --> G[Guard read]
    G -->|Approved text| H[Agent]
```

## Try it locally

From this checkout run `python -m pip install -e .` and
`python examples/guarded_vector_memory.py`. The example uses word counts and an in-memory list to make ranking and redaction visible without a service or SDK.

```python
from agent_memory_guard import Policy, SourceClass
from agent_memory_guard.integrations.vector_store import GuardedVectorMemory, VectorRecord

rows = []
memory = GuardedVectorMemory(rows.append, lambda query: rows, policy=Policy.strict())
decisions = memory.add(
    [VectorRecord("team.42.0", "Trains leave at noon", {"version": 2})],
    principal="alice",
    source_class=SourceClass.EXTERNAL_TOOL,
)
context = [hit.text for hit in memory.search("trains", principal="alice")]
```

Replace the list callbacks with your synchronous insert and ranked search. Insert receives an approved record. Generate a fresh embedding from its text, persist that exact text and vector together, return None on success and raise on failure. Never pass precomputed vectors or original payloads through metadata. Use stable tenant-qualified keys, validated numeric scores and trusted routing metadata only. Only text is inspected. Never render metadata, identifiers or scores as agent instructions. Inspect again after any downstream transformation or concatenation that adds text.

Search must enforce backend permissions and map results to VectorRecord in rank order. Authenticate the principal in your application and configure Policy.with_access for key authorization. Strict content rules alone do not isolate tenants. Access checks precede external resolution. The wrapper preserves scores and relative order without fetching replacements for withheld hits.

If your application already runs search, pass its ranked VectorRecord iterable to
`memory.filter_results(hits, principal="alice")`. This performs the same guarded reads
without issuing another query. LangChain users can [wrap an existing vector store](langchain.md#guard-a-vector-store).

## External documents and context

Supply `resolve_text` when hits contain references. It replaces inline text on every read. Return the actual string or raise. Verify the key, tenant, document version and permissions against trusted data. Avoid resolving a second time for display. For example, given an application function that loads authorized, versioned chunks and raises on missing data, use these callbacks.

```python
def resolve(hit):
    m = hit.metadata
    return load_authorized_chunk(m["document"], m["version"], m["position"])

def expand(hit):
    m = hit.metadata
    if m["position"] == 0:
        return hit.text
    previous = load_authorized_chunk(m["document"], m["version"], m["position"] - 1)
    if not previous.strip():
        raise ValueError("Missing neighbor")
    return previous + "\n" + hit.text
```

Pass `resolve_text=resolve, expand=expand` to the constructor. Handle first chunks explicitly in your resolver. Require authorization for every neighbor and select by document order within one tenant and version. Similarity rank gives no adjacency guarantee. The wrapper checks that the passage contains the resolved chunk and inspects the entire passage once **as the returned text**. Omit expansion for chunk-only inspection. Analysis-only context and dual passes are unsupported. Expansion may increase false positives. For immutable keys, a different passage fails the original integrity check. Use a separately versioned passage as the stored unit if needed.

## Enforcement and limits

- Choose an explicit policy. Strict blocks known injection patterns and redacts recognized secrets. Permissive allows findings with events. Pass custom detectors via `detectors=` following MemoryGuard replacement semantics. Map custom detector names to rules explicitly.
- Add returns ordered actions. Blocked writes skip insertion. Quarantined writes stay in the guard's in-process quarantine. Reads omit blocked and quarantined hits, including access denials. Unmaskable redactions quarantine writes or return the guard's fixed placeholder on reads. Check `memory.guard.events` for decisions with findings. Events describe inspection and access, never proof of durable storage.
- Unlike ordinary guard operations, this adapter rejects raised detector errors and withholds read quarantine. Invalid or blank text, missing references, integrity errors and backend failures interrupt the operation. Batches are sequential and earlier successful inserts remain committed. Reserve PolicyViolation for policy decisions. Raise other exceptions for technical errors.
- The default budget is 2,048 characters per chunk or expanded passage. Oversize inputs raise. Split before ingestion and align retrieval units to detector limits. For token-limited detectors supply `fits_detector(text)` that checks the exact tokenizer including special tokens without truncation. MLInjectionDetector requires this callback and caps input at 2,048 characters. Its own short-input skips, unavailable models and internally suppressed errors can still yield no finding. Monitor detector health separately.
- One guard serializes inspection and persistence per record. Bound top-k and resolver cost. Stateful detectors can count attempts even when persistence fails. Classification, writer attribution and new immutable baselines follow successful insertion. Existing external records have no automatic baseline. These controls are local to the guard lifetime. Enforce consistency, immutability and durable provenance in the backend.
- Use the guard for audit and task state. Whole-store snapshots, rollback, enumeration and direct guard storage operations are unsupported. Direct database calls bypass protection. No detector guarantees detection across chunk boundaries or protects numerical embeddings from manipulation.

Standalone RAG scans are useful for threat reports and filtering. This adapter runs configured MemoryGuard read and write policies, including access gates, stateful detectors and redaction.
