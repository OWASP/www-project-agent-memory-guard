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

Replace `rows.append` with a callback that embeds `record.text` and saves that
text and vector together. Return `None` on success and raise on failure. Reusing
an embedding made before redaction can leave the original content searchable.

Have the search callback restrict results to the authenticated tenant and return
`VectorRecord` objects in rank order. If you already have the hits, call
`memory.filter_results(hits, principal="alice")` to avoid a second query.
LangChain users can [wrap an existing vector store](langchain.md#guard-a-vector-store).

Configure `Policy.with_access` with stable, tenant-qualified keys. Authenticate
the principal in your application. The guard checks key access before resolving
a hit, but the backend has already run the search. Only `text` is inspected.
Keep identifiers, scores and routing metadata out of the agent prompt. Inspect
the final prompt again if later processing adds or joins text.

## External documents and context

For a reference, supply `resolve_text` to load the current authorized text on
each read. The example assumes `load_authorized_chunk` checks the tenant,
document version and permissions on every call and raises on missing data.
Return the inspected passage directly to the agent. A second fetch could
return a different version.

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

Pass `resolve_text=resolve` to inspect just the chunk. Add `expand=expand`
to include its predecessor in document order. Similarity rank cannot tell
you which chunk came before this one.

The guard inspects and returns the whole passage once. It rejects an expansion
that omits the hit. Extra context can trigger false positives. If an immutable
key has a baseline for the chunk alone, adding a neighbor will fail verification.
Store a versioned passage under its own key when integrity must cover both.

## Policy decisions

`add()` returns one action per input. Search keeps the backend's scores and
relative order. It may return fewer hits than requested.

| Decision | Write | Read |
| --- | --- | --- |
| Allow | Embed and save | Return the hit |
| Block or access denied | Skip insertion | Omit the hit |
| Quarantine | Hold in `memory.guard.quarantine` | Omit the hit |
| Redact | Embed and save the masked text | Return masked text |
| Redact without a usable redactor | Quarantine | Return `[REDACTED]` |

`Policy.strict()` blocks recognized injection patterns and masks known secrets.
`Policy.permissive()` records findings and allows the content. When replacing
detectors with `detectors=`, check the policy rules for each detector name.
Use `memory.guard.events` to review findings. Confirm persistence separately.

## Limits and errors

Blank or unresolved text, raised detector errors, integrity failures and backend
errors interrupt the operation. Reserve `PolicyViolation` for policy decisions.
In a batch, earlier successful writes remain committed. Stateful detectors may
count failed attempts.

The default `max_chars` is 2,048 per chunk or passage. Split large documents
before ingestion. For token limits, supply `fits_detector(text)` using the
model's tokenizer with special tokens included and truncation disabled.
`MLInjectionDetector` requires this check and a character limit of at most
2,048. It can skip short inputs or suppress model failures. Monitor model
availability separately. Attacks split across chunks can go undetected.

Each wrapper serializes inspection and insertion per record. Limit the number
of hits and neighbor lookups. The guard records classification, writer and new
immutable baselines after successful insertion. These live only for the guard's
lifetime. Preexisting records lack automatic baselines. The backend must provide
durable provenance, rollback and whole-index snapshots. Direct backend calls
bypass the guard.

For standalone threat reports and filtering, see the RAG scanner. Use this
adapter when reads and writes need the same configured MemoryGuard policies.
