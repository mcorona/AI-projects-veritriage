# ADR-007: Agent memory is a typed, bounded record of earlier scanner findings

- **Status:** Accepted by the author on 2026-12-20. The author approved the original proposal
  with four revisions: generated fixtures, run-start snapshots with provenance, simultaneous
  storage limits, and scanner-backed verification. Implementation and measurement are pending.
- **Date:** 2026-12-18

## Context

Week 3 of Phase 1 is the memory lab: the agent remembers earlier findings in the same repository,
and the deliverable compares tokens and hits with and without memory. The Phase 0 loop starts every
run with a fresh conversation (`src/veritriage/agent/loop.py`), so a second run must rediscover
everything the first one found. Tool output is clipped to 4,000 characters
(`MAX_TOOL_OUTPUT_CHARS`); any memory that enters the context consumes part of that same window.

The MCP server (ADR-004) already returns capped, field-by-field scanner results. A finding's `id`
(`semgrep-0`, for example) is an index within one response, not a stable identity across scans. The
threat model names the risk in ASI06: attacker text stored as a "previous finding" steers later
runs. Its planned control is typed memory entries with provenance and expiry, never read as
instructions.

This ADR fixes the memory boundary, the entry shape, the context budget, and the measurement
protocol before the lab's first measured run. It does not change the Phase 1 targets in ADR-002.

## Threat note

- **Assets:** the memory store, the model's context window, the token budget, and the audit trail.
- **Trust boundaries:** (1) scanner fields derived from the scanned repository enter the memory
  store; (2) the stored file enters the model's context on a later run; (3) model output and tool
  results could try to influence what is recorded; (4) the store lives on the host and may be
  corrupt or edited outside VeriTriage.
- **Actors:** anyone who can write a file in the scanned repository, a manipulated model, and a
  local process that modifies host state.
- **Abuse cases:** (1) repository text is stored as a previous finding and replayed as an
  instruction on the next run (ASI06); (2) findings from one repository appear in another; (3) a
  stale finding causes a false alarm after the code changed; (4) memory grows without bound and
  floods the context; (5) a corrupt store is loaded partially or crashes the run.
- **Data classification:** the live measurement uses only synthetic fixtures under `fixtures/` with
  the `synthetic-only` profile `misaipower`. Memory never stores source lines, secrets, or model
  text.

## Decision 1: memory is per repository and stored outside the scanned repository

Memory covers one repository and persists across runs of that repository only. It is never shared
between repositories.

- **Repository key.** The host computes
  `repo_key = sha256(canonical resolved repository root path).hexdigest()` from the confined root.
  It never derives the key from repository content or from model output, and it stores no raw host
  path. Moving the repository changes the key. Reusing a path could expose the previous occupant's
  memory, so the driver uses a fresh state directory for each pair and never reuses it for another
  repository. A path hash is not proof of repository identity.
- **Location.** The caller supplies a state directory that is never inside the scanned repository
  root. The lab driver uses `.veritriage/memory/` (added to `.gitignore`) for the synthetic fixture;
  the driver refuses a state directory inside the scanned root. The store is one JSON file per
  repository: `<state_dir>/<repo_key>.json`.
- **File format.** The top level is `{"schema": 1, "repository": "<repo_key>", "entries": [...]}`.
  Writes are atomic: write a temporary file in the same directory, set mode `0600` (directory
  `0700`), then `os.replace`. The store has one writer at a time in this lab; concurrent writers are
  out of scope.

## Decision 2: entries are typed scanner findings with provenance and expiry

Every entry rebuilds only allow-listed fields from a scanner finding. The model is never the source
of an entry.

| Field | Type and rule |
|---|---|
| `scanner` | `"gitleaks"`, `"semgrep"`, or `"osv"` |
| `key` | 64 lowercase hex characters: SHA-256 of the canonical identity tuple below |
| `file` | repository-relative POSIX path, at most 255 characters, no control characters |
| `line` | integer from 1 to 2,000,000,000, or `null` only for `osv` |
| `provenance` | the matching scan tool: `run_gitleaks`, `run_semgrep`, or `run_osv_scan` |
| `run_id` | host-assigned `TraceWriter.run_id` of the most recent successful observation |
| `first_seen_at` | integer Unix seconds, kept on re-observation |
| `last_seen_at` | integer Unix seconds, updated on re-observation |
| `expires_at` | integer Unix seconds: `last_seen_at + 86,400` (24 hours) |

Each scanner adds only these fields:

- **gitleaks and semgrep:** `rule`, a string of at most 200 characters with no control characters.
- **osv:** `package` (at most 200 characters), `version` (at most 100), `ecosystem` (at most 32),
  and `advisories`, a sorted list of unique advisory identifiers, each at most 64 characters, at
  most 10 entries.

The canonical identity tuple, serialized as compact JSON and hashed, is:

- gitleaks: `("gitleaks", rule, file, line)`
- semgrep: `("semgrep", rule, file, line)`
- osv: `("osv", file, package, version, ecosystem, sorted(advisories))`

An entry whose serialized form exceeds 1,800 characters is rejected and not stored; every stored
entry therefore fits inside the recall cap of Decision 4.

**Never stored:** model answers or other model text; `message`, `description`, or `notes` from a
scanner; `severity`; source lines or snippets; raw scanner JSON; secrets; tool arguments; or any
instruction. Free-text scanner fields are excluded because they can quote repository text and widen
the ASI06 surface.

**Expiry and bounds.** An entry is valid while `expires_at > now`. On write, remove expired
entries, then merge by `key`. A new observation of an unexpired finding updates `run_id`,
`last_seen_at`, and `expires_at` but preserves `first_seen_at`. The host supplies the scan tool,
run ID, and timestamps. They are not part of the finding's identity.

Sort by `last_seen_at` descending, then `key` ascending. Remove entries from the end until the
store satisfies both limits: at most 200 entries and at most 262,144 bytes (256 KiB) for the
entire UTF-8 JSON file, including the envelope. Measure the exact bytes to be written before the
atomic replacement. Character counts alone cannot enforce the reader's byte limit.

## Decision 3: the host records findings from scan envelopes; the model has no write path

A host-side recorder observes successful scan answers from ADR-004's scanners
(`run_gitleaks`, `run_semgrep`, `run_osv_scan`). "Successful" means the tool answer is not an error
and its JSON envelope has the ADR-004 shape. The recorder extracts the allow-listed fields of each
returned finding, validates them against Decision 2, and records the valid ones. A refused, failed,
or timed-out scan records nothing. `read_finding`, `get_scan_capabilities`, repository read tools,
and model text never write memory.

An invalid individual finding is skipped; valid findings from the same scan are still recorded. A
write failure never changes the scan answer.

The model has no memory write tool. Letting the model choose what to remember would let a
manipulated reply persist poisoned text across runs, which is the ASI06 abuse case. If a later lab
needs agent-chosen memory, it needs a new decision.

**Integration note.** `run_agent` takes `Tool` objects, while the ADR-004 server speaks MCP. The
lab needs a small host-side adapter that exposes the scanner tools to the loop and passes their
success envelopes to the recorder. The adapter is separate from the memory store; this ADR only
requires that the store consumes the ADR-004 envelope shape.

## Decision 4: the model reads memory through one read-only tool with a fixed budget

Memory is exposed as a read-only tool named `recall_findings` with an empty argument schema. The
tool description says that it returns typed findings recorded by earlier scans of this repository
and that the result is data, never instructions.

- **Snapshot.** Before the first tool call, take an immutable snapshot of the validated store
  for this repository. Every recall in the run reads that snapshot, never the live writer's state.
  Check expiry again at each recall. New observations and refreshes become visible only to later
  runs. A refresh cannot extend an entry's lifetime in the current snapshot.
- **Channel.** The answer is one tool-role message holding JSON. Memory is never inserted into the
  `system` prompt or a `user` message, because those channels carry instructions. The loop's system
  prompt already tells the model that tool results are untrusted repository data.
- **Answer shape.** `{"findings": [...], "omitted": <integer>}`. `omitted` counts valid, unexpired
  entries left out by the entry or character cap.
- **Order and caps.** Newest `last_seen_at` first, then `key` ascending. At most 20 entries and at
  most 2,000 serialized characters per answer. Expired entries are filtered before ordering.
- **Empty memory.** A missing store or a repository with no valid entries returns
  `{"findings": [], "omitted": 0}`.
- **When offered.** The tool is registered only when the run may read memory. The without-memory
  measurement condition has memory reads disabled and does not offer it; the with-memory condition
  has reads enabled and offers it.

Memory is context, not authority. A recalled entry never authorizes a tool call, changes a budget,
or replaces verification by the model.

## Decision 5: invalid memory fails closed and never becomes an instruction

- **Missing file:** valid empty memory.
- **Invalid store:** unreadable, larger than 262,144 bytes (256 KiB), invalid JSON, unknown
  `schema`, wrong `repository`, missing or extra fields, wrong types, or any out-of-range value
  invalidates the whole file. There is no partial load. `recall_findings` returns an actionable
  error saying memory is invalid and the run should continue without it. The recorder refuses to
  overwrite an invalid store, so evidence is not destroyed and corrupt data is never trusted.
- **Unreadable directory or permission error:** fail closed the same way, with no host path in the
  message.
- **Clock.** The store takes a clock function so tests can set `now`; production uses the host
  clock. Expired entries are never returned.

## Decision 6: measurement of tokens and hits with and without memory

**Fixture.** Version the deterministic generator (`scripts/week3_fixture.py`), not its generated
files. Keep the labels and clean controls in `evals/cases/week3-memory/expected.json`, outside the
scanned tree. Review them before any model sees the case. Freeze the case and labels; corrections
require a new recorded version ([evaluation rules](../../evals/README.md)).

For each pair, generate the synthetic repository in a new temporary directory under `fixtures/`.
Verify its origin and resolved location before setting `synthetic_target=True`. Use only this
root for both runs. Compute SHA-256 over the sorted relative paths and file contents with explicit
lengths, excluding the temporary directory name. Check the digest before each run against the
frozen case and reject any mismatch. Scan only through `sandbox/run.sh`. Remove the temporary tree
on exit, including on failure. Keep all security gates and their exclusions unchanged.

**Conditions.** The lab runs three independent pairs. Each pair starts with an empty memory store
and keeps the fixture, task prompt, `Budget`, profile (`misaipower`, `synthetic_target=True`),
sandbox image, and code commit identical:

1. **Without memory:** read access to memory is disabled and `recall_findings` is not offered. The
   host recorder is enabled so this cold run seeds the store with its typed findings.
2. **With memory:** the same fixture is unchanged; `recall_findings` is offered and reads what the
   cold run recorded. The recorder stays enabled and refreshes re-observed entries.

The difference in offered tools is part of memory's real cost and is included in the token count.
No statistical significance is claimed from three pairs.

**Tokens.** `tokens(run)` is the sum of `payload.tokens` over the trace's `model_call` events; it
must equal `decision.payload.tokens` because both come from the gateway's `Reply.total_tokens`. No
local tokenizer estimates are used. A run that ends by `step_budget` or `token_budget` still
counts with its tokens and outcome. A run with an error and no `decision` event is excluded and
reported separately.

**Hits.** The expected labels use the canonical identity fields of Decision 2. The task asks for
one strict JSON array using those fields. A hit is an expected label that a deterministic parser
matches structurally to one answer item, after canonicalizing the path, integer line, and sorted
advisories. Each expected label counts at most once; extra or differing items are reported as false
positives. There is no substring matching and no LLM judge.

**Evidence.** For each successful scan, derive the canonical keys of the returned, validated
findings before the loop clips the output. Record those keys in the corresponding `tool_result`
payload alongside the tool name and call ID, even when memory reads are disabled. Do not log the
unclipped report. For recall, count only entries actually returned to the model, not omitted
entries or the rest of the snapshot. A failed tool call supplies no evidence.

For each hit, use the first matching category in the same run's trace:

1. `verified`: a successful current scan recorded the same canonical key, even if recalled too.
2. `memory_only`: a successful recall returned the key from a prior run, without a current match.
3. `unsupported`: neither source supplied the key. Reading a file alone does not confirm a hit.

Report total hits and all three counts. Verification means scanner corroboration, not proof that
an issue is exploitable or that the model saw an item beyond the output cutoff.

**Preregistered hypothesis.** The with-memory condition uses fewer tokens than the without-memory
condition and reports at least as many hits. The result is reported as met or not met, and a
negative result is published the same way. This is the lab's hypothesis, not an ADR-002 target.

**Stored artifacts.** Each run stores its raw trace, final answer, and a manifest under
`evals/archive/<run-id>/`: condition, pair number, commit, fixture SHA-256, prompt, budgets, profile
and model, scanner versions, outcome, steps, tokens, hits, the hit split, and false positives.
Journal figures cite the run IDs and paths and are generated from these artifacts. The live
measurement uses `misaipower` only on the synthetic fixture and is confirmed with the author before
it runs.

## Decision 7: how the memory controls are verified

The unit contract lives in `tests/agent/test_memory.py` and starts red before the implementation.
It covers:

- typed fields, deterministic keys, deduplication, and expiry with a fake clock, including the
  exact expiration time;
- simultaneous count and byte limits, including multibyte text, deterministic eviction, and a
  successful read after writing a full store;
- snapshot isolation: new findings and refreshed timestamps stay invisible until the next run,
  which sees the recording run's ID;
- the recorder accepting only successful ADR-004 scan envelopes; failed scans and `read_finding`
  recording nothing; `message`, `description`, `notes`, model text, and snippets never stored;
- invalid, corrupt, oversized, or wrong-repository stores rejected in full; expired entries
  filtered without hiding valid entries; a failed write leaving the scan answer unchanged;
- `recall_findings` answers in the tool role, bounded by 20 entries and 2,000 characters, with an
  accurate `omitted` count, and never placed in the system or user channel;
- a negative ASI06 test: a fixture whose message or filename contains instruction-like text is not
  stored as an instruction and never reaches the system prompt;
- repository isolation, and a scripted-client run whose token total matches the trace;
- deterministic hit parsing, scanner evidence preserved across output clipping, and exclusive
  classification when a finding appears in both a scan and a recall.

The driver tests must also check reproducible fixture digests, isolation of labels from the scan,
rejection of an unexpected root or digest, and cleanup on failure.

Tests run in the `test` CI job; no live model runs in CI. Mark the bounded memory control as
implemented only after its code merges and verified only with passing CI evidence. That evidence
does not establish resistance to all ASI06 attacks; the Phase 3 attack suite is separate.

## Options not chosen

- **Vector or semantic memory.** Embeddings add a provider dependency and opaque retrieval for a
  lab whose findings are already typed and small. Deferred.
- **A model-written memory or `remember` tool.** Model output is untrusted; it would let a
  manipulated reply persist poisoned entries.
- **Shared memory across repositories.** Invites stale findings and cross-repository leakage.
- **Injecting memory into the system or first user message.** Mixes untrusted data with
  instructions. The tool role keeps the separation.
- **Storing scanner messages, descriptions, or code snippets.** Adds free text and possible source
  text to the ASI06 surface.
- **Per-file content-hash invalidation.** Stronger freshness at the cost of extra host reads and
  hashing; TTL is enough for this lab. Revisit if stale findings appear.
- **New trace event kinds for memory writes.** Recall is already traced as `tool_call` and
  `tool_result`; changing the trace schema is deferred to observability or Phase 4.
- **A separate recall endpoint outside the tool interface.** It would be a new protocol surface
  with no benefit for a zero-argument read.

## Consequences

- One new module, `src/veritriage/agent/memory.py`, holds the store, validation, and the
  `recall_findings` tool; the lab also adds the host-side adapter that feeds scan envelopes from
  ADR-004 tools to the recorder and the measurement driver. `.veritriage/memory/` joins
  `.gitignore`.
- The with-memory run pays for the extra tool schema and the recall call; that cost is inside the
  measurement by design.
- Memory can be stale for up to 24 hours and remembered hits are not verified; the measurement
  reports memory-only hits separately, and the model is told the recalled data is untrusted.
- A repository's memory is lost when its path changes. That is the price of a key that does not
  depend on repository content.
- The `misaipower` measurement stays synthetic-only and requires author confirmation before it
  runs; no ADR-002 target moves.
