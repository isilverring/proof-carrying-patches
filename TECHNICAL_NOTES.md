# Verifier behavior

The manifest identifier is SHA-256 of the canonical manifest without its identifier
field. Canonicalization uses sorted JSON keys, compact separators and UTF-8.
The trace begins at SHA-256 of the format-domain string `PCP-TRACE-V1`; extension
hashes the concatenation of the decoded previous and event digests. The conformance
vectors in the analysis supplement specify exact encodings.

Commitments detect changes relative to a fixed trusted identity. PCP uses unsigned digests. A producer can create a new identity by changing files and recomputing their commitments.
Acceptance does not independently authenticate the producer or historical actions.

| Obligation | Implemented behavior and boundary |
|---|---|
| Integrity | Checks manifest identity, listed payload digests, and dedicated patch, recipe, and trace bindings. Snapshot and evidence-index references are not independently matched to the general artifact entries. |
| Trace | Event and chain hashes and final head; indices are not independently required to be contiguous. |
| Coverage | Compares the manifest's declared coverage with the policy threshold. Hunk support and dynamic coverage require independent checks. |
| JUnit | Checks artifact presence, type and digest. Generic verification does not parse XML assertions or counts. |
| Replay | Reconstructs the source, applies the patch, executes recipe commands and checks exit status. Benchmark adapters define test-sensitive statuses. It does not require stdout equality or compare producer and consumer statuses. |
| Command environment | Capture and replay apply declared overrides to inherited process environment. Host dependencies remain relevant. |
| Policy | Artifact/tool requirements, allowed labels, trace length, coverage threshold and recorded network-use flags. Repeated-run requirements are not enforced and network use is not actively monitored. |
| Control flow | Completes enabled static checks and executes replay only if their conjunction succeeds. Disabled-check options have dependencies. |
| External captures | Reconstructs the supplied emitted patch, checks normalized source equivalence and binds raw records. Historical trajectory semantics and authenticity are not established. |
| Isolation | Replay uses a temporary workspace and the archive data filter. It runs without operating-system isolation. |

Diff construction preserves textual line endings and missing terminal newlines.
Binary and non-UTF-8 changes, empty-file additions/deletions, arbitrary permissions,
links and version-control metadata are outside the supported representation.
The study environment is described in [the evaluation procedure](../experiment/EVALUATION.md).
