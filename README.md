# Proof-Carrying Patches

Research release 1.2.0.

PCP constructs and verifies evidence packages for program repair. A package
contains a base snapshot, textual patch, manifest, command records, captured
streams, test artifacts, hash-chained trace, environment recipe and evidence index.
The research artifact contains the evaluated packages and descriptive analysis.


## Research artifact

The [release archives](https://github.com/isilverring/proof-carrying-patches/releases)
provide the evaluated inputs, validation records, timing measurements, and
reproduction instructions for *Proof-Carrying Patches: Policy-Relative
Verification of Program-Repair Evidence*. The v1.0.0 archive preserves the
original evaluation. The PCP software license applies to this source tree.
Third-party material in the research archives retains its upstream terms.

## State-bound consumer validation

The secure interface verifies signed validation against the reconstructed
source and the receiver's plan. It also supports fresh validation with a
digest-pinned Linux runtime and an isolated single-process sandbox.
[Consumer validation](STATE_BOUND_VALIDATION.md) describes the execution
profile and the detached-receipt interface. The original commands remain
available for the baseline evaluation.

## Installation

The supported runtime is Python 3.12 or later on Linux, including Ubuntu
under WSL. Replay requires `bash`, `git` and `patch`.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install '.[test]'
pcp version
pcp policy-list
python -m pytest
```

Runtime dependencies are PyYAML, jsonschema and cryptography. Pytest is needed for the tests
and bundled example. `requirements-tested.txt` records tested core dependencies.

## Example

Example invocation in an empty working directory with PCP installed:

```bash
pcp init-example toy-example
cd toy-example
bash run_example.sh
```

The installed package supplies the source, reference repair and policy. The
example captures a JUnit report and verifies the constructed package. It refuses
to overwrite an existing output directory.

The default medium policy requires both build and test activity.
A package-construction and verification example is:

```bash
pcp build --base-dir base --candidate-dir candidate --output-dir evidence \
  --build-command 'python -m compileall -q toycalc' \
  --test-command 'python -m pytest tests/test_core.py --junitxml=test_unit.xml' \
  --report-path test_unit.xml --language python
pcp verify evidence --output verification_report.json
pcp inspect evidence
```

Build commands precede tests, followed by generic `--command` entries. Construction
writes the evidence; acceptance is decided separately by verification. The CLI
returns 0 for acceptance, 2 for rejection and 3 for handled input/execution errors.
Argument-parser errors use 2. `pcp replay` invokes full verification with replay
enabled by the selected policy; it does not bypass the static obligations.

## Python interface and benchmark adapters

`pcp.build_pcp_package` and `pcp.verify_package` are the construction and verification
entry points. `pcp.policy.load_policy` reads consumer requirements and
`pcp.trace.TraceRecorder` records the event chain. Defects4J and QuixBugs adapters
require their benchmark installations. The Defects4J test adapter requires a
unique zero-failure summary as well as successful harness execution. The external
adapter reconstructs an emitted patch and binds retained raw evidence into a new
manifest. Benchmark provisioning and reproduction commands are in the research
artifact's experiment directory.

`TECHNICAL_NOTES.md` describes the assurance boundary. Acceptance concerns the
implemented evidence obligations; it does not establish universal program
correctness or authenticate historical producer activity. Replay executes
package-selected code and requires a suitable isolated execution environment.

## Consumer acceptance envelopes

The envelope interface describes which supported policies fixed consumer evidence
can satisfy. It returns accept, reject, or undetermined; an unobserved strict
replay never counts as a pass. This is policy analysis under retained observations,
not a guarantee about a later execution.

```bash
python -m pcp.policy_envelope compile evidence --output envelope.json
python -m pcp.policy_envelope compile evidence --replay --output observed.json
python -m pcp.policy_envelope evaluate observed.json --policy configs/policies/strict.yaml --package evidence
```

Compilation without `--replay` runs no package commands. With `--replay`, it executes
after integrity and trace checks pass, including packages that some restrictive
policy would reject on completeness or compliance grounds. Execution requires
a prepared trusted environment. Evaluation checks the current package projection when
`--package` is supplied. Its exit codes are 0 for accept, 2 for reject, and 3 for
undetermined. Unsupported policy fields or repeated-run requirements above one
raise an input error rather than being silently ignored.

Envelopes are unsigned consumer records. Their digest detects changes under a
fixed identity but does not authenticate the issuer. Current-input matching does
not establish host determinism, test adequacy, or safe execution of hostile code.
Trust in an envelope depends on consumer-side reconstruction or authentication
of its issuer.
The optional interface leaves the measured verifier's behavior unchanged.
