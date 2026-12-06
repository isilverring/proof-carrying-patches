# Consumer validation

The **secure** subcommand supports signed-receipt verification and fresh
consumer validation for an existing PCP package. An immutable package is
staged privately. The source-state digest covers normalized relative paths,
entry types, executable bits, and regular-file bytes in the reconstructed
candidate. Explicit directories are included. Links and special files are
outside this profile.

The consumer policy supplies the original static evidence requirements.
A separate consumer plan selects command argument arrays and pins the runtime
archive digest. The supplied commands are passed directly to the sandbox
executable. The packaged producer recipe is not executed by either secure
subcommand.

A plan can be written as follows. The digest here identifies the runtime
included with the state-bound validation artifact.

~~~json
{
  "runtime_sha256": "d94a479385d19dce008911d5f63e1d26b004c543cc24889ea0947f119f3ece44",
  "commands": [["/usr/local/bin/python", "-c", "import repair; assert repair.value() == 1"]],
  "limits": {
    "wall_seconds": 5,
    "cpu_seconds": 2,
    "memory_mib": 256,
    "output_mib": 1,
    "scratch_mib": 8
  }
}
~~~

## Fresh validation

The Linux profile uses Bubblewrap 0.9.0 with namespaces and libseccomp.
It requires a kernel that permits unprivileged user namespaces. The source and
runtime mounts are read-only. The runner isolates the network, clears the
inherited environment, denies socket and child-process creation, and bounds
temporary storage and command resources.

~~~bash
pcp secure fresh package --policy policy.json --plan plan.json \
  --runtime python-runtime.tar --bubblewrap /usr/bin/bwrap --output result.json
~~~

Each command runs in the pinned environment with its own timeout. This
profile supports single-process checks that can use a read-only source tree.
Receipt verification requires Linux-compatible preprocessing tools such as
Git for patch application. Fresh validation additionally requires the
specified sandbox and host kernel facilities.

## Signed receipt

Fresh validation can use an Ed25519 private key through **--signing-key**.
The signing key is held by the trusted validator outside the package.
The report's **observation** member is the detached receipt. The published
study fixtures contain only the validation public key.

~~~bash
jq .observation result.json > receipt.json
pcp secure receipt package --policy policy.json --plan plan.json \
  --receipt receipt.json --public-key validator-public.pem
~~~

The configured public key authenticates the issuer. An authentic observation
is applicable only if both its source digest and plan digest equal the
consumer's recomputed values. Acceptance requires completion with exit status
zero for each command. A completed failing command returns code 2. Invalid
input, inapplicable receipts, incompatible configurations, and sandbox
startup failures return code 3. See the timing and threat-model treatment in
the associated research artifact for the assumed trusted components.

## Fixed-context receipt envelopes

The receipt-envelope mode verifies the package snapshot, candidate digest,
consumer plan, signature and observations once. Each policy query evaluates
static evidence requirements and the recorded validation result. It returns
the per-policy decisions and reports success only when all requested policies
accept.

~~~bash
pcp secure receipt-envelope evidence \
  --policy policy-a.yaml --policy policy-b.yaml \
  --plan plan.json --receipt receipt.json --public-key validator.pem
~~~

The in-process object represents the package staged at construction. Every
new package, plan, or trusted key requires a new construction. The API has
no loading path for untrusted serialized envelopes. A consumer who requires
a current execution can use fresh validation under the configured plan.
The original envelope format describes the original recipe-based verifier.

## Package intake and host-observed output

Secure intake opens the package by directory descriptor on Linux. Entries
are copied without following links, with file descriptors checked before
and after capture. The copy and reconstructed source reside in private
directories. This profile accepts regular trees and bounded plain or
gzip-compressed POSIX tar snapshots. Snapshot extraction supports bounded
per-file PAX metadata, and normalizes paths and modes. Limits apply to
entry count, size, depth, and dedicated evidence inputs. The patch is
applied with Git's path checks and a bounded host process. Host-side
exclusive control of staging remains required. Concurrent tree updates
are not an atomic publication protocol.

The optional plan field **expected_stdout_sha256** takes one digest or null
for each command. The host checks each specified digest against the captured
byte stream outside the candidate process. Signature and plan checks bind
this requirement to the receipt. It applies to the observed output of the
chosen command. Detailed verdicts produced by an in-process test runner
remain dependent on that runner and its interactions with imported code.

The legacy recipe-based verifier is used with trusted experimental inputs
and is outside the secure intake profile.
