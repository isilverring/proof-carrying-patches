# PCP toy example

The base program contains an incorrect divide operation; the candidate repairs
it. The supplied regression tests expose the defect and pass on the candidate.
The example entry point is `bash run_example.sh` in the installed test
environment. Its outputs are `out/package/` and `out/verification_report.json`.
The example demonstrates evidence construction and replay, not correctness for
all possible inputs.
