"""Translate Defects4J's test summary into a test-sensitive process status."""
from __future__ import annotations
import re
import subprocess
import sys

def test_status(returncode: int, stdout: str) -> int:
    if returncode != 0:
        return returncode if returncode > 0 else 3
    counts = re.findall(r"^\s*Failing tests:\s*(\d+)\s*$", stdout, re.MULTILINE)
    if len(counts) != 1:
        return 3
    return 0 if int(counts[0]) == 0 else 1

def main() -> int:
    result = subprocess.run(["defects4j", "test"], capture_output=True, text=True)
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    status = test_status(result.returncode, result.stdout)
    if status == 3 and result.returncode == 0:
        sys.stderr.write("Defects4J did not produce a unique test-result summary.\n")
    return status

if __name__ == "__main__":
    raise SystemExit(main())
