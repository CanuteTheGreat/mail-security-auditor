#!/usr/bin/env python3
"""Fixtures for ci/conformance.py (docs/CLI-STANDARD.md E8): prints one JSON line with the cases and env, then waits for
stdin to close. A stub DNS server on 127.0.0.1 (UDP, from test_cli_contract.py) answers for clean.test and bad.test;
.test names never resolve through the OS (tests/nodns); nothing leaves the host."""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))
import test_cli_contract as C  # noqa: E402

work = sys.argv[1]
os.makedirs(work, exist_ok=True)
dns = C.StubDns()
cases = {
    "clean": {"args": ["--resolver", dns.addr, "clean.test"]},
    "findings": {"args": ["--resolver", dns.addr, "bad.test"]},
    "bad_input": {"args": ["--resolver", dns.addr, "--html", os.path.join(work, "no-such-dir", "r.html"), "--selectors"]},
    "unreachable": {"args": ["--resolver", C.DEAD_RESOLVER, "clean.test"]},  # a closed UDP port on localhost
}
print(json.dumps({"cases": cases, "env": {"PYTHONPATH": C.NODNS}}), flush=True)
sys.stdin.read()
dns.close()
