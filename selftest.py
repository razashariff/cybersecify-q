"""
Regression tests for cybersecify-q. Run: python3 selftest.py
Locks the hardened behaviour: real positives fire, suppressed cases stay quiet,
IR rules fire on OpenQASM. Zero deps.
"""

import cqsec
import qasmscan


def rules(findings):
    return sorted(set(f["rule"] for f in findings))


CASES = []


def case(name, fn):
    CASES.append((name, fn))


# --- Python: full vulnerable program fires the expected set
VULN = '''
from qiskit_ibm_runtime import QiskitRuntimeService
import sys, hashlib
TOKEN = "aaaabbbbccccddddeeeeffffgggg1234"
svc = QiskitRuntimeService(token=TOKEN)
svc.save_account(token=TOKEN, overwrite=True)
backend = svc.least_busy()
theta = float(sys.argv[1]); qc.rz(theta, 0)
counts = job.result().get_counts()
key = hashlib.sha256("".join(counts).encode()).digest()
'''
case("vuln: 001 token", lambda: "CQ-SEC-001" in rules(cqsec.scan_python(VULN, "v.py")))
case("vuln: 002 save_account", lambda: "CQ-SEC-002" in rules(cqsec.scan_python(VULN, "v.py")))
case("vuln: 003 blind result", lambda: "CQ-SEC-003" in rules(cqsec.scan_python(VULN, "v.py")))
case("vuln: 004 no pinning", lambda: "CQ-SEC-004" in rules(cqsec.scan_python(VULN, "v.py")))
case("vuln: 005 key from measurement", lambda: "CQ-SEC-005" in rules(cqsec.scan_python(VULN, "v.py")))
case("vuln: 007 tainted param", lambda: "CQ-SEC-007" in rules(cqsec.scan_python(VULN, "v.py")))

# --- Python: a verified result must NOT trip 003 (hardening)
VERIFIED = '''
from qiskit_ibm_runtime import QiskitRuntimeService
svc = QiskitRuntimeService()
backend = svc.backend("ibm_sherbrooke")
counts = job.result().get_counts()
assert counts == expected_counts, "result mismatch"
'''
case("verified: 003 suppressed", lambda: "CQ-SEC-003" not in rules(cqsec.scan_python(VERIFIED, "ok.py")))

# --- Python: a dict literal with a 'key' must NOT trip 005 (hardening)
DICTKEY = '''
from qiskit import QuantumCircuit
counts = job.result().get_counts()
config = {"key": "value", "seed": 42}
print(counts, config)
'''
case("dictkey: 005 suppressed", lambda: "CQ-SEC-005" not in rules(cqsec.scan_python(DICTKEY, "d.py")))

# --- Python: env token that never reaches a gate must NOT trip 007 (taint)
ENVTOKEN = '''
import os
from qiskit import QuantumCircuit
token = os.environ.get("IBM_TOKEN")
qc = QuantumCircuit(1); qc.h(0)
print(token)
'''
case("envtoken: 007 suppressed", lambda: "CQ-SEC-007" not in rules(cqsec.scan_python(ENVTOKEN, "e.py")))

# --- OpenQASM: IR rules fire
QASM = '''OPENQASM 3.0;
include "stdgates.inc";
defcal x $0 { play(frame0, wf); }
qubit[2] q;
bit[2] c;
delay[200ns] $1;
reset q[0];
h q[0];
c[0] = measure q[0];
if (c[0] == 1) { x q[1]; }
'''
case("qasm: IR-001 physical qubit", lambda: "CQ-IR-001" in rules(qasmscan.scan_qasm(QASM, "c.qasm")))
case("qasm: IR-002 pulse/defcal", lambda: "CQ-IR-002" in rules(qasmscan.scan_qasm(QASM, "c.qasm")))
case("qasm: IR-003 reset", lambda: "CQ-IR-003" in rules(qasmscan.scan_qasm(QASM, "c.qasm")))
case("qasm: IR-004 feedforward", lambda: "CQ-IR-004" in rules(qasmscan.scan_qasm(QASM, "c.qasm")))
case("qasm: IR-005 delay", lambda: "CQ-IR-005" in rules(qasmscan.scan_qasm(QASM, "c.qasm")))

# --- OpenQASM: a comment must not create a false positive
QASM_COMMENT = '''OPENQASM 2.0;
// this circuit used to call reset and delay, now removed
qreg q[1];
h q[0];
'''
case("qasm: comment not flagged", lambda: rules(qasmscan.scan_qasm(QASM_COMMENT, "cc.qasm")) == [])


def main():
    ok = 0
    for name, fn in CASES:
        try:
            passed = fn()
        except Exception as e:
            passed = False
            name += "  (EXC: %s)" % e
        print("%s  %s" % ("PASS" if passed else "FAIL", name))
        ok += bool(passed)
    print("\n%d/%d passed" % (ok, len(CASES)))
    return 0 if ok == len(CASES) else 1


if __name__ == "__main__":
    import sys
    sys.exit(main())
