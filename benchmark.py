"""
Regression benchmark for cybersecify-q.  Run: python3 benchmark.py

An author-constructed, labelled regression benchmark: positive cases that must fire
a rule and negative/safe cases that must not, including the real false-positive
patterns found by manual adjudication of the public corpus and independently
constructed CQ-SEC-005 cases with aliases and varied measurement representations.

This is a REGRESSION benchmark, not an independent accuracy evaluation. Because the
negatives were chosen to include known-hard cases and the author wrote both the tool
and the benchmark, the reported precision and recall bound behaviour on these cases
only. It deliberately includes at least one positive the detector is expected to miss
(an aliased key), so recall is not forced to 1.0. Independent adjudication on an
unseen labelled set is stated as future work in the paper.
"""

import cqsec

# (name, code, rule). Positives must fire `rule`; negatives must not.
POS = [
    ("hardcoded token", 'from qiskit_ibm_runtime import QiskitRuntimeService\nsvc=QiskitRuntimeService(token="aaaabbbbccccddddeeeeffff1234")', "CQ-SEC-001"),
    ("save_account", 'from qiskit_ibm_runtime import QiskitRuntimeService\nQiskitRuntimeService.save_account(token=t, overwrite=True)', "CQ-SEC-002"),
    ("result no validation", 'counts = job.result().get_counts()\nuse(counts)', "CQ-SEC-003"),
    ("noise mitigation is not validation (still 003)", 'import mthree\ncounts = job.result().get_counts()\nmit = mthree.M3Mitigation(); q = mit.apply_correction(counts)', "CQ-SEC-003"),
    ("result no provenance", 'counts = job.result().get_counts()\nuse(counts)', "CQ-SEC-010"),
    ("least_busy", 'b = service.least_busy(operational=True)', "CQ-SEC-004"),
    ("key from joined counts", 'k = int("".join(job.result().get_counts()), 2)\nkey = k', "CQ-SEC-005"),
    ("session_key from counts", 'counts = job.result().get_counts()\nsession_key = bytes(int(b,2) for b in counts)', "CQ-SEC-005"),
    ("nonce from memory", 'res = job.result()\nnonce = res.memory[0]', "CQ-SEC-005"),
    ("seed_val from bitstring", 'bitstring = res.get_memory()[0]\nseed_val = int(bitstring, 2)', "CQ-SEC-005"),
    ("aliased key (expected MISS)", 'raw = job.result().get_counts()\nkey = raw', "CQ-SEC-005"),
    ("tainted param to gate", 'import sys\ntheta=float(sys.argv[1])\nqc.rz(theta,0)', "CQ-SEC-007"),
    ("tls off", 'import requests\nrequests.post(u, verify=False)', "CQ-SEC-008"),
    ("caller layout", 'tqc = transpile(qc, backend, initial_layout=layout)', "CQ-SEC-009"),
]

NEG = [
    ("env token not literal", 'import os\nt=os.environ.get("IBM_TOKEN")\nsvc=QiskitRuntimeService(token=t)', "CQ-SEC-001"),
    ("validated result (assert ==)", 'counts = job.result().get_counts()\nassert counts == expected_counts', "CQ-SEC-003"),
    ("validated result (allclose)", 'import numpy as np\nr = job.result().get_counts()\nnp.testing.assert_allclose(r, ref)', "CQ-SEC-003"),
    ("provenance present (signed record)", 'counts = job.result().get_counts()\nrec = {"backend": b.name, "counts": counts}\nsignature = sign(rec)', "CQ-SEC-010"),
    ("key= kwarg (FP pattern)", 'counts = job.result().get_counts()\ntop = max(counts, key=counts.get)', "CQ-SEC-005"),
    ("dict .keys() (FP pattern)", 'counts = job.result().get_counts()\nsorted_keys = sorted(counts.keys())', "CQ-SEC-005"),
    ("classical seed constant", 'SEED = 1\ncounts = job.result().get_counts()', "CQ-SEC-005"),
    ("seed type annotation", 'def f(seed: int = None):\n    counts = job.result().get_counts()\n    return counts', "CQ-SEC-005"),
    ("word-boundary: monkey", 'monkey = job.result().get_counts()', "CQ-SEC-005"),
    ("word-boundary: keyboard", 'keyboard = job.result().get_counts()', "CQ-SEC-005"),
    ("env token never reaches a gate", 'import os\nt=os.environ.get("IBM_TOKEN")\nqc.h(0)', "CQ-SEC-007"),
    ("tls on", 'import requests\nrequests.post(u, verify=True)', "CQ-SEC-008"),
]


def fire(code):
    return set(x["rule"] for x in cqsec.scan_python(code, "b.py"))


def main():
    tp = fn = fp = tn = 0
    misses = []
    print("POSITIVES (expect the rule to fire)")
    for name, code, rule in POS:
        hit = rule in fire(code)
        print("  %s  %-44s -> %s" % ("ok  " if hit else "MISS", name, rule))
        tp += hit
        fn += (not hit)
        if not hit:
            misses.append(name)
    print("\nNEGATIVES (expect the rule NOT to fire)")
    for name, code, rule in NEG:
        hit = rule in fire(code)
        print("  %s  %-44s -> not %s" % ("ok  " if not hit else "FP  ", name, rule))
        fp += hit
        tn += (not hit)
    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    print("\nTP=%d FN=%d FP=%d TN=%d" % (tp, fn, fp, tn))
    print("precision=%.2f  recall=%.2f  false-positive-rate=%.2f" % (prec, rec, fpr))
    if misses:
        print("expected misses (recall gaps):", ", ".join(misses))
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
