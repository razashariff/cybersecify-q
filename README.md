# cybersecify-q

The first security linter for quantum code.

Static-analysis linters for Qiskit already exist (LintQ, QChecker, QSmell),
but they hunt correctness bugs and code smells. Quantum-safe scanners (such as
IBM Quantum Safe Explorer) do the opposite job: they protect classical code
from future quantum attack. Neither secures the quantum program itself.

cybersecify-q does. It reads your Qiskit source and flags the security attack
surface a classical SAST is blind to: each finding mapped to the Quantum Kill
Chain (QT1 to QT8) and banded by severity.

## What it catches

| Rule        | Finding                                                        |
|-------------|----------------------------------------------------------------|
| CQ-SEC-001  | Hard-coded provider token / API key in source                 |
| CQ-SEC-002  | Credentials persisted to disk via save_account                |
| CQ-SEC-003  | No provenance binding of circuit, params, backend and result  |
| CQ-SEC-004  | Backend trusted without identity / calibration verification   |
| CQ-SEC-005  | Measurement output used as key material with no entropy accounting |
| CQ-SEC-006  | Qiskit / provider dependency unpinned                         |
| CQ-SEC-008  | TLS verification disabled near a provider call                |
| CQ-SEC-010  | Result used with no integrity-protected record                |

(Full catalogue and Quantum Kill Chain mapping in the paper.)

## Install

Zero third-party dependencies. Pure `ast` + `re`. Runs offline. No install
step: clone it and run it.

```
git clone https://github.com/razashariff/cybersecify-q
cd cybersecify-q
python cqsec.py <file-or-dir>
```

## Verify this release (supply-chain check)

This release is signed. Before you run it, prove it is exactly what CyberSecAI
published and was not tampered with in transit or at rest:

```
python3 verify.py
```

It checks the SHA-256 of every file against the signed manifest
(`RELEASE-MANIFEST.json`), then verifies the manifest's ECDSA P-256 signature
made with the CyberSecAI release key. Compare the fingerprint it prints
against the one published out of band:

```
public key fingerprint (SHA-256):
16bae0735c219baedbf80b04f7000374133c8d9e89eb8cd7f3188ce81c9fc93e
```

If the files match, the signature is valid, and that fingerprint matches, this
copy is authentic. (The hash check needs no dependencies; the signature step
needs `pip install cryptography`.)

## Use it

It never executes the code it reviews, it redacts any secret it matches, and
it never phones home.

```
python cqsec.py <file-or-dir>          # human-readable report
python cqsec.py <file-or-dir> --json   # machine-readable output
python cqsec.py src/ --ci              # CI mode: exit 1 on any HIGH/CRITICAL
```

Exit codes: `0` clean or below threshold, `1` threshold met (`--ci` /
`--fail-on LEVEL`, where LEVEL is crit|high|med|low), `2` bad usage. So you
can gate a build:

```yaml
# CI step
- run: python cqsec.py . --ci
```

Local web reviewer (binds 127.0.0.1 only, never hosts publicly):

```
python web.py      # http://127.0.0.1:8899
```

Self-test and benchmark:

```
python selftest.py
python benchmark.py
```

## Scope and honesty

- Deep source rules are Qiskit-first today. OpenQASM (`.qasm` / `.qasm3`) is
  scanned regardless of the SDK that emitted it. Native rules for the Braket
  SDK, Cirq, PennyLane and Q# are not here yet.
- It advises; it does not auto-fix your code.
- It is a static gate: it flags patterns, including the absence of provenance.
  It does not prove a result held. Proving a result held on real hardware is a
  separate, harder problem.

## This is the first gate, not the whole story

cybersecify-q finds where your quantum code cannot prove its own results held.
Actually proving a result held on real quantum hardware is the
Quantum Computational Assurance engine, which is a separate commercial
product. If you run real quantum workloads and need to prove they held, not
just hope they did, engineering pilots are open: contact@agentsign.dev

- The Quantum Computational Assurance Framework: https://doi.org/10.5281/zenodo.25230933
- The Mathematical Kill Chain: https://cybersecai.co.uk/mkc
- Essential Cybersecurity for Quantum Compute (book): https://payhip.com/b/EM3iK

## Author

Raza Sharif, Founder, CyberSecAI. https://www.cybersecai.co.uk

## License

The code is licensed under the Business Source License 1.1 (see `LICENSE`):
free to use, run and modify, including in your own CI and commercial
development; you may not resell it as a hosted service. It converts to Apache
2.0 on the Change Date. The accompanying paper (`PAPER-cybersecify-q.md`) is
released under CC BY 4.0.

(c) 2026 CyberSecAI Ltd.
