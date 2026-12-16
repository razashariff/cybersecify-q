"""
qasmscan -- the IR-layer pass for cybersecify-q.

Scans OpenQASM 2 / 3 directly, so it catches quantum security weaknesses in the
*circuit* regardless of which SDK emitted it (Qiskit, Cirq, Braket, pytket) and
in hand-written QASM. The IR carries no tokens or result handling, so this is
complementary to the host-code rules: it sees what the circuit itself does to
the hardware.

Rule IDs (metadata lives in cqsec.RULES):
  CQ-IR-001  explicit physical qubit addressing ($n)        QT8.2
  CQ-IR-002  pulse-level / opaque calibration                QT8.1
  CQ-IR-003  mid-circuit reset relied on for clean state     QT8.5
  CQ-IR-004  dynamic feedforward (measure -> conditional)    QT6.1
  CQ-IR-005  explicit idle / delay window                    QT8.1

Line-based and comment-aware. One finding per rule (first occurrence) to stay
quiet; the point is presence of the capability, not a count.
"""

import re

PHYS = re.compile(r"\$\d+")
PULSE = re.compile(r"\b(defcal|opaque)\b|\bplay\s*\(|\bnewframe\b|\bframe\b|\bcal\s*\{")
RESET = re.compile(r"\breset\b")
MEASURE = re.compile(r"\bmeasure\b|->")
IFCOND = re.compile(r"\bif\s*\(")
DELAY = re.compile(r"\bdelay\b")


def _strip_comment(line):
    i = line.find("//")
    return line[:i] if i >= 0 else line


def scan_qasm(text, path):
    # drop block comments first, keeping newlines so line numbers hold
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    lines = text.splitlines()
    findings, seen = [], set()

    def add(rid, line):
        snip = lines[line - 1].strip()[:120] if 1 <= line <= len(lines) else ""
        findings.append({"rule": rid, "file": path, "line": line, "snippet": snip, "extra": ""})
        seen.add(rid)

    measure_line = if_line = 0
    for i, raw in enumerate(lines, 1):
        ln = _strip_comment(raw)
        if "CQ-IR-001" not in seen and PHYS.search(ln):
            add("CQ-IR-001", i)
        if "CQ-IR-002" not in seen and PULSE.search(ln):
            add("CQ-IR-002", i)
        if "CQ-IR-003" not in seen and RESET.search(ln):
            add("CQ-IR-003", i)
        if "CQ-IR-005" not in seen and DELAY.search(ln):
            add("CQ-IR-005", i)
        if not measure_line and MEASURE.search(ln):
            measure_line = i
        if not if_line and IFCOND.search(ln):
            if_line = i

    if measure_line and if_line and "CQ-IR-004" not in seen:
        add("CQ-IR-004", if_line)
    return findings
