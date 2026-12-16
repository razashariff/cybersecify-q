"""
cybersecify-q -- the first SECURITY reviewer for Qiskit source.

Static-analysis linters for Qiskit already exist (LintQ, QChecker, QSmell),
but they hunt CORRECTNESS bugs and code smells. None look for SECURITY
problems. This does: it reads human-written Qiskit and flags the attack
surface a classical SAST is blind to, each finding mapped to the Quantum
Kill Chain (QT1 to QT8) and banded on QSS.

DevSecOps for quantum code: run it in CI, fail the build on HIGH.

  python cqsec.py <file-or-dir> [--json] [--fail-on LEVEL] [--ci]

  --fail-on LEVEL   exit non-zero if any finding is at or above LEVEL
                    (crit | high | med | low). Omitted: always exit 0.
  --ci              shorthand for --fail-on high (the line above, enforced).

Exit codes: 0 = clean / below threshold, 1 = threshold met or exceeded,
2 = bad usage. So CI actually fails the build; nothing else changes.

Zero third-party dependencies. Pure ast + re, so it runs anywhere, offline.
Any secret it matches is REDACTED in output. It never prints a token and
never phones home. Scanning third-party code is read-only.

Author: Raza Sharif, Founder, CyberSecAI. https://www.cybersecai.co.uk
"""

import ast
import json
import os
import re
import sys

# ---- rule catalogue -------------------------------------------------------
# band: CRIT / HIGH / MED / LOW   qt: Quantum Kill Chain mapping
# Each rule: (title, severity, QT mapping, risk, fix). Severities are honestly
# calibrated: active credential compromise is CRITICAL; legitimate-but-watchable
# patterns (feedforward, placement) are INFORMATIONAL so the tool does not cry wolf.
RULES = {
    "CQ-SEC-001": ("Provider credential hardcoded in source", "CRIT", "QT7",
        "A token in source means direct account takeover: it reads every circuit you ever ran (your IP) and burns your QPU spend.",
        "Remove the token from source. Load it at runtime from a secret manager or a short-lived env var, rotate the exposed token now, and scrub it from git history."),
    "CQ-SEC-002": ("Credentials persisted to disk via save_account", "MED", "QT1",
        "save_account writes the token to ~/.qiskit in plaintext; any local compromise or infostealer inherits your quantum account.",
        "Avoid save_account on shared or CI hosts. Prefer an ephemeral env var or secret manager; if it must persist, lock file permissions to the user."),
    "CQ-SEC-003": ("No identifiable result-validation control", "MED", "QT5",
        "The result is consumed without being compared against any independent computational or statistical expectation, so a wrong or tampered result is not caught. A bare truthiness assert does not count.",
        "Compare the result against an expected or reference distribution, an independent recomputation, or a statistical test (for example allclose, chi-square, total-variation) before acting on it."),
    "CQ-SEC-010": ("No identifiable execution-provenance control", "MED", "QT5",
        "Nothing binds circuit, parameters, backend identity and result into an authenticated or integrity-protected record, so substitution of the device or the returned data cannot be detected. Provenance and validation are distinct: one records what ran, the other checks the answer.",
        "Bind backend identity and a noise signature, and seal circuit, parameters and result into a signed, hash-chained record. This establishes provenance of the record under trust assumptions, not that the QPU computed the intended answer, so pair it with result validation."),
    "CQ-SEC-004": ("No backend pinning; runs on whatever device is chosen", "LOW", "QT3.2",
        "least_busy / dynamic selection with no identity binding lets a substituted or cheaper backend, or a simulator, serve the job unnoticed.",
        "Pin the backend by name and verify its identity and calibration signature after the run, rather than accepting whatever least_busy returns."),
    "CQ-SEC-005": ("Measurement output used as key material without entropy accounting", "HIGH", "QT8.4",
        "Raw QPU bits used as a key or seed with no min-entropy measurement. A biased or starved source yields predictable keys; we have demonstrated a real key break.",
        "Do not use raw measurement bits as key material. Measure min-entropy per NIST SP 800-90B and run a vetted extractor, or use a certified QRNG with health tests."),
    "CQ-SEC-006": ("Qiskit / provider dependency unpinned", "LOW", "QT3",
        "An unpinned quantum SDK lets a poisoned or shifted package tamper circuits or exfiltrate the token.",
        "Pin qiskit and provider packages to exact versions and hashes so a shifted or poisoned release cannot alter circuits or steal the token."),
    "CQ-SEC-007": ("Circuit parameters bound from untrusted input", "MED", "QT3/QT6",
        "External input flows into a circuit parameter; the problem can be rigged so a mathematically valid, still-converging answer favours an attacker.",
        "Treat circuit inputs as untrusted: validate and bound any external value before it becomes a gate angle or bound parameter."),
    "CQ-SEC-008": ("TLS verification disabled near a provider call", "HIGH", "QT3",
        "verify=False or an unverified context on the channel to the provider exposes the job and result to a machine-in-the-middle.",
        "Never disable TLS verification on a provider connection. Remove verify=False and fix the certificate chain instead."),
    "CQ-SEC-009": ("Caller-chosen initial_layout (placement control)", "INFO", "QT8.2",
        "A caller-supplied physical layout is the positioning primitive for co-residency. It matters only under multi-tenancy, which providers do not offer yet.",
        "On shared hardware prefer provider-managed placement. Informational today; revisit if the provider enables concurrent tenants on one device."),
    # --- IR layer (OpenQASM), SDK-agnostic: catches any SDK and hand-written circuits
    "CQ-IR-001": ("Explicit physical qubit addressing in the circuit", "INFO", "QT8.2",
        "Hardware qubit references ($n) pin the circuit to physical qubits. Normal for transpiled circuits; a placement exposure only under multi-tenant scheduling.",
        "No action needed today. Note it as placement exposure that becomes relevant if the provider runs concurrent tenants."),
    "CQ-IR-002": ("Pulse-level or opaque calibration in the circuit", "MED", "QT8.1",
        "defcal / opaque / pulse access reaches below the gate abstraction, the level at which crosstalk fault injection and fidelity attacks operate.",
        "Restrict pulse-level and opaque/defcal access to trusted code paths, and review who can submit calibrated pulses to shared hardware."),
    "CQ-IR-003": ("Mid-circuit reset relied upon for clean state", "LOW", "QT8.5",
        "reset assumes the qubit returns to a known ground state; residual from a prior state or tenant can survive a single reset.",
        "For state that must be clean, verify residual against the noise floor or re-prepare, rather than trusting a single reset on shared hardware."),
    "CQ-IR-004": ("Dynamic feedforward: mid-circuit measurement drives later gates", "INFO", "QT6.1",
        "A legitimate, common pattern (teleportation, error correction). Flagged only as the surface where a steered intermediate result would propagate.",
        "No action needed for normal use. If the logical outcome is security-critical, add parity or consistency checks on the measured value before it steers later gates."),
    "CQ-IR-005": ("Explicit idle / delay window in the circuit", "INFO", "QT8.1",
        "A normal construct (including dynamical decoupling). Noted as a coherence and timing exposure on shared hardware.",
        "No action needed unless scheduling is adversarial. On shared hardware, minimise unnecessary idle windows."),
}

PROVIDER_CTORS = ("QiskitRuntimeService", "IBMProvider", "IBMQ", "AccountProvider")
TOKENISH = re.compile(r"[A-Za-z0-9_\-]{24,}")
# CQ-SEC-003: result VALIDATION, comparison of the result against an independent
# expectation. A bare truthiness assert does not count; a comparison does.
# CQ-SEC-003 result VALIDATION: the result must be compared against an INDEPENDENT
# expectation. Distance functions qualify; a result token compared against an expectation
# token qualifies; a generic assertion (e.g. on shot count) or a self-comparison does not.
VALIDATION_HINTS = ("allclose", "assert_allclose", "np.testing", "assert_array_equal",
                    "scipy.stats", "chi2", "chisquare", "hellinger", "total_variation",
                    "kl_div", "kl_divergence", "expected_counts", "reference_counts", "cross_check")
_RES = r"(counts|result|probs|dist|quasi|outcome|meas|value)\w*"
_EXP = r"(expected|reference|ref|baseline|exact|target|known|analytic|theoretical)\w*"
VALIDATION_RE = re.compile(
    _RES + r"\s*[!=<>]=\s*" + _EXP + "|" + _EXP + r"\s*[!=<>]=\s*" + _RES +
    r"|assert\w*\(\s*" + _RES + r"\s*,\s*" + _EXP, re.I)
# CQ-SEC-010: execution PROVENANCE, a signed or hash-chained record binding the execution.
# A noise/calibration fingerprint or a bare backend-name check is statistical
# characterisation, not cryptographic provenance, and does not satisfy this control.
PROVENANCE_RE = re.compile(
    r"\bsign\s*\(|\.sign\s*\(|signature|hash_chain|hashchain|\battest|provenance|\bverdict"
    r"|hashlib\.\w+\([^)]*(circuit|qasm|result|counts)", re.I)
CRYPTO_HINTS = ("hashlib", "secrets.", "hmac", "aes", "cipher", "encrypt", "decrypt",
                "pbkdf", "fernet", "os.urandom", "from cryptography", "getrandbits", "random.seed")
ENTROPY_HINTS = ("min_entropy", "entropy", "extract", "toeplitz", "800-90", "condition")
KEYISH = re.compile(r"\b(key|seed|secret|nonce|otp|random_bytes|session_key|iv)\b", re.I)
MEAS_HINTS = ("get_counts", "memory=true", ".measure", "quasi_dist", "samplerresult")
# quantum-aware taint: untrusted SOURCES -> circuit-parameter SINKS
GATE_SINKS = {"rx", "ry", "rz", "p", "u", "u1", "u2", "u3", "crx", "cry", "crz",
              "rxx", "ryy", "rzz", "rzx", "mcp", "cp", "cu", "r"}
BIND_SINKS = {"bind_parameters", "assign_parameters"}


def _name(node):
    """Best-effort dotted name of a call target."""
    if isinstance(node, ast.Attribute):
        return (_name(node.value) + "." if node.value else "") + node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def redact(s):
    return re.sub(r"[A-Za-z0-9_\-]{24,}", lambda m: m.group(0)[:4] + "...REDACTED", s)


def _is_untrusted_source(node):
    """True if this node reads attacker-controllable input."""
    if isinstance(node, ast.Call):
        n = _name(node.func)
        base = n.split(".")[-1]
        if base in ("input", "getenv", "parse_args"):
            return True
        if n.endswith("environ.get"):
            return True
    if isinstance(node, ast.Subscript):
        tgt = _name(node.value)
        if tgt.endswith("argv") or tgt.endswith("environ"):
            return True
    if isinstance(node, ast.Attribute):
        n = _name(node)
        if any(n.endswith(s) for s in (".args", ".form", ".json", ".query_params", ".values")):
            return True
    return False


class Scanner(ast.NodeVisitor):
    def __init__(self, src, path):
        self.src = src
        self.lines = src.splitlines()
        self.path = path
        self.f = []          # findings
        self.low = src.lower()
        self.tainted = set()  # variable names carrying untrusted input

    def add(self, rid, line, extra=""):
        snippet = ""
        if 1 <= line <= len(self.lines):
            snippet = redact(self.lines[line - 1].strip())[:120]
        self.f.append({"rule": rid, "file": self.path, "line": line,
                       "snippet": snippet, "extra": extra})

    # --- call-site rules
    def visit_Call(self, node):
        fn = _name(node.func)
        base = fn.split(".")[-1]
        tail = fn.split(".")

        # 001 / 002: provider ctor or save_account with a literal token
        if base in PROVIDER_CTORS or base == "enable_account" or base == "save_account":
            for kw in node.keywords:
                if kw.arg in ("token", "api_token", "apikey", "api_key") and \
                        isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str) \
                        and TOKENISH.search(kw.value.value):
                    self.add("CQ-SEC-001", node.lineno)
            if base == "save_account":
                self.add("CQ-SEC-002", node.lineno)

        # 004: dynamic backend selection
        if base == "least_busy":
            self.add("CQ-SEC-004", node.lineno)

        # 008: TLS disabled
        if base in ("Session", "get", "post", "request", "QiskitRuntimeService") and \
                any(k.arg == "verify" and isinstance(k.value, ast.Constant)
                    and k.value.value is False for k in node.keywords):
            self.add("CQ-SEC-008", node.lineno)

        # 009: caller-chosen layout
        if base == "transpile":
            for kw in node.keywords:
                if kw.arg == "initial_layout" and isinstance(kw.value, ast.Name):
                    self.add("CQ-SEC-009", node.lineno)

        # 007: untrusted input reaches a circuit PARAMETER (taint -> gate angle / bind)
        if base in GATE_SINKS or base in BIND_SINKS:
            args = list(node.args) + [k.value for k in node.keywords]
            if any(self._refs_tainted(a) for a in args):
                self.add("CQ-SEC-007", node.lineno)
        self.generic_visit(node)

    def _refs_tainted(self, node):
        """True if node reads an untrusted source or an already-tainted name."""
        for ch in ast.walk(node):
            if _is_untrusted_source(ch):
                return True
            if isinstance(ch, ast.Name) and ch.id in self.tainted:
                return True
        return False

    # --- assignment rules
    def visit_Assign(self, node):
        # 001: token = "<literal>"
        for t in node.targets:
            nm = _name(t).lower()
            if ("token" in nm or "api_key" in nm or "apikey" in nm) and \
                    isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) \
                    and TOKENISH.search(node.value.value):
                self.add("CQ-SEC-001", node.lineno)
        # taint propagation: target inherits taint from an untrusted/tainted value
        if self._refs_tainted(node.value):
            for t in node.targets:
                for nm in self._bound_names(t):
                    self.tainted.add(nm)
        self.generic_visit(node)

    @staticmethod
    def _bound_names(target):
        out = []
        for ch in ast.walk(target):
            if isinstance(ch, ast.Name):
                out.append(ch.id)
        return out


def scan_python(src, path):
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # Adversarial or malformed input must never abort a wider scan.
        return []
    sc = Scanner(src, path)
    sc.visit(tree)

    low = sc.low
    # 003 / 010: a result is consumed. Report the two distinct gaps separately.
    #   003 = no independent result VALIDATION (comparison to an expectation)
    #   010 = no execution PROVENANCE record (binding device/circuit/result)
    m = re.search(r"\.result\s*\(|get_counts\s*\(|\.quasi_dists|quasi_dist", src)
    if m:
        line = src[:m.start()].count("\n") + 1
        has_validation = any(h in low for h in VALIDATION_HINTS) or bool(VALIDATION_RE.search(src))
        has_provenance = bool(PROVENANCE_RE.search(src))
        if not has_validation:
            sc.add("CQ-SEC-003", line)
        if not has_provenance:
            sc.add("CQ-SEC-010", line)

    # 005: a key/seed/nonce variable assigned, at statement level, from a measurement
    # expression, with no entropy accounting in the file. Precise on purpose: it must be
    # an assignment target (not the Python key= kwarg), not dict .keys(), not a type
    # annotation, and the right-hand side must reference measurement output. This removes
    # the v0.1 false positives found by manual adjudication.
    if not any(h in low for h in ENTROPY_HINTS):
        for i, ln in enumerate(sc.lines, 1):
            m = re.match(r"\s*([A-Za-z_]\w*)\s*=\s*(.+)", ln)
            if not m:
                continue
            var, rhs = m.group(1).lower(), m.group(2).lower()
            # word-boundary match so "monkey", "keyboard", "donkey" do not trip it
            if not re.search(r"(^|_)(key|seed|secret|nonce|otp|iv)s?(_|$)", var):
                continue
            if var.endswith("keys") or ".keys(" in rhs:
                continue
            if re.search(r"(get_counts|\bcounts\b|\bmemory\b|measure|bitstring|quasi)", rhs):
                sc.add("CQ-SEC-005", i)
                break

    # de-dup identical (rule,line)
    seen, out = set(), []
    for x in sc.f:
        k = (x["rule"], x["line"])
        if k not in seen:
            seen.add(k)
            out.append(x)
    return out


def scan_requirements(text, path):
    out = []
    for i, ln in enumerate(text.splitlines(), 1):
        s = ln.strip()
        if s.startswith("#") or not s:
            continue
        if re.match(r"qiskit", s, re.I) and "==" not in s and "@" not in s:
            out.append({"rule": "CQ-SEC-006", "file": path, "line": i,
                        "snippet": s[:120], "extra": ""})
    return out


def scan_path(root):
    findings = []
    targets = []
    if os.path.isfile(root):
        targets = [root]
    else:
        for dp, _, fns in os.walk(root):
            if any(seg in dp for seg in (".git", "node_modules", "__pycache__")):
                continue
            for fn in fns:
                targets.append(os.path.join(dp, fn))
    for p in targets:
        try:
            with open(p, encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            continue
        base = os.path.basename(p)
        if p.endswith(".py"):
            findings += scan_python(text, p)
        elif p.endswith((".qasm", ".qasm3")):
            import qasmscan
            findings += qasmscan.scan_qasm(text, p)
        elif base in ("requirements.txt", "pyproject.toml", "setup.py", "Pipfile"):
            findings += scan_requirements(text, p)
    return findings


BAND_ORDER = {"CRIT": 0, "HIGH": 1, "MED": 2, "LOW": 3, "INFO": 4}
BAND_LABEL = {"CRIT": "CRITICAL", "HIGH": "HIGH", "MED": "MEDIUM",
              "LOW": "LOW", "INFO": "INFORMATIONAL"}


def enrich(findings):
    """Attach title/band/qt/risk/fix from the rule catalogue to raw findings."""
    for x in findings:
        title, band, qt, why, fix = RULES[x["rule"]]
        x.update(band=band, qt=qt, title=title, why=why, fix=fix)
    findings.sort(key=lambda x: (BAND_ORDER[x["band"]], x["rule"]))
    return findings


def report(findings, as_json=False):
    enrich(findings)
    if as_json:
        print(json.dumps(findings, indent=2))
        return
    if not findings:
        print("cybersecify-q: no quantum security findings in scope.")
        return
    print("cybersecify-q  --  quantum security review\n")
    counts = {}
    for x in findings:
        counts[x["band"]] = counts.get(x["band"], 0) + 1
    summary = "   ".join("%s: %d" % (BAND_LABEL[b], counts[b])
                         for b in sorted(counts, key=lambda b: BAND_ORDER[b]))
    print("%d findings    %s\n" % (len(findings), summary))
    for x in findings:
        loc = "%s:%d" % (os.path.relpath(x["file"]), x["line"])
        print("  [%-13s] %s  %s  (%s)" % (BAND_LABEL[x["band"]], x["rule"], x["title"], x["qt"]))
        print("      at   %s" % loc)
        if x["snippet"]:
            print("      code %s" % x["snippet"])
        print("      risk %s" % x["why"])
        print("      fix  %s\n" % x["fix"])


# CI gate: map a --fail-on level to the band at/above which the build fails.
FAIL_LEVELS = {"crit": "CRIT", "critical": "CRIT", "high": "HIGH",
               "med": "MED", "medium": "MED", "low": "LOW"}


def worst_band(findings):
    """Lowest BAND_ORDER value present (= most severe), or None if clean."""
    if not findings:
        return None
    return min(BAND_ORDER[x["band"]] for x in findings)


def parse_argv(argv):
    """Return (paths, as_json, threshold_band_or_None). Exit 2 on bad usage."""
    paths, as_json, fail_on = [], False, None
    it = iter(argv)
    for a in it:
        if a == "--json":
            as_json = True
        elif a == "--ci":
            fail_on = "HIGH"
        elif a == "--fail-on":
            lvl = next(it, "")
            if lvl.lower() not in FAIL_LEVELS:
                sys.stderr.write("cybersecify-q: --fail-on needs one of: "
                                 "crit, high, med, low\n")
                sys.exit(2)
            fail_on = FAIL_LEVELS[lvl.lower()]
        elif a.startswith("--fail-on="):
            lvl = a.split("=", 1)[1]
            if lvl.lower() not in FAIL_LEVELS:
                sys.stderr.write("cybersecify-q: --fail-on needs one of: "
                                 "crit, high, med, low\n")
                sys.exit(2)
            fail_on = FAIL_LEVELS[lvl.lower()]
        elif a.startswith("--"):
            sys.stderr.write("cybersecify-q: unknown option %s\n" % a)
            sys.exit(2)
        else:
            paths.append(a)
    return paths, as_json, fail_on


def main():
    paths, as_json, fail_on = parse_argv(sys.argv[1:])
    if not paths:
        print(__doc__)
        return
    allf = []
    for a in paths:
        allf += scan_path(a)
    report(allf, as_json)   # enriches + sorts allf in place
    if fail_on is not None:
        worst = worst_band(allf)
        if worst is not None and worst <= BAND_ORDER[fail_on]:
            sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
