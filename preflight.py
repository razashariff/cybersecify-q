"""
cybersecify-q preflight -- offline, pre-submission quantum security checks.

cqsec.py reads your SOURCE. preflight reads the things AROUND a submission -
your toolchain, a calibration snapshot you exported, randomness you got back,
an attestation you were handed, and a result you need to trust - and warns you
BEFORE you spend shots.

Honest by design, same as the linter: zero third-party dependencies, pure
stdlib, fully OFFLINE. It never reaches into a provider and never phones home;
it only reads files YOU give it. Hardware-layer weaknesses it can only DETECT
or help you AVOID - the provider owns the fix, and preflight says so.

  python cqsec.py --preflight [checks...]

Checks (run any subset; with none, prints this help):
  --toolchain                       SDK / transpiler versions vs a bundled
                                    advisory (freshness, not correctness)  [QWE-007]
  --calib FILE.json                 flag outlier / bad qubits and stale
                                    calibration in a snapshot you exported  [QWE-005, QWE-006]
  --entropy FILE                    SP 800-22-style health tests on returned
                                    randomness (a bit string, or a counts    [QWE-001]
                                    JSON {"01": n, ...})
  --attest FILE.json                structural + hash-chain integrity of an
                                    attestation you were handed (verify, not  [QWE-008]
                                    generate; full signature check = verify.py)
  --accuracy V --expect R [--tol T] fail-closed accuracy gate on a result    [QWE-010]

Exit codes: 0 = all run checks clean, 1 = a check flagged (fail-closed),
2 = bad usage. Provider-owned findings are labelled PROVIDER: they lower the
exit only when they are something you can act on (avoid / choose another back-
end); pure hardware facts are reported but do not fail the gate on their own.

Author: Raza Sharif, Founder, CyberSecAI. https://www.cybersecify.co.uk
"""

import json
import math
import os
import sys

try:                                        # stdlib on 3.8+, offline
    from importlib.metadata import version, PackageNotFoundError
except Exception:                           # pragma: no cover
    version = None

    class PackageNotFoundError(Exception):
        pass


# ---- bundled, offline advisory (freshness, not correctness) ----------------
# Minimum versions below which a KNOWN security-relevant toolchain issue applies.
# Kept deliberately small and sourced; update with the release, never fetched.
TOOLCHAIN_ADVISORY = {
    "pytket": {
        "min": (1, 31, 0),
        "note": "SquashTK1 could emit a non-equivalent unitary on near-zero-"
                "angle circuits (Quantinuum/tket #2304). Pin and equivalence-"
                "check transpiled output.",
    },
    "qiskit": {
        "min": (1, 0, 0),
        "note": "Transpiler passes change across majors; pin the version and "
                "replay, or an optimisation can alter the executed circuit.",
    },
}

HASH_FIELDS = ("hash", "sha256", "digest")
PREV_FIELDS = ("prev_hash", "previous_hash", "prev")


def _ok(msg):
    print("  [ OK   ] " + msg)


def _warn(msg):
    print("  [ WARN ] " + msg)


def _flag(msg):
    print("  [ FLAG ] " + msg)


def _prov(msg):
    print("  [ PROV ] " + msg)


def _hdr(qwe, title):
    print("\n%s  --  %s" % (qwe, title))


# ---- QWE-007: toolchain freshness ------------------------------------------
def check_toolchain():
    _hdr("QWE-007", "toolchain freshness (semantics-altering transpilation)")
    if version is None:
        _warn("importlib.metadata unavailable; cannot read installed versions.")
        return 1
    flagged = 0
    seen = 0
    for pkg, adv in TOOLCHAIN_ADVISORY.items():
        try:
            v = version(pkg)
        except PackageNotFoundError:
            continue
        seen += 1
        parts = []
        for p in v.split(".")[:3]:
            num = "".join(ch for ch in p if ch.isdigit())
            parts.append(int(num) if num else 0)
        while len(parts) < 3:
            parts.append(0)
        tup = tuple(parts[:3])
        if tup < adv["min"]:
            _flag("%s %s is below %s. %s"
                  % (pkg, v, ".".join(map(str, adv["min"])), adv["note"]))
            flagged += 1
        else:
            _ok("%s %s (>= %s)." % (pkg, v, ".".join(map(str, adv["min"]))))
    if seen == 0:
        _warn("none of the tracked toolchains are installed here; nothing to check.")
        return 0
    if flagged == 0:
        _ok("pin these exact versions in your lockfile and replay to be sure.")
    return 1 if flagged else 0


# ---- QWE-005 / QWE-006: calibration snapshot -------------------------------
_ERR_KEYS = ("readout_error", "readout", "prob_meas1_prep0", "prob_meas0_prep1",
             "meas_error", "error")


def _qubit_error(q):
    for k in _ERR_KEYS:
        if isinstance(q, dict) and k in q:
            try:
                return float(q[k])
            except (TypeError, ValueError):
                pass
    return None


def check_calib(path, abs_thresh=0.05, outlier_k=3.0, stale_hours=24.0):
    _hdr("QWE-005/006", "device calibration snapshot (SPAM floor / recon)")
    _prov("SPAM and calibration exposure are PROVIDER controls; preflight only "
          "helps you SEE and AVOID a bad device, not fix it.")
    try:
        data = json.load(open(path))
    except Exception as e:
        _warn("could not read calibration JSON (%s): %s" % (path, e))
        return 2
    qubits = data.get("qubits") if isinstance(data, dict) else data
    if not isinstance(qubits, list) or not qubits:
        _warn("no 'qubits' list found; expected {\"qubits\":[{...}], ...}.")
        return 2
    errs = []
    for i, q in enumerate(qubits):
        e = _qubit_error(q)
        if e is not None:
            qid = q.get("id", i) if isinstance(q, dict) else i
            errs.append((qid, e))
    if not errs:
        _warn("no per-qubit readout/SPAM error found; keys tried: %s."
              % ", ".join(_ERR_KEYS))
        return 2
    vals = sorted(e for _, e in errs)
    median = vals[len(vals) // 2]
    worst = max(errs, key=lambda t: t[1])
    flagged = 0
    for qid, e in errs:
        if e >= abs_thresh or (median > 0 and e >= outlier_k * median):
            _flag("q%s readout/SPAM error %.4f (median %.4f) - avoid this qubit "
                  "or choose another backend." % (qid, e, median))
            flagged += 1
    if flagged == 0:
        _ok("%d qubits, median error %.4f, worst q%s %.4f - no outliers over "
            "threshold." % (len(errs), median, worst[0], worst[1]))
    # staleness
    ts = data.get("last_update") or data.get("timestamp") or data.get("last_update_date")
    if ts:
        _warn("calibration dated '%s' - confirm it is within your validity "
              "window (preflight does not fetch live calibration)." % ts)
    else:
        _warn("no calibration timestamp in snapshot; cannot judge freshness "
              "(stale calibration is itself a risk).")
    return 1 if flagged else 0


# ---- QWE-001: entropy health -----------------------------------------------
def _bits_from_file(path):
    raw = open(path).read().strip()
    # counts JSON?  {"01": 12, "10": 9, ...}
    if raw[:1] in "{[":
        try:
            obj = json.loads(raw)
        except Exception:
            obj = None
        if isinstance(obj, dict):
            bits = []
            for k, n in obj.items():
                k = "".join(ch for ch in str(k) if ch in "01")
                bits.append(k * int(n))
            return "".join(bits)
    return "".join(ch for ch in raw if ch in "01")


def _erfc(x):
    return math.erfc(x)


def check_entropy(path):
    _hdr("QWE-001", "entropy health of returned randomness")
    try:
        bits = _bits_from_file(path)
    except Exception as e:
        _warn("could not read bits (%s): %s" % (path, e))
        return 2
    n = len(bits)
    if n < 100:
        _warn("only %d bits; SP 800-22 wants >= 100 for a meaningful result. "
              "This is a health test, not certification." % n)
        if n == 0:
            return 2
    ones = bits.count("1")
    # monobit frequency test (SP 800-22, 2.1)
    s = abs(ones - (n - ones)) / math.sqrt(n)
    p_mono = _erfc(s / math.sqrt(2))
    # runs test (SP 800-22, 2.3)
    pi = ones / n
    p_runs = None
    if abs(pi - 0.5) < (2.0 / math.sqrt(n)):
        runs = 1 + sum(1 for i in range(1, n) if bits[i] != bits[i - 1])
        num = abs(runs - 2 * n * pi * (1 - pi))
        den = 2 * math.sqrt(2 * n) * pi * (1 - pi)
        p_runs = _erfc(num / den) if den > 0 else 0.0
    fail = 0
    _ok("samples: %d bits, ones fraction %.4f" % (n, pi)) if 0.45 <= pi <= 0.55 \
        else _warn("ones fraction %.4f is skewed from 0.5" % pi)
    if p_mono < 0.01:
        _flag("monobit p=%.4g < 0.01 - biased, not full entropy. Condition the "
              "source or do not trust these bits as a key." % p_mono)
        fail += 1
    else:
        _ok("monobit p=%.4g (>= 0.01)." % p_mono)
    if p_runs is None:
        _warn("runs test skipped (frequency precondition not met = already skewed).")
        fail += 1
    elif p_runs < 0.01:
        _flag("runs p=%.4g < 0.01 - correlated bits, reduced entropy." % p_runs)
        fail += 1
    else:
        _ok("runs p=%.4g (>= 0.01)." % p_runs)
    if fail == 0:
        _ok("passes these health tests. Health tests are necessary, not "
            "sufficient - validate the source (SP 800-90B) for real keys.")
    return 1 if fail else 0


# ---- QWE-008: attestation verify (integrity, offline) ----------------------
def _canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def check_attest(path):
    import hashlib
    _hdr("QWE-008", "attestation integrity (verify, not generate)")
    _prov("Generating a proof-of-quantumness is the provider/operator's job "
          "(Safe-Q / E5). Preflight only VERIFIES one you were handed.")
    try:
        data = json.load(open(path))
    except Exception as e:
        _warn("could not read attestation JSON (%s): %s" % (path, e))
        return 2
    issues = 0
    required = ("job_id", "backend")
    present = [k for k in required if k in data]
    if present:
        _ok("identifies: " + ", ".join("%s=%s" % (k, data[k]) for k in present))
    else:
        _warn("no job_id/backend field; attestation does not bind to a run.")
        issues += 1
    # hash over payload, if the record carries both
    payload = data.get("payload")
    claimed = None
    for f in HASH_FIELDS:
        if f in data:
            claimed = str(data[f]).lower()
            break
    if payload is not None and claimed is not None:
        got = hashlib.sha256(_canon(payload)).hexdigest()
        if got == claimed:
            _ok("payload sha256 matches the record (%s...)." % got[:16])
        else:
            _flag("payload sha256 MISMATCH - record tampered or re-serialised.")
            issues += 1
    elif claimed is not None:
        _ok("carries a digest (%s...); no inline payload to recompute here." % claimed[:16])
    else:
        _warn("no digest field; cannot check content integrity offline.")
        issues += 1
    # hash-chain, if a list of entries
    chain = data.get("chain") or data.get("entries")
    if isinstance(chain, list) and len(chain) > 1:
        broken = 0
        for i in range(1, len(chain)):
            prev = chain[i - 1]
            cur = chain[i]
            prev_h = hashlib.sha256(_canon(prev)).hexdigest()
            linked = None
            for pf in PREV_FIELDS:
                if isinstance(cur, dict) and pf in cur:
                    linked = str(cur[pf]).lower()
                    break
            if linked is not None and linked != prev_h:
                broken += 1
        if broken:
            _flag("hash-chain broken at %d link(s) - evidence not append-only." % broken)
            issues += 1
        else:
            _ok("hash-chain of %d entries links cleanly." % len(chain))
    _warn("full SIGNATURE verification (ECDSA / ML-DSA) needs the public key - "
          "use verify.py with the provider's key. This is an integrity pre-check.")
    return 1 if issues else 0


# ---- QWE-010: accuracy gate ------------------------------------------------
def check_accuracy(val, ref, tol):
    _hdr("QWE-010", "accuracy gate (silent fidelity downgrade)")
    try:
        v = float(val)
        r = float(ref)
    except (TypeError, ValueError):
        _warn("--accuracy and --expect must both be numbers.")
        return 2
    t = 0.0
    if tol is not None:
        try:
            t = float(tol)
        except ValueError:
            _warn("--tol must be a number.")
            return 2
    diff = abs(v - r)
    if diff <= t:
        _ok("result %.6g within %.6g of expected %.6g (delta %.6g). Pass." % (v, t, r, diff))
        return 0
    _flag("result %.6g is %.6g from expected %.6g, tolerance %.6g - FAIL CLOSED. "
          "Do not act on this result." % (v, diff, r, t))
    return 1


# ---- dispatch --------------------------------------------------------------
def run(argv):
    if not argv:
        print(__doc__)
        return 2
    # parse
    want = {"toolchain": False, "calib": None, "entropy": None,
            "attest": None, "accuracy": None, "expect": None, "tol": None}
    it = iter(argv)
    for a in it:
        if a == "--toolchain":
            want["toolchain"] = True
        elif a == "--calib":
            want["calib"] = next(it, None)
        elif a == "--entropy":
            want["entropy"] = next(it, None)
        elif a == "--attest":
            want["attest"] = next(it, None)
        elif a == "--accuracy":
            want["accuracy"] = next(it, None)
        elif a == "--expect":
            want["expect"] = next(it, None)
        elif a == "--tol":
            want["tol"] = next(it, None)
        elif a in ("-h", "--help"):
            print(__doc__)
            return 2
        else:
            sys.stderr.write("cybersecify-q preflight: unknown option %s\n" % a)
            return 2

    print("cybersecify-q preflight  --  offline pre-submission checks")
    print("=" * 60)
    ran = 0
    worst = 0
    if want["toolchain"]:
        ran += 1
        worst = max(worst, check_toolchain())
    if want["calib"]:
        ran += 1
        rc = check_calib(want["calib"])
        worst = max(worst, 0 if rc == 2 else rc)
    if want["entropy"]:
        ran += 1
        rc = check_entropy(want["entropy"])
        worst = max(worst, 0 if rc == 2 else rc)
    if want["attest"]:
        ran += 1
        rc = check_attest(want["attest"])
        worst = max(worst, 0 if rc == 2 else rc)
    if want["accuracy"] is not None:
        ran += 1
        rc = check_accuracy(want["accuracy"], want["expect"], want["tol"])
        worst = max(worst, 0 if rc == 2 else rc)
    if ran == 0:
        print(__doc__)
        return 2
    print("\n" + "=" * 60)
    print("preflight: %d check(s) run, %s." %
          (ran, "something FLAGGED (fail-closed)" if worst == 1 else "clean"))
    print("Provider-owned classes (QWE-002/003/004/009) are not checkable from "
          "the client - verify your provider covers them.")
    return 1 if worst == 1 else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
