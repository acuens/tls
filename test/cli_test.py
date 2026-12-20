#!/usr/bin/env python3
"""cli_test.py - the contract of the acuens-tls command line, Python standard library only.

    cli_test.py --cli build/acuens-tls --work build/cli [--pki DIR] [--cli2 build/acuens-tls-alt]

Every command with and without --json: one RFC 8259 object on stdout and nothing on stderr with
--json, errors included; exit 0 success, 1 runtime errors, 2 bad arguments (unknown command or
option, an option twice, --json twice, a missing value, a value starting with "-", numbers that
are not whole decimals in range, options of another command, extra or missing arguments, bad
algorithm names); "--" before paths; "-" for stdin; whole UTF-8 output (paths in Chinese, long
paths cut at a character with "...", never U+FFFD); digests against hashlib; certificates made by
test_tls --write-pki; with --cli2 (the other compiler's build) every deterministic --json output
byte for byte the same.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys

N = 0
FAILS = []
CLI = CLI2 = None


def check(ok, msg):
    global N
    N += 1
    if not ok:
        FAILS.append(msg)
        print("FAIL " + msg)


def run(args, inp=None, cli=None):
    p = subprocess.run([cli or CLI] + args, input=inp, capture_output=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


def utf8_ok(b, what):
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        check(False, "%s: output is not UTF-8" % what)
        return ""
    check("\ufffd" not in s, "%s: U+FFFD in the output" % what)
    check("\r" not in s, "%s: CR in the output" % what)
    return s


def jrun(args, want_rc, what, command=None, inp=None, cli=None):
    """--json somewhere in args: exactly one object, nothing on stderr"""
    rc, out, err = run(args, inp, cli)
    s = utf8_ok(out, what)
    check(rc == want_rc, "%s: exit %d, want %d (%s)" % (what, rc, want_rc, s[:200]))
    check(err == b"", "%s: stderr not empty: %r" % (what, err[:200]))
    try:
        j = json.loads(s)
    except ValueError:
        check(False, "%s: not one JSON object: %r" % (what, s[:200]))
        return {}
    check(isinstance(j, dict) and s.endswith("}\n") and s.count("\n") == 1, "%s: one object on one line" % what)
    check(j.get("schema") == "acuens-tls/1" and j.get("version") == "1.0.0", "%s: schema and version" % what)
    if command is not None:
        check(j.get("command") == command, "%s: command %r, want %r" % (what, j.get("command"), command))
    check(j.get("ok") is (want_rc == 0), "%s: ok %r with exit %d" % (what, j.get("ok"), rc))
    if want_rc:
        check(isinstance(j.get("error"), str) and j["error"], "%s: error text" % what)
    return j


def bad(args, what, command):
    """exit 2: one JSON error with --json; usage and the error on stderr, nothing on stdout, without"""
    j = jrun(args + ["--json"], 2, what + " (--json)", command)
    rc, out, err = run(args)
    check(rc == 2 and out == b"" and b"usage:" in err and b"acuens-tls: " in err, "%s: plain error exit %d %r" % (what, rc, err[-160:]))
    utf8_ok(err, what)
    return j


def main():
    global CLI, CLI2
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--cli2")
    ap.add_argument("--work", required=True)
    ap.add_argument("--pki")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    CLI = os.path.abspath(a.cli)
    CLI2 = os.path.abspath(a.cli2) if a.cli2 else None
    w = os.path.abspath(a.work)
    if os.path.isdir(w):
        shutil.rmtree(w)
    os.makedirs(w)
    pki = os.path.abspath(a.pki) if a.pki else os.path.join(w, "pki")
    if not a.pki:
        os.makedirs(pki)
        tt = os.path.join(os.path.dirname(CLI), "test_tls" + (".exe" if CLI.endswith(".exe") else ""))
        subprocess.run([tt, "--write-pki", pki], check=True, capture_output=True)
    p = lambda n: os.path.join(pki, n)

    # --version, --help: plain text, also after --json
    for args in (["--version"], ["--json", "--version"], ["-V"]):
        rc, out, err = run(args)
        check(rc == 0 and out == b"acuens-tls 1.0.0\n" and err == b"", "version %s" % args)
    for args in (["--help"], ["--json", "--help"], ["-h"]):
        rc, out, err = run(args)
        check(rc == 0 and out.startswith(b"acuens-tls 1.0.0") and b"usage:" in out and err == b"", "help %s" % args)
    for args in (["--version", "--json"], ["-V", "--json"]):
        rc, out, err = run(args)
        check(rc == 0 and out == b"acuens-tls 1.0.0\n" and err == b"", "version %s" % args)
    for args in (["--help", "--json"], ["-h", "--json"]):
        rc, out, err = run(args)
        check(rc == 0 and out.startswith(b"acuens-tls 1.0.0") and b"usage:" in out and err == b"", "help %s" % args)
    # --version and --help with anything else: exit 2 (one JSON error with --json before "--", nothing on stderr)
    for args in (["--version", "extra"], ["--help", "extra"], ["--help", "--version"], ["--version", "--version"], ["--help", "--help"],
                 ["-h", "-V"], ["--help", "--unknown"], ["--version", "hash", "sha256"]):
        bad(args, "meta %s" % " ".join(args), "")
    for args in (["--json", "--json", "--help"], ["--version", "--json", "--json"], ["--help", "--unknown", "--json"], ["--json", "--version", "--json"]):
        j = jrun(args, 2, "meta %s" % " ".join(args), "")
        check(j.get("ok") is False, "meta %s: ok false" % " ".join(args))
    rc, out, err = run(["--help", "--"])
    check(rc == 2 and out == b"" and b"usage:" in err and b"acuens-tls: " in err, "meta --help --: plain error exit %d" % rc)
    rc, out, err = run(["--help", "--", "--json"])
    check(rc == 2 and out == b"" and b"acuens-tls: " in err, "meta --help -- --json (--json after --): plain error exit %d" % rc)

    # bad arguments: exit 2
    bad([], "no command", "")
    bad(["frobnicate"], "unknown command", "")
    bad(["--frob", "hash"], "an option before the command", "hash")
    bad(["hash", "md5", p("root.pem")], "unknown hash algorithm", "hash")
    bad(["hash", "sha256"], "hash without a file", "hash")
    bad(["hash", "sha256", "a", "b"], "hash with an extra argument", "hash")
    bad(["hash", "sha256", p("root.pem"), "--ca", "x"], "an option of another command", "hash")
    bad(["keygen", "rsa"], "keygen rsa", "keygen")
    bad(["keygen"], "keygen without an algorithm", "keygen")
    bad(["inspect-cert"], "inspect-cert without a file", "inspect-cert")
    bad(["verify-cert", p("chain.pem")], "verify-cert without --ca", "verify-cert")
    bad(["verify-cert", p("chain.pem"), "--ca"], "--ca without a value", "verify-cert")
    j = jrun(["verify-cert", p("chain.pem"), "--ca", "--json"], 2, "--ca does not swallow --json", "verify-cert")
    check(j.get("error", "").startswith("missing value for --ca"), "--ca without a value: %r" % j.get("error"))
    bad(["verify-cert", p("chain.pem"), "--ca", "-x.pem"], "a value starting with -", "verify-cert")
    bad(["verify-cert", p("chain.pem"), "--ca", p("root.pem"), "--ca", p("root.pem")], "--ca twice", "verify-cert")
    for v in ("1e3", "-5", "+5", "0x10", "inf", "nan", "1.0", "", "99999999999999", " 5"):
        bad(["verify-cert", p("chain.pem"), "--ca", p("root.pem"), "--time", v], "--time %r" % v, "verify-cert")
    bad(["verify-cert", p("chain.pem"), "--ca", p("root.pem"), "--host", "bad host"], "--host with a space", "verify-cert")
    bad(["verify-cert", p("chain.pem"), "--ca", p("root.pem"), "--host", "\u4e2d\u6587.example"], "--host not ASCII", "verify-cert")
    bad(["loopback", "--group", "x448"], "--group x448", "loopback")
    bad(["loopback", "--cipher", "rc4"], "--cipher rc4", "loopback")
    bad(["loopback", "--bytes", "1073741825"], "--bytes over 1 GiB", "loopback")
    bad(["loopback", "--hrr", "--hrr"], "--hrr twice", "loopback")
    bad(["loopback", "extra"], "loopback with an argument", "loopback")
    bad(["loopback", "--ca", "x"], "loopback --ca", "loopback")
    bad(["--selftest", "x"], "--selftest with an argument", "selftest")
    bad(["--bench", "--hrr"], "--bench with an option", "bench")
    j = jrun(["--json", "hash", "--json", "sha256", p("root.pem")], 2, "--json twice", "hash")
    check("twice" in j.get("error", ""), "--json twice says so")
    j = jrun(["hash", "sha256", "--bogus", "--json"], 2, "unknown option", "hash")
    check(j.get("error", "").startswith("unknown option"), "unknown option: the reason first")

    # hash
    blob = os.urandom(300000) + "\u4e2d\u6587".encode()
    path = os.path.join(w, "\u6570\u636e \u6587\u4ef6.bin")  # a Chinese file name with a space
    with open(path, "wb") as f:
        f.write(blob)
    for alg, fn in (("sha256", hashlib.sha256), ("sha384", hashlib.sha384), ("sha512", hashlib.sha512), ("sha3-256", hashlib.sha3_256)):
        j = jrun(["hash", alg, path, "--json"], 0, "hash " + alg, "hash")
        check(j.get("digest") == fn(blob).hexdigest() and j.get("bytes") == len(blob) and j.get("file") == path, "hash %s value" % alg)
        rc, out, err = run(["hash", alg, path])
        check(rc == 0 and out.decode("utf-8") == fn(blob).hexdigest() + "  " + path + "\n" and err == b"", "hash %s plain" % alg)
    j = jrun(["hash", "sha256", "-", "--json"], 0, "hash stdin", "hash", inp=blob)
    check(j.get("digest") == hashlib.sha256(blob).hexdigest(), "hash of stdin")
    odd = os.path.join(w, "-odd.bin")
    with open(odd, "wb") as f:
        f.write(b"odd")
    os.chdir(w)
    j = jrun(["hash", "sha256", "--json", "--", "-odd.bin"], 0, "-- before a path starting with -", "hash")
    check(j.get("digest") == hashlib.sha256(b"odd").hexdigest(), "-- path hashed")
    j = jrun(["hash", "sha256", "missing-\u4e2d\u6587.bin", "--json"], 1, "hash of a missing file", "hash")
    check(j.get("error", "").startswith("cannot open (not found): missing-\u4e2d\u6587.bin"), "missing file: reason first, path whole")
    longp = "\u4e2d" * 400 + ".bin"
    j = jrun(["hash", "sha256", longp, "--json"], 1, "hash of a long missing path", "hash")
    e = j.get("error", "")
    check(e.endswith("...") and len(e.encode()) < 400 and e.startswith("cannot open"), "long path cut at a character with ...")
    rc, out, err = run(["hash", "sha256", longp])
    s = utf8_ok(err, "long path plain")
    check(rc == 1 and out == b"" and s.startswith("acuens-tls: cannot open") and "..." in s, "long path plain error")
    j = jrun(["hash", "sha256", w, "--json"], 1, "hash of a directory", "hash")
    if os.name == "nt":  # a lone UTF-16 surrogate in an argument: shown as "?", never U+FFFD
        j = jrun(["hash", "sha256", "lone-\ud800-surrogate.bin", "--json"], 1, "a lone surrogate in a path", "hash")
        check(j.get("error", "").endswith("lone-?-surrogate.bin"), "lone surrogate shown as ?: %r" % j.get("error"))

    # keygen
    for alg, pl, sl in (("ed25519", 64, 64), ("x25519", 64, 64), ("mlkem768", 2368, 4800)):
        j = jrun(["keygen", alg, "--json"], 0, "keygen " + alg, "keygen")
        check(len(j.get("public_key", "")) == pl and len(j.get("private_key", "")) == sl, "keygen %s lengths" % alg)
        if alg == "mlkem768":
            check(len(j.get("seed", "")) == 128, "keygen mlkem768 seed")
    j2 = jrun(["keygen", "ed25519", "--json"], 0, "keygen again", "keygen")
    check(j2.get("private_key") != jrun(["keygen", "ed25519", "--json"], 0, "keygen a third time", "keygen").get("private_key"), "keys differ")

    # inspect-cert
    j = jrun(["inspect-cert", p("chain.pem"), "--json"], 0, "inspect-cert chain", "inspect-cert")
    certs = j.get("certificates", [])
    check(j.get("format") == "pem" and j.get("count") == 2 and len(certs) == 2, "inspect-cert count")
    if certs:
        c = certs[0]
        check(c.get("subject") == "CN=localhost" and c.get("issuer") == "CN=CLI Test Intermediate" and c.get("key_type") == "ec-p256", "leaf fields")
        check(c.get("subject_alt_names") == [{"type": "dns", "value": "localhost"}, {"type": "dns", "value": "*.cli.test"},
                                             {"type": "ip", "value": "127.0.0.1"}], "leaf SAN %r" % c.get("subject_alt_names"))
        check(c.get("extended_key_usage") == ["serverAuth"] and c.get("key_usage") == ["digitalSignature"] and c.get("is_ca") is False, "leaf usage")
        check(certs[1].get("is_ca") is True and certs[1].get("path_len") == 0, "intermediate fields")
    with open(p("leaf.der"), "rb") as f:
        der = f.read()
    j = jrun(["inspect-cert", p("leaf.der"), "--json"], 0, "inspect-cert DER", "inspect-cert")
    check(j.get("format") == "der" and j.get("certificates", [{}])[0].get("sha256") == hashlib.sha256(der).hexdigest(), "DER fingerprint")
    rc, out, err = run(["inspect-cert", p("chain.pem")])
    check(rc == 0 and b"subject:     CN=localhost" in out and b"certificate 2 of 2" in out and err == b"", "inspect-cert plain")
    jrun(["inspect-cert", path, "--json"], 1, "inspect-cert of a non-certificate", "inspect-cert")

    # verify-cert
    j = jrun(["verify-cert", p("chain.pem"), "--ca", p("root.pem"), "--host", "localhost", "--time", "1800000000", "--json"], 0, "verify-cert",
             "verify-cert")
    check(j.get("verified") is True and j.get("path") == ["CN=localhost", "CN=CLI Test Intermediate", "CN=CLI Test Root"], "verify-cert path")
    for host in ("a.cli.test", "127.0.0.1", "LOCALHOST"):
        jrun(["verify-cert", p("chain.pem"), "--ca", p("root.pem"), "--host", host, "--time", "1800000000", "--json"], 0, "host " + host,
             "verify-cert")
    for host in ("a.b.cli.test", "cli.test", "127.0.0.2", "other.example"):
        j = jrun(["verify-cert", p("chain.pem"), "--ca", p("root.pem"), "--host", host, "--time", "1800000000", "--json"], 1, "host " + host,
                 "verify-cert")
        check("host name" in j.get("error", ""), "host %s refused for its name" % host)
    j = jrun(["verify-cert", p("expired.pem"), "--ca", p("root.pem"), "--time", "1800000000", "--json"], 1, "expired", "verify-cert")
    check("expired" in j.get("error", ""), "expired refused")
    j = jrun(["verify-cert", p("chain.pem"), "--ca", p("other.pem"), "--time", "1800000000", "--json"], 1, "untrusted", "verify-cert")
    check("trust anchor" in j.get("error", ""), "untrusted refused")
    jrun(["verify-cert", p("chain.pem"), "--ca", path, "--json"], 1, "roots not certificates", "verify-cert")
    j = jrun(["verify-cert", p("rsa1024.pem"), "--ca", p("rsa1024.pem"), "--time", "1500000000", "--json"], 1, "RSA-1024 leaf", "verify-cert")
    check("weak" in j.get("error", ""), "RSA-1024 leaf refused as weak: %r" % j.get("error"))
    rc, out, err = run(["verify-cert", p("chain.pem"), "--ca", p("root.pem"), "--time", "1800000000"])
    check(rc == 0 and out.startswith(b"verified: 3 certificates") and err == b"", "verify-cert plain")
    rc, out, err = run(["verify-cert", p("expired.pem"), "--ca", p("root.pem"), "--time", "1800000000"])
    check(rc == 1 and b"expired" in err, "verify-cert plain failure on stderr")

    # loopback, self-test, bench
    for g in ("x25519mlkem768", "x25519", "p256"):
        for cph, name in (("aes128", "TLS_AES_128_GCM_SHA256"), ("aes256", "TLS_AES_256_GCM_SHA384"), ("chacha20", "TLS_CHACHA20_POLY1305_SHA256")):
            j = jrun(["loopback", "--group", g, "--cipher", cph, "--bytes", "100000", "--hrr", "--key-update", "--json"], 0, "loopback %s %s" % (g, cph),
                     "loopback")
            check(j.get("group") == (g if g != "p256" else "secp256r1") and j.get("cipher") == name and j.get("hrr") is True and
                  j.get("key_updates") == 1 and j.get("peer_verified") is True and j.get("chain") == 3 and j.get("bytes_each_way") == 100000,
                  "loopback %s %s fields %r" % (g, cph, j))
    j = jrun(["loopback", "--bytes", "0", "--json"], 0, "loopback of 0 bytes", "loopback")
    check(j.get("hrr") is False and j.get("group") == "x25519mlkem768", "loopback defaults")
    rc, out, err = run(["loopback"])
    check(rc == 0 and out.startswith(b"TLS 1.3 in memory: x25519mlkem768") and err == b"", "loopback plain")
    j = jrun(["--selftest", "--json"], 0, "selftest", "selftest")
    check("all PASS" in j.get("report", ""), "selftest report")
    j = jrun(["--json", "--bench"], 0, "bench", "bench")
    check(all(isinstance(j.get(k), (int, float)) and j[k] > 0 for k in ("sha256_mb_s", "aes128_gcm_mb_s", "x25519_ops_s", "mlkem768_encaps_decaps_s",
                                                                          "tls_handshakes_s")), "bench numbers")

    # determinism: the other compiler's program, byte for byte
    same = 0
    if CLI2:
        for args in (["hash", "sha3-256", path, "--json"], ["inspect-cert", p("chain.pem"), "--json"], ["inspect-cert", p("leaf.der"), "--json"],
                     ["verify-cert", p("chain.pem"), "--ca", p("root.pem"), "--host", "localhost", "--time", "1800000000", "--json"],
                     ["verify-cert", p("expired.pem"), "--ca", p("root.pem"), "--time", "1800000000", "--json"], ["--selftest", "--json"],
                     ["hash", "sha512", "missing", "--json"], ["loopback", "--group", "x448", "--json"]):
            r1, r2 = run(args), run(args, cli=CLI2)
            check(r1 == r2, "GCC and Clang outputs differ for %s" % args)
            same += r1 == r2
    if FAILS:
        print("cli_test: %d checks, %d failed" % (N, len(FAILS)))
        return 1
    print("cli_test: %d checks passed: every command and option, strict JSON (one object, nothing on stderr), exit codes 0/1/2, "
          "-- and -, Chinese and long paths (whole UTF-8, cut with ..., no U+FFFD), digests against hashlib, certificates and host "
          "names, every loopback group and suite%s" % (N, ", %d outputs identical from the other compiler" % same if CLI2 else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
