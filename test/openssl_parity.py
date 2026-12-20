#!/usr/bin/env python3
"""openssl_parity.py - acuens/tls against OpenSSL, Python standard library only.

    openssl_parity.py --peer build/tls_peer --cli build/acuens-tls --openssl openssl --work build/parity [--json rows.json]

Real TLS 1.3 handshakes between OpenSSL (s_server, s_client) and acuens/tls (test/tls_peer.c,
which speaks TLS over its stdin and stdout). This script bridges those pipes to a local socket:
the library and the CLI never open one. Certificates come from openssl itself: a P-384 root, an
RSA-2048 intermediate, leaves with RSA-2048 (rsa_pss_rsae), ECDSA P-256 and P-384 and Ed25519
keys, a leaf signed with RSASSA-PSS, client certificates. Also compared: digests, X.509 fields
and chain verification (acuens-tls against openssl x509 / verify), and the public keys Ed25519,
X25519 and ML-KEM-768 derive from the same private seeds. X25519MLKEM768 needs OpenSSL 3.5+.
"""
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time

ROWS = []
FAILS = []


def row(name, ok, detail):
    ROWS.append({"case": name, "ok": bool(ok), "detail": detail})
    print("%s %s: %s" % ("PASS" if ok else "FAIL", name, detail))
    if not ok:
        FAILS.append(name)


def sh(cmd, inp=None, timeout=120):
    p = subprocess.run(cmd, input=inp, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout, p.stderr


def must(cmd, inp=None):
    rc, out, err = sh(cmd, inp)
    if rc:
        raise RuntimeError("%s failed: %s" % (" ".join(cmd[:3]), err.decode("utf-8", "replace")[-400:]))
    return out


# ------------------------------------------------------------------ certificates

EXT = """[ca]
basicConstraints=critical,CA:TRUE,pathlen:0
keyUsage=critical,keyCertSign,cRLSign
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[server]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,DNS:*.parity.test,IP:127.0.0.1
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
[client]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=clientAuth
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
"""

KEYS = {"rsa": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
        "p256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
        "p384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        "rsa1024": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024"],
        "ed25519": ["-algorithm", "ED25519"]}


def make_pki(ossl, d):
    os.makedirs(d, exist_ok=True)
    p = lambda n: os.path.join(d, n)
    with open(p("ext.cnf"), "w", newline="\n") as f:
        f.write(EXT)
    must([ossl, "genpkey"] + KEYS["p384"] + ["-out", p("root.key")])
    must([ossl, "req", "-x509", "-new", "-key", p("root.key"), "-sha384", "-days", "3650", "-subj", "/CN=Parity Root/O=acuens-tls parity",
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", "-out", p("root.pem")])
    must([ossl, "genpkey"] + KEYS["rsa"] + ["-out", p("inter.key")])
    must([ossl, "req", "-new", "-key", p("inter.key"), "-subj", "/CN=Parity Intermediate", "-out", p("inter.csr")])
    must([ossl, "x509", "-req", "-in", p("inter.csr"), "-CA", p("root.pem"), "-CAkey", p("root.key"), "-sha384", "-days", "3000",
          "-set_serial", "2", "-extfile", p("ext.cnf"), "-extensions", "ca", "-out", p("inter.pem")])
    serial = 10
    leaves = [("rsa", "server", []), ("p256", "server", []), ("p384", "server", []), ("ed25519", "server", []),
              ("rsapss", "server", ["-sigopt", "rsa_padding_mode:pss", "-sigopt", "rsa_pss_saltlen:digest"]),
              ("cli-ed25519", "client", []), ("cli-rsa", "client", []), ("cli-p384", "client", []), ("rsa1024", "server", [])]
    for name, ext, extra in leaves:
        kind = name.split("-")[-1] if name.startswith("cli-") else ("rsa" if name == "rsapss" else name)
        serial += 1
        must([ossl, "genpkey"] + KEYS[kind] + ["-out", p(name + ".key")])
        must([ossl, "req", "-new", "-key", p(name + ".key"), "-subj", "/CN=%s/O=acuens-tls parity" % ("localhost" if ext == "server" else name),
              "-out", p(name + ".csr")])
        must([ossl, "x509", "-req", "-in", p(name + ".csr"), "-CA", p("inter.pem"), "-CAkey", p("inter.key"), "-sha256", "-days", "365",
              "-set_serial", str(serial), "-extfile", p("ext.cnf"), "-extensions", ext, "-out", p(name + ".pem")] + extra)
        with open(p(name + ".chain.pem"), "wb") as f:
            f.write(open(p(name + ".pem"), "rb").read() + open(p("inter.pem"), "rb").read())
    return p


# ------------------------------------------------------------------ bridging

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def bridge(sock, proc):
    """sock <-> proc (stdin, stdout) until both sides end"""
    def s2p():
        try:
            while True:
                d = sock.recv(65536)
                if not d:
                    break
                proc.stdin.write(d)
                proc.stdin.flush()
        except (OSError, ValueError):
            pass
        try:
            proc.stdin.close()
        except OSError:
            pass

    def p2s():
        try:
            while True:
                d = os.read(proc.stdout.fileno(), 65536)
                if not d:
                    break
                sock.sendall(d)
        except OSError:
            pass
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    ts = [threading.Thread(target=s2p, daemon=True), threading.Thread(target=p2s, daemon=True)]
    for t in ts:
        t.start()
    return ts


class Reader:
    """collects a pipe in the background"""

    def __init__(self, f):
        self.buf = b""
        self.lock = threading.Lock()
        self.t = threading.Thread(target=self.run, args=(f,), daemon=True)
        self.t.start()

    def run(self, f):
        while True:
            try:
                d = os.read(f.fileno(), 65536)
            except OSError:
                break
            if not d:
                break
            with self.lock:
                self.buf += d

    def wait_for(self, needle, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            with self.lock:
                if needle in self.buf:
                    return True
            time.sleep(0.02)
        return False

    def text(self):
        with self.lock:
            return self.buf.decode("utf-8", "replace")


def report(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return {"ok": False, "error": "no report"}


def check(rep, want):
    bad = []
    for k, v in want.items():
        if k.endswith(">="):
            if rep.get(k[:-2], -1) < v:
                bad.append("%s=%s (want >= %s)" % (k[:-2], rep.get(k[:-2]), v))
        elif rep.get(k) != v:
            bad.append("%s=%s (want %s)" % (k, rep.get(k), v))
    return bad


def describe(rep):
    return "cipher 0x%04x, group 0x%04x, signature 0x%04x%s%s%s%s" % (
        rep.get("cipher", 0), rep.get("group", 0), rep.get("sig_scheme", 0), ", HelloRetryRequest" if rep.get("hrr") else "",
        ", ALPN %s" % rep["alpn"] if rep.get("alpn") else "", ", %d ticket(s)" % rep["tickets"] if rep.get("tickets") else "",
        ", key updates %d/%d" % (rep.get("ku_sent", 0), rep.get("ku_rcvd", 0)) if rep.get("ku_sent") or rep.get("ku_rcvd") else "")


def vs_server(a, p, name, srv_args, peer_args, want, expect_fail=None):
    """openssl s_server <-> tls_peer client"""
    port = free_port()
    rep_path = os.path.join(a.work, "rep-%d.json" % len(ROWS))
    srv = subprocess.Popen([a.openssl, "s_server", "-accept", "127.0.0.1:%d" % port, "-naccept", "1", "-rev"] + srv_args,
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = Reader(srv.stdout)
    err = Reader(srv.stderr)
    sock = None
    end = time.time() + 20
    while time.time() < end and srv.poll() is None:
        try:
            sock = socket.create_connection(("127.0.0.1", port), timeout=1)
            break
        except OSError:
            time.sleep(0.05)
    if not sock:
        srv.kill()
        row(name, False, "s_server did not start: " + err.text()[-300:])
        return
    sock.settimeout(None)
    peer = subprocess.Popen([a.peer, "client", "--report", rep_path] + peer_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, bufsize=0)
    ts = bridge(sock, peer)
    try:
        peer.wait(timeout=60)
    except subprocess.TimeoutExpired:
        peer.kill()
    for t in ts:
        t.join(timeout=5)
    sock.close()
    try:
        srv.wait(timeout=10)
    except subprocess.TimeoutExpired:
        srv.kill()
    rep = report(rep_path)
    if expect_fail:
        said = rep.get("error", "") + " " + rep.get("reason", "") + " alert %s" % rep.get("alert_received")
        ok = not rep.get("ok") and any(x in said for x in expect_fail.split("|"))
        row(name, ok, "refused as expected: %s (%s)" % (rep.get("error"), rep.get("reason")) if ok else "unexpected: %s" % json.dumps(rep))
        return
    bad = check(rep, want) if rep.get("ok") else ["%s: %s" % (rep.get("error"), rep.get("reason"))]
    row(name, not bad, describe(rep) if not bad else "; ".join(bad) + " | s_server: " + (err.text() + out.text())[-300:])


def vs_client(a, p, name, cli_args, peer_args, want, lines=("hello from openssl", "second line"), keyupdate=False):
    """openssl s_client <-> tls_peer server"""
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(1)
    port = ls.getsockname()[1]
    rep_path = os.path.join(a.work, "rep-%d.json" % len(ROWS))
    cli = subprocess.Popen([a.openssl, "s_client", "-connect", "127.0.0.1:%d" % port, "-brief"] + cli_args, stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = Reader(cli.stdout)
    err = Reader(cli.stderr)
    ls.settimeout(20)
    try:
        conn, _ = ls.accept()
    except OSError:
        cli.kill()
        row(name, False, "s_client did not connect: " + err.text()[-300:])
        return
    ls.close()
    conn.settimeout(None)
    peer = subprocess.Popen([a.peer, "server", "--report", rep_path] + peer_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, bufsize=0)
    ts = bridge(conn, peer)
    ok_lines = 0
    for i, ln in enumerate(lines):
        if keyupdate and i == 1:
            cli.stdin.write(b"K\n")
            cli.stdin.flush()
            err.wait_for(b"KEYUPDATE")
        cli.stdin.write(ln.encode() + b"\n")
        cli.stdin.flush()
        if out.wait_for(ln[::-1].encode() + b"\n"):
            ok_lines += 1
    try:
        cli.stdin.close()
    except OSError:
        pass
    for proc in (peer, cli):
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
    for t in ts:
        t.join(timeout=5)
    conn.close()
    rep = report(rep_path)
    bad = check(rep, want) if rep.get("ok") else ["%s: %s" % (rep.get("error"), rep.get("reason"))]
    if ok_lines != len(lines):
        bad.append("%d of %d lines echoed" % (ok_lines, len(lines)))
    summary = " ".join(l.strip() for l in err.text().splitlines() if re.match(r"(Protocol version|Ciphersuite|Negotiated TLS1.3 group|Peer signature type|ALPN|Verification)", l.strip()))
    row(name, not bad, (describe(rep) + " | s_client: " + summary) if not bad else "; ".join(bad) + " | s_client: " + err.text()[-400:])


# ------------------------------------------------------------------ the parity of primitives and certificates

def primitives(a, p):
    blob = os.urandom(1 << 20) + b"acuens"
    with open(p("blob.bin"), "wb") as f:
        f.write(blob)
    for alg, oalg in (("sha256", "sha256"), ("sha384", "sha384"), ("sha512", "sha512"), ("sha3-256", "sha3-256")):
        rc, out, _ = sh([a.cli, "hash", alg, p("blob.bin"), "--json"])
        mine = json.loads(out)["digest"] if rc == 0 else "?"
        _, ref, _ = sh([a.openssl, "dgst", "-" + oalg, "-r", p("blob.bin")])
        theirs = ref.decode().split()[0] if ref else "!"
        row("hash %s" % alg, mine == theirs, "1 MiB file: %s" % mine[:32] + "..." if mine == theirs else "%s vs %s" % (mine, theirs))
    for kind in ("ed25519", "x25519"):
        rc, out, _ = sh([a.cli, "keygen", kind, "--json"])
        j = json.loads(out)
        der = bytes.fromhex("302e020100300506032b" + ("6570" if kind == "ed25519" else "656e") + "04220420" + j["private_key"])
        _, pub, _ = sh([a.openssl, "pkey", "-inform", "DER", "-pubout", "-outform", "DER"], inp=der)
        row("keygen %s" % kind, pub[-32:].hex() == j["public_key"], "the public key OpenSSL derives from the same seed matches")
    rc, out, _ = sh([a.cli, "keygen", "mlkem768", "--json"])
    j = json.loads(out)
    rc2, pem, err = sh([a.openssl, "genpkey", "-algorithm", "ML-KEM-768", "-pkeyopt", "hexseed:" + j["seed"]])
    if rc2:
        row("keygen mlkem768", True, "skipped: this openssl has no ML-KEM-768 seeds (%s)" % err.decode("utf-8", "replace").strip()[:80])
    else:
        _, pub, _ = sh([a.openssl, "pkey", "-pubout", "-outform", "DER"], inp=pem)
        row("keygen mlkem768", pub[-1184:].hex() == j["public_key"], "encapsulation key from seed (d || z) identical to OpenSSL's (1184 bytes)")


def certificates(a, p):
    for name in ("rsa", "p256", "p384", "ed25519", "rsapss", "cli-ed25519"):
        rc, out, _ = sh([a.cli, "inspect-cert", p(name + ".pem"), "--json"])
        c = json.loads(out)["certificates"][0] if rc == 0 else {}
        _, fp, _ = sh([a.openssl, "x509", "-in", p(name + ".pem"), "-noout", "-fingerprint", "-sha256", "-serial"])
        t = fp.decode()
        ofp = re.search(r"Fingerprint=([0-9A-F:]+)", t).group(1).replace(":", "").lower()
        oser = re.search(r"serial=([0-9A-F]+)", t).group(1).lower().lstrip("0")
        ok = c.get("sha256") == ofp and c.get("serial", "").lstrip("0") == oser
        row("inspect-cert %s" % name, ok, "%s, %s, %d bits, %s, fingerprint and serial as openssl x509" % (
            c.get("subject"), c.get("key_type"), c.get("key_bits", 0), c.get("signature_algorithm")) if ok else json.dumps(c)[:300])
        if name.startswith("cli-"):
            continue
        rc, out, _ = sh([a.cli, "verify-cert", p(name + ".chain.pem"), "--ca", p("root.pem"), "--host", "localhost", "--json"])
        orc, oout, _ = sh([a.openssl, "verify", "-CAfile", p("root.pem"), "-untrusted", p("inter.pem"), "-verify_hostname", "localhost", p(name + ".pem")])
        j = json.loads(out)
        row("verify-cert %s" % name, rc == 0 and j.get("verified") and orc == 0, "both verify the chain (depth %s)" % j.get("path") if rc == 0 else json.dumps(j))
    rc, out, _ = sh([a.cli, "verify-cert", p("rsa.chain.pem"), "--ca", p("root.pem"), "--host", "other.example", "--json"])
    orc, _, _ = sh([a.openssl, "verify", "-CAfile", p("root.pem"), "-untrusted", p("inter.pem"), "-verify_hostname", "other.example", p("rsa.pem")])
    row("verify-cert wrong host", rc == 1 and orc != 0, "both refuse other.example: %s" % json.loads(out).get("error"))
    rc, out, _ = sh([a.cli, "verify-cert", p("rsa.chain.pem"), "--ca", p("root.pem"), "--time", "4102444800", "--json"])
    orc, _, _ = sh([a.openssl, "verify", "-CAfile", p("root.pem"), "-untrusted", p("inter.pem"), "-attime", "4102444800", p("rsa.pem")])
    row("verify-cert expired", rc == 1 and orc != 0, "both refuse the chain in 2100: %s" % json.loads(out).get("error"))
    rc, out, _ = sh([a.cli, "verify-cert", p("rsa1024.chain.pem"), "--ca", p("root.pem"), "--host", "localhost", "--json"])
    row("verify-cert RSA-1024 leaf", rc == 1 and "weak" in json.loads(out).get("error", ""),
        "an RSA-1024 leaf under OpenSSL's RSA-2048 intermediate refused: %s" % json.loads(out).get("error"))
    rc, out, _ = sh([a.cli, "verify-cert", p("cli-rsa.chain.pem"), "--ca", p("root.pem"), "--json"])
    row("verify-cert client EKU for a server", rc == 1, "clientAuth-only leaf refused for serverAuth: %s" % json.loads(out).get("error"))


# ------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--peer", required=True)
    ap.add_argument("--cli", required=True)
    ap.add_argument("--openssl", default="openssl")
    ap.add_argument("--work", required=True)
    ap.add_argument("--json")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    if not shutil.which(a.openssl):
        print("openssl_parity: skipped (no openssl)")
        return 0
    a.openssl = shutil.which(a.openssl)
    a.work, a.cli, a.peer = os.path.abspath(a.work), os.path.abspath(a.cli), os.path.abspath(a.peer)
    if os.path.isdir(a.work):
        shutil.rmtree(a.work)
    os.makedirs(a.work)
    _, ver, _ = sh([a.openssl, "version"])
    ver = ver.decode().strip()
    m = re.search(r"^OpenSSL (\d+)\.(\d+)", ver)
    if not m or int(m.group(1)) < 3:  # LibreSSL (macOS) and OpenSSL 1.1 lack the options and keys used here
        print("openssl_parity: skipped (%s: OpenSSL 3.0 or newer needed)" % ver)
        return 0
    pq = (int(m.group(1)), int(m.group(2))) >= (3, 5)
    print("openssl_parity: %s (X25519MLKEM768 %s)" % (ver, "yes" if pq else "no: needs 3.5"))
    p = make_pki(a.openssl, a.work)
    primitives(a, p)
    certificates(a, p)
    ca = ["--ca", p("root.pem"), "--host", "localhost"]
    srv = lambda leaf: ["-cert", p(leaf + ".pem"), "-cert_chain", p("inter.pem"), "-key", p(leaf + ".key")]
    # openssl s_server <-> acuens-tls client
    for suite, name in ((0x1301, "TLS_AES_128_GCM_SHA256"), (0x1302, "TLS_AES_256_GCM_SHA384"), (0x1303, "TLS_CHACHA20_POLY1305_SHA256")):
        vs_server(a, p, "client %s, X25519, RSA-PSS chain" % name, srv("rsa") + ["-tls1_3", "-ciphersuites", name, "-groups", "X25519"],
                  ca + ["--rev", "--lines", "3", "--groups", "x25519"], {"cipher": suite, "group": 0x1d, "sig_scheme": 0x0804, "verified": 1, "lines": 3})
    vs_server(a, p, "client secp256r1, ECDSA P-256 chain", srv("p256") + ["-tls1_3", "-groups", "P-256"], ca + ["--rev", "--groups", "p256"],
              {"group": 0x17, "sig_scheme": 0x0403, "verified": 1})
    vs_server(a, p, "client ECDSA P-384 chain", srv("p384") + ["-tls1_3"], ca + ["--rev", "--groups", "x25519"], {"sig_scheme": 0x0503, "verified": 1})
    vs_server(a, p, "client Ed25519 chain", srv("ed25519") + ["-tls1_3"], ca + ["--rev", "--groups", "x25519"], {"sig_scheme": 0x0807, "verified": 1})
    vs_server(a, p, "client RSASSA-PSS-signed certificate", srv("rsapss") + ["-tls1_3"], ca + ["--rev", "--groups", "x25519"], {"verified": 1})
    vs_server(a, p, "client HelloRetryRequest to secp256r1", srv("p256") + ["-tls1_3", "-groups", "P-256"], ca + ["--rev"],
              {"group": 0x17, "hrr": 1, "verified": 1})
    vs_server(a, p, "client ALPN, KeyUpdate, tickets", srv("rsa") + ["-tls1_3", "-alpn", "http/1.1,h2", "-num_tickets", "2"],
              ca + ["--rev", "--lines", "3", "--groups", "x25519", "--alpn", "h2,http/1.1", "--key-update"],
              {"alpn": "http/1.1", "ku_sent>=": 1, "ku_rcvd>=": 1, "tickets>=": 1, "lines": 3})  # the server's preference
    vs_server(a, p, "client certificate (Ed25519) to s_server -Verify", srv("p256") + ["-tls1_3", "-Verify", "2", "-verifyCAfile", p("root.pem"),
              "-verify_return_error"], ca + ["--rev", "--groups", "x25519", "--cert", p("cli-ed25519.chain.pem"), "--key", p("cli-ed25519.key")],
              {"client_auth": 1, "verified": 1})
    vs_server(a, p, "client refuses TLS 1.2 (downgrade)", srv("rsa") + ["-tls1_2"], ca + ["--rev", "--groups", "x25519"], {},
              expect_fail="TLS 1.3|alert 70")  # OpenSSL answers a TLS 1.3-only ClientHello with protocol_version
    vs_server(a, p, "client refuses a wrong host name", srv("rsa") + ["-tls1_3"], ["--ca", p("root.pem"), "--host", "wrong.example", "--rev"], {},
              expect_fail="host name")
    vs_server(a, p, "client refuses an unknown root", srv("rsa") + ["-tls1_3"], ["--ca", p("p256.pem"), "--host", "localhost", "--rev"], {},
              expect_fail="trust anchor")
    if pq:
        vs_server(a, p, "client X25519MLKEM768", srv("rsa") + ["-tls1_3", "-groups", "X25519MLKEM768"], ca + ["--rev"],
                  {"group": 0x11ec, "hrr": 0, "verified": 1})
        vs_server(a, p, "client HelloRetryRequest to X25519MLKEM768", srv("ed25519") + ["-tls1_3", "-groups", "X25519MLKEM768"],
                  ca + ["--rev", "--groups", "x25519,x25519mlkem768", "--shares", "1"], {"group": 0x11ec, "hrr": 1, "sig_scheme": 0x0807})
    # openssl s_client <-> acuens-tls server
    ours = lambda leaf: ["--cert", p(leaf + ".chain.pem"), "--key", p(leaf + ".key")]
    vcli = ["-tls1_3", "-CAfile", p("root.pem"), "-verify_return_error", "-verify_hostname", "localhost", "-servername", "localhost"]
    for suite, name in ((0x1301, "TLS_AES_128_GCM_SHA256"), (0x1302, "TLS_AES_256_GCM_SHA384"), (0x1303, "TLS_CHACHA20_POLY1305_SHA256")):
        vs_client(a, p, "server %s, X25519, ECDSA P-256" % name, vcli + ["-ciphersuites", name, "-groups", "X25519"], ours("p256"),
                  {"cipher": suite, "group": 0x1d, "sni": "localhost"})
    vs_client(a, p, "server secp256r1, Ed25519", vcli + ["-groups", "P-256"], ours("ed25519"), {"group": 0x17})
    vs_client(a, p, "server HelloRetryRequest (s_client offers X25519 first)", vcli + ["-groups", "X25519:P-256"], ours("p256") + ["--groups", "p256"],
              {"group": 0x17, "hrr": 1})
    vs_client(a, p, "server ALPN", vcli + ["-alpn", "h2"], ours("p256") + ["--alpn", "http/1.1,h2"], {"alpn": "h2"})
    vs_client(a, p, "server requires a client certificate (RSA-PSS)", vcli + ["-cert", p("cli-rsa.pem"), "-cert_chain", p("inter.pem"), "-key",
              p("cli-rsa.key")], ours("p256") + ["--ca", p("root.pem"), "--verify-client"], {"client_auth": 1, "verified": 1, "sig_scheme": 0x0804})
    vs_client(a, p, "server requires a client certificate (ECDSA P-384)", vcli + ["-cert", p("cli-p384.pem"), "-cert_chain", p("inter.pem"), "-key",
              p("cli-p384.key")], ours("ed25519") + ["--ca", p("root.pem"), "--verify-client"], {"client_auth": 1, "verified": 1, "sig_scheme": 0x0503})
    vs_client(a, p, "server answers s_client's KeyUpdate", vcli + ["-groups", "X25519"], ours("p256"), {"ku_rcvd>=": 1, "ku_sent>=": 1},
              lines=("first line", "after the key update", "third line"), keyupdate=True)
    if pq:
        vs_client(a, p, "server X25519MLKEM768", vcli + ["-groups", "X25519MLKEM768"], ours("p256"), {"group": 0x11ec, "hrr": 0})
        vs_client(a, p, "server HelloRetryRequest to X25519MLKEM768", vcli + ["-groups", "X25519:X25519MLKEM768"],
                  ours("ed25519") + ["--groups", "x25519mlkem768"], {"group": 0x11ec, "hrr": 1})
    if a.json:
        with open(a.json, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"openssl": ver, "rows": ROWS}, f, indent=1)
            f.write("\n")
    print("openssl_parity: %d cases, %d failed%s" % (len(ROWS), len(FAILS), "" if not FAILS else ": " + ", ".join(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
