# AGENTS.md: working on acuens/tls

acuens/tls is cryptography, X.509 and a Sans-I/O TLS 1.3 client and server in pure C99:
`libacuens_tls.a`, `include/acuens_tls.h`, the CLI `acuens-tls`, a wasm32 module. Using it rather
than changing it? Read `skills/acuens-tls/SKILL.md`.

## Hard rules

- **Pure C99, nothing added, no socket**: no third-party code or header, no `<math.h>`, no `-lm`, no
  socket or network header or call anywhere in `src/` (the CLI's loopback runs in memory; only
  `test/openssl_parity.py` opens a local socket, to bridge `test/tls_peer.c`). The public header
  includes `<stddef.h>` and `<stdint.h>` only. New includes go on `ALLOWED` in `test/audit.py`.
- **Platform code lives in `src/atls_os.c` only**: entropy (BCryptGenRandom, getrandom,
  getentropy), clocks, system roots (crypt32.dll loaded on demand). Under `__wasm__` it sees no
  OS header: entropy comes from `atls_rng_seed` (the DRBG in `atls_util.c`) or `atls_set_rng`,
  memory from its own allocator. No other source calls the C library directly; memory goes
  through `atls_alloc` / `atls_free`.
- **Every global symbol is `atls_*`**; the archive has no `main` (`./build.sh audit binaries`).
- **Secrets**: compared with `atls_ct_eq`, wiped with `atls_wipe` before memory is freed and on
  every error path; no branch and no memory index depends on a secret in scalar, field and point
  arithmetic, table selection or ML-KEM's implicit rejection (AES is bitsliced, the curves swap with
  masks, ML-KEM never divides). The only loops that repeat on a secret candidate are the standard
  validity retries: P-256 key generation's rejection sampling into [1, q) (FIPS 186-5) and RFC 6979's
  retry on k, r or s out of range; they reveal only that a candidate was thrown away. Handshake
  secrets go when the handshake ends, every key on a fatal error. Keep it that way in every change.
- **Strict inputs**: DER minimal lengths only, no trailing bytes, bounded depth; TLS lengths
  checked before use; every loop advances; limits (record sizes, handshake message size, chain
  length, signature checks per chain) stay. Refuse SHA-1, MD5, RSA under 2048 bits, TLS below 1.3.
- **Zero warnings**: `-std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -ffp-contract=off`, GCC and
  Clang, `aarch64-w64-mingw32` (`./build.sh audit arm64`) and `--target=wasm32 -nostdlib`
  (`./build.sh audit wasm`).
- **Size gates**: the CLI at most 190,000 B (Windows GCC), 210,000 B (Windows Clang), 185,000 B
  (Linux GCC), 210,000 B (macOS); the wasm32 module at most 110,000 B with no import.
- **Vectors stay exact**: `test/test_tls.c` and `test/test_vectors.h` hold known answers from the
  documents they name; `test/vectors/mlkem768_acvp.txt` is NIST's. Never edit an expected value to
  make a test pass. The RFC 8448 replay must stay byte for byte.
- **CLI contract**: table-driven arguments in `atls_cli.c`; `--json` anywhere; exit 2 for any bad
  argument, 1 for runtime errors; one JSON object on stdout and nothing on stderr with `--json`;
  whole UTF-8 everywhere (bad bytes as `?`, long paths cut at a character with `...`).
- **No private data** in files, commits or remotes (`./build.sh audit privacy`).

## Commands

```sh
./build.sh build    # build/acuens-tls, build/libacuens_tls.a
./build.sh test     # test_tls (vectors, negative cases, TLS in memory, OOM, fuzz), trapping UBSan (clang),
                    # ASan + UBSan (Linux), embed_test, --selftest, cli_test.py, openssl_parity.py
./build.sh bench    # --bench
./build.sh wasm     # build/acuens_tls.wasm
./build.sh audit    # binaries, source, workflows, privacy, arm64, wasm
```

Environment: `CC`, `PYTHON`, `FUZZ` (mutations per parser, default 5000), `SANITIZE=0`, `OPENSSL`
(the openssl for the parity audit), `NODE` (the node for `test/wasm_host.mjs`), `REQUIRE_WASM=1`
(`audit wasm` fails without a wasm32 clang; CI and releases set it), `AUDIT_IDENTITY=0`.
