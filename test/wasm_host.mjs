// wasm_host.mjs - acuens_tls.wasm in a real WebAssembly engine (Node's V8), the way a browser,
// a worker or a Wasmtime host uses it: no import object; buffers from atls_alloc; entropy from
// crypto.getRandomValues through atls_rng_seed; then the self-test (every primitive and a TLS 1.3
// handshake in memory), a digest, a key pair and the DRBG's reset.
//
//   node test/wasm_host.mjs build/acuens_tls.wasm
import { readFileSync } from "node:fs";
import { webcrypto } from "node:crypto";

const bytes = readFileSync(process.argv[2]);
const module = await WebAssembly.compile(bytes);
const fails = [];
const check = (ok, what) => { if (!ok) { fails.push(what); console.log("FAIL " + what); } };
check(WebAssembly.Module.imports(module).length === 0, "the module imports nothing");
const { exports: e } = await WebAssembly.instantiate(module, {});
const mem = () => new Uint8Array(e.memory.buffer);
for (const f of ["atls_alloc", "atls_free", "atls_rng_seed", "atls_random", "atls_selftest", "atls_sha256", "atls_x25519_keygen"])
  check(typeof e[f] === "function", "export " + f);
const hex = (p, n) => Array.from(mem().subarray(p, p + n), (b) => b.toString(16).padStart(2, "0")).join("");

const buf = e.atls_alloc(64);
check(buf > 0, "atls_alloc gives memory");
check(e.atls_random(buf, 64) === -4, "atls_random before seeding: ATLS_ERR_RNG");
const seed = e.atls_alloc(32);
check(e.atls_rng_seed(seed, 31) === -2, "a first seed under 32 bytes: ATLS_ERR_ARG");
webcrypto.getRandomValues(mem().subarray(seed, seed + 32));
check(e.atls_rng_seed(seed, 32) === 0, "atls_rng_seed with 32 bytes from crypto.getRandomValues");
check(e.atls_random(buf, 32) === 0 && e.atls_random(buf + 32, 32) === 0 && hex(buf, 32) !== hex(buf + 32, 32), "random bytes, never the same twice");

const rep = e.atls_alloc(8192);
const rc = e.atls_selftest(rep, 8192);
const report = new TextDecoder().decode(mem().subarray(rep, mem().indexOf(0, rep)));
check(rc === 0 && report.includes("all PASS"), "atls_selftest in WebAssembly:\n" + report);

const abc = e.atls_alloc(3), out = e.atls_alloc(32);
mem().set([0x61, 0x62, 0x63], abc);
e.atls_sha256(abc, 3, out);
check(hex(out, 32) === "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256 of abc");
const priv = e.atls_alloc(32), pub = e.atls_alloc(32);
check(e.atls_x25519_keygen(priv, pub) === 0 && /[1-9a-f]/.test(hex(pub, 32)), "an X25519 key pair");
check(e.atls_rng_seed(0, 0) === 0 && e.atls_random(buf, 16) === -4, "atls_rng_seed(NULL, 0) resets: ATLS_ERR_RNG again");
for (const p of [buf, seed, rep, abc, out, priv, pub]) e.atls_free(p);

if (fails.length) {
  console.log("wasm_host: " + fails.length + " failures");
  process.exit(1);
}
const last = report.trim().split("\n").pop();
console.log("wasm_host: " + bytes.length + " bytes in V8 " + process.versions.v8 + ", no import; atls_alloc buffers, entropy from " +
  "crypto.getRandomValues through atls_rng_seed; " + last + "; SHA-256, X25519 key pair, DRBG reset");
