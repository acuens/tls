#!/usr/bin/env bash
# Builds, tests, benchmarks and audits acuens/tls. Linux, macOS, Windows (MSYS2 or Git Bash with
# MinGW-w64). Runs under Bash 3.2 (macOS /bin/bash) to 5.x.
#
#   ./build.sh                 build, test, bench, audit
#   ./build.sh build           build/acuens-tls (the CLI, one stripped file) and build/libacuens_tls.a
#   ./build.sh test            test_tls (known answers, negative cases, TLS in memory, allocation failures,
#                              mutation fuzzing), again with Clang's trapping UBSan where clang exists and
#                              under ASan + UBSan on Linux; embed_test (the public header and the archive
#                              alone); the CLI's --selftest; test/cli_test.py (the CLI contract, GCC against
#                              Clang output where both exist); test/openssl_parity.py when openssl is there
#   ./build.sh bench           the CLI's --bench
#   ./build.sh wasm            build/acuens_tls.wasm: the library for wasm32 with no C library, no import
#   ./build.sh audit [PART]    hard gates; PART: binaries, source, workflows, privacy, arm64, wasm or all (default)
#
# Environment (all optional):
#   CC          C compiler. Default: cc (gcc on Windows)
#   AR          archiver. Default: ar (llvm-ar where there is no ar)
#   PYTHON      Python 3.8+. Default: .venv's python, then python3, then python
#   SANITIZE=0  skip the sanitizer builds of test_tls
#   FUZZ        mutations per parser in test_tls. Default: 5000
#   OPENSSL     the openssl for test/openssl_parity.py. Default: openssl on PATH (none: the parity audit is skipped)
#   NODE        the node for test/wasm_host.mjs (audit wasm). Default: node on PATH (none: skipped)
#   REQUIRE_WASM=1  audit wasm fails when there is no clang with a wasm32 target (CI and releases)
#   AUDIT_IDENTITY=0  audit privacy without checking commit authors
set -euo pipefail
cd "$(dirname "$0")"

# the CLI's size in bytes, at most: Windows GCC / Clang, Linux GCC / Clang, macOS; the wasm32 library
MAX_WIN_GCC=190000
MAX_WIN_CLANG=210000
MAX_LINUX_GCC=185000
MAX_LINUX_CLANG=210000
MAX_MACOS=210000
MAX_WASM=110000
MACOS_MIN=12.0
GLIBC_MAX=2.34
WARN=(-std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -ffp-contract=off -Iinclude -Isrc)
LIB_SRC=(src/atls_util.c src/atls_os.c src/atls_sha2.c src/atls_sha3.c src/atls_aead.c src/atls_rsa.c src/atls_ec.c src/atls_c25519.c
    src/atls_mlkem.c src/atls_der.c src/atls_x509.c src/atls_tls.c src/atls_self.c)
SAN=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined,float-cast-overflow -fno-sanitize-recover=all)
TRAP=(-O1 -g -fsanitize=undefined,float-cast-overflow -fsanitize-trap=all)

die() { echo "build.sh: $*" >&2; exit 1; }

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) OS=windows EXE=.exe ;;
    Darwin) OS=macos EXE='' ;;
    Linux) OS=linux EXE='' ;;
    *) die "unsupported system $(uname -s)" ;;
esac
CLI=build/acuens-tls$EXE
LIB=build/libacuens_tls.a

find_python() {
    local c
    for c in "${PYTHON:-}" .venv/bin/python .venv/Scripts/python.exe python3 python; do
        [ -n "$c" ] || continue
        # a python on PATH can be a stub that does not start: run it
        if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

compiler() {
    local cc=${CC:-cc}
    if [ "$OS" = windows ]; then
        cc=${CC:-gcc}
        "$cc" -dumpmachine 2>/dev/null | grep -Eq 'mingw|windows-gnu' ||
            die "on Windows, CC must be a MinGW-w64 gcc or clang (got $("$cc" -dumpmachine 2>&1))"
    fi
    echo "$cc"
}

# a compiler for this machine's programs, as compiler() requires of CC: on Windows a MinGW-w64
# target, never the MSVC-target clang.exe a hosted runner may have on PATH (other headers and CRT)
is_host_cc() {
    command -v "$1" >/dev/null 2>&1 || return 1
    [ "$OS" != windows ] || "$1" -dumpmachine 2>/dev/null | grep -Eq 'mingw|windows-gnu'
}

is_clang() {
    local defs
    # read whole before matching: no `| grep -q` under pipefail
    defs=$("$1" -dM -E -x c - </dev/null 2>/dev/null || true)
    case $defs in *__clang__*) return 0 ;; *) return 1 ;; esac
}

# code generation for size: no unrolling, no jump tables; GCC keeps small and called-once
# functions out of line and packs code (alignment 1), Clang does not inline or vectorize
size_flags() {
    if is_clang "$1"; then
        echo -fno-unroll-loops -fno-jump-tables -fno-inline-functions -fno-vectorize -fno-slp-vectorize
    else
        echo -fno-unroll-loops -fno-jump-tables -fno-inline-small-functions -fno-inline-functions-called-once \
            -falign-functions=1 -falign-jumps=1 -falign-loops=1 -falign-labels=1
    fi
}

# objects of the library and the tests: position-independent and hardened where it matters
target_flags() {
    case $OS in
        # No _GNU_SOURCE anywhere: glibc 2.38+ would redirect symbols past GLIBC_2.34. -U first:
        # some distributions' gcc already define _FORTIFY_SOURCE=3.
        linux) echo -fPIE -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 ;;
        macos) echo "-mmacosx-version-min=$MACOS_MIN" -fstack-protector-strong ;;
        # No -fstack-protector on Windows: MinGW's libssp imports ADVAPI32.
        windows) ;;
    esac
}

# the system libraries: BCRYPT.dll for entropy on Windows (crypt32.dll is loaded on demand)
sys_libs() {
    case $OS in
        windows) echo -lbcrypt ;;
        *) ;;
    esac
}

# the program's link: static runtime pieces on Windows (KERNEL32, BCRYPT and the UCRT only), PIE,
# RELRO, BIND_NOW and no executable stack on Linux; link-time optimization; no unwind tables
# (C without exceptions or longjmp)
link_flags() {
    local cc=$1 f
    case $OS in
        linux)
            f="-pie -fno-asynchronous-unwind-tables -fno-unwind-tables -ffunction-sections -fdata-sections -Wl,--gc-sections"
            f="$f -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -s"
            if ! is_clang "$cc"; then f="$f -flto -flto-partition=one -fipa-pta"; fi
            echo "$f" ;;
        macos) echo "-flto -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,-dead_strip" ;;
        windows)
            f="-static -s -Wl,--gc-sections -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va -flto -municode"
            f="$f -fno-asynchronous-unwind-tables -fno-unwind-tables"
            if is_clang "$cc"; then
                f="$f -fuse-ld=lld -Wl,-Xlink=-merge:.eh_frame=.rdata -Wl,-Xlink=-merge:.pdata=.rdata -Wl,-Xlink=-merge:.tls=.rdata"
            else
                f="$f -flto-partition=one -fipa-pta"
            fi
            echo "$f" ;;
    esac
}

cli_max() {
    case $OS in
        windows) if is_clang "$1"; then echo $MAX_WIN_CLANG; else echo $MAX_WIN_GCC; fi ;;
        linux) if is_clang "$1"; then echo $MAX_LINUX_CLANG; else echo $MAX_LINUX_GCC; fi ;;
        macos) echo $MAX_MACOS ;;
    esac
}

archiver() {
    local ar=${AR:-ar}
    command -v "$ar" >/dev/null 2>&1 || ar=llvm-ar
    command -v "$ar" >/dev/null 2>&1 || die "no archiver (set AR)"
    echo "$ar"
}

build_cli() {
    local cc flags=()
    cc=$(compiler)
    mkdir -p build
    # plain flags without spaces: split on purpose
    # shellcheck disable=SC2207
    flags=("${WARN[@]}" $(size_flags "$cc") $(target_flags "$cc") $(link_flags "$cc"))
    # shellcheck disable=SC2046
    "$cc" "${flags[@]}" -o "$CLI" "${LIB_SRC[@]}" src/atls_cli.c $(sys_libs)
    if [ "$OS" = macos ]; then
        strip "$CLI"
        codesign --force --sign - "$CLI" # strip invalidates the ad-hoc signature Apple silicon requires
    fi
    echo "cli: $CLI $(wc -c <"$CLI" | tr -d ' ') bytes ($("$CLI" --version))"
}

build_lib() {
    local cc ar src obj objs=() extra=()
    cc=$(compiler)
    ar=$(archiver)
    mkdir -p build/obj
    # shellcheck disable=SC2207
    extra=($(size_flags "$cc") $(target_flags "$cc"))
    for src in "${LIB_SRC[@]}"; do
        obj=build/obj/$(basename "${src%.c}").o
        "$cc" "${WARN[@]}" ${extra[@]+"${extra[@]}"} -ffunction-sections -fdata-sections -c -o "$obj" "$src"
        objs+=("$obj")
    done
    rm -f "$LIB"
    "$ar" rcs "$LIB" "${objs[@]}"
    echo "lib: $LIB $(wc -c <"$LIB" | tr -d ' ') bytes, ${#objs[@]} objects"
}

build() {
    build_cli
    build_lib
}

# a test program from the library's sources; extra flags follow
build_test() {
    local cc=$1 out=$2 main=$3 extra=()
    shift 3
    if [ $# -gt 0 ]; then extra=("$@"); fi
    # shellcheck disable=SC2207
    extra+=($(CC=$cc target_flags "$cc"))
    # shellcheck disable=SC2046
    "$cc" "${WARN[@]}" ${extra[@]+"${extra[@]}"} -o "$out" "$main" "${LIB_SRC[@]}" $(sys_libs)
}

sanitizer_works() {
    local cc=$1
    shift
    echo 'int main(void){return 0;}' >build/san_probe.c
    "$cc" "$@" -o "build/san_probe$EXE" build/san_probe.c >/dev/null 2>&1 && "./build/san_probe$EXE"
}

# the other compiler of this machine, for the GCC-against-Clang determinism check
other_compiler() {
    local cc
    cc=$(compiler)
    if is_clang "$cc"; then
        local c
        for c in gcc cc; do if is_host_cc "$c" && ! is_clang "$c"; then echo "$c"; return 0; fi; done
    else
        if is_host_cc clang && is_clang clang; then echo clang; return 0; fi
    fi
    return 1
}

# a clang for this machine's programs: test_tls under the trapping UBSan
host_clang() {
    local c
    for c in "${CC:-}" clang; do
        if [ -n "$c" ] && is_host_cc "$c" && is_clang "$c"; then echo "$c"; return 0; fi
    done
    return 1
}

# any clang, whatever its host target: --target=wasm32 -nostdlib needs no host header or CRT
a_clang() {
    local c
    for c in "${CC:-}" clang; do
        if [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && is_clang "$c"; then echo "$c"; return 0; fi
    done
    return 1
}

run_tests() {
    local py cc fuzz=${FUZZ:-5000} alt="" occ ossl="" clang
    py=$(find_python) || die "test: needs Python 3.8+ (set PYTHON)"
    cc=$(compiler)
    mkdir -p build
    build_test "$cc" "build/test_tls$EXE" test/test_tls.c $(size_flags "$cc")
    "./build/test_tls$EXE" --vectors test/vectors --fuzz "$fuzz"
    if [ "${SANITIZE:-1}" != 0 ]; then
        if clang=$(host_clang) && sanitizer_works "$clang" "${TRAP[@]}"; then
            build_test "$clang" "build/test_tls_ubsan$EXE" test/test_tls.c "${TRAP[@]}"
            "./build/test_tls_ubsan$EXE" --vectors test/vectors --fuzz "$fuzz" | tail -n 1 | sed 's/^/UBSan (trap): /'
        else
            echo "test_tls UBSan (trap): skipped (no clang for this host that builds -fsanitize-trap=all; on Windows a MinGW-w64 clang)"
        fi
        if [ "$OS" = linux ]; then
            sanitizer_works "$cc" -fsanitize=address,undefined,float-cast-overflow ||
                die "test: the compiler cannot build with -fsanitize=address,undefined,float-cast-overflow (SANITIZE=0 to skip)"
            build_test "$cc" build/test_tls_asan test/test_tls.c "${SAN[@]}"
            ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 ./build/test_tls_asan --vectors test/vectors --fuzz "$fuzz" |
                tail -n 1 | sed 's/^/ASan + UBSan + LSan: /'
        fi
    fi
    build_lib
    # shellcheck disable=SC2046
    "$cc" -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -o "build/embed_test$EXE" test/embed_test.c "$LIB" $(sys_libs)
    "./build/embed_test$EXE"
    build_test "$cc" "build/tls_peer$EXE" test/tls_peer.c $(size_flags "$cc")
    build_cli # never test a stale program
    "$CLI" --selftest | tail -n 1
    # the same program from the other compiler, unoptimized for size: its --json must match byte for byte
    if occ=$(other_compiler); then
        # shellcheck disable=SC2046
        "$occ" "${WARN[@]}" $(CC=$occ target_flags "$occ") $([ "$OS" = windows ] && echo -municode) \
            -o "build/acuens-tls-alt$EXE" "${LIB_SRC[@]}" src/atls_cli.c $(sys_libs) && alt="--cli2 build/acuens-tls-alt$EXE"
    else
        echo "acuens-tls-alt: skipped (no other compiler for this host; on Windows a MinGW-w64 one)"
    fi
    # shellcheck disable=SC2086
    "$py" -I test/cli_test.py --cli "$CLI" --work build/cli $alt
    if [ -n "${OPENSSL:-}" ]; then ossl=$OPENSSL; elif command -v openssl >/dev/null 2>&1; then ossl=openssl; fi
    if [ -n "$ossl" ]; then
        "$py" -I test/openssl_parity.py --peer "build/tls_peer$EXE" --cli "$CLI" --openssl "$ossl" --work build/parity --json build/parity-rows.json
    else
        echo "openssl_parity: skipped (no openssl: set OPENSSL)"
    fi
}

# the library for wasm32: no C library (no header beyond the compiler's own), every public
# function exported, nothing imported. Returns 0 with a fresh build/acuens_tls.wasm; 2 when there
# is no clang or the probe shows it has no wasm32 target; 1 on any other failure (never a stale file)
build_wasm() {
    local c exports=() f
    mkdir -p build || return 1
    rm -f build/acuens_tls.wasm build/wasm_probe.c build/wasm_probe.o || return 1
    c=$(a_clang) || { echo "wasm: skipped (no clang)"; return 2; }
    if ! echo 'int f(void){return 0;}' >build/wasm_probe.c; then echo "wasm: cannot write build/wasm_probe.c" >&2; return 1; fi
    if ! "$c" --target=wasm32 -nostdlib -c -o build/wasm_probe.o build/wasm_probe.c >/dev/null 2>&1; then
        rm -f build/wasm_probe.c build/wasm_probe.o
        echo "wasm: skipped ($c has no wasm32 target)"
        return 2
    fi
    rm -f build/wasm_probe.c build/wasm_probe.o
    for f in $(grep -oE '\batls_[a-z0-9_]+\(' include/acuens_tls.h | tr -d '(' | sort -u); do exports+=("-Wl,--export=$f"); done
    if ! "$c" --target=wasm32 -nostdlib -mbulk-memory "${WARN[@]}" -fno-unroll-loops -fno-inline-functions -fvisibility=hidden \
        -Wl,--no-entry -Wl,-z,stack-size=262144 -Wl,--gc-sections -Wl,--strip-all "${exports[@]}" -o build/acuens_tls.wasm "${LIB_SRC[@]}"; then
        rm -f build/acuens_tls.wasm
        echo "wasm: the wasm32 build failed" >&2
        return 1
    fi
    if [ ! -s build/acuens_tls.wasm ]; then echo "wasm: no build/acuens_tls.wasm" >&2; return 1; fi
    echo "wasm: build/acuens_tls.wasm $(wc -c <build/acuens_tls.wasm | tr -d ' ') bytes, ${#exports[@]} exports"
}

# ARM64: the sources compile for Windows on ARM (Clang, -Werror), the same C as everywhere. Without
# an aarch64 sysroot the MinGW CRT headers next to clang serve: they are the same for both CPUs.
arm64_check() {
    local c d inc="" sys=()
    for c in clang "${CC:-}"; do
        [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && is_clang "$c" || continue
        if ! echo '#include <stdlib.h>' | "$c" --target=aarch64-w64-mingw32 -x c -fsyntax-only - >/dev/null 2>&1; then
            d=$(dirname "$(command -v "$c")")
            for inc in "$d/../aarch64-w64-mingw32/include" "$d/../include" "$d/../x86_64-w64-mingw32/include"; do
                [ -f "$inc/stdlib.h" ] && break
            done
            [ -f "$inc/stdlib.h" ] || { echo "audit arm64: skipped (no MinGW headers for clang)"; return 0; }
            if command -v cygpath >/dev/null 2>&1; then inc=$(cygpath -m "$inc"); fi
            sys=(-isystem "$inc")
        fi
        "$c" --target=aarch64-w64-mingw32 ${sys[@]+"${sys[@]}"} "${WARN[@]}" -fsyntax-only "${LIB_SRC[@]}" src/atls_cli.c test/embed_test.c
        "$c" --target=aarch64-w64-mingw32 ${sys[@]+"${sys[@]}"} "${WARN[@]}" -fsyntax-only test/test_tls.c test/tls_peer.c
        echo "audit arm64: ${#LIB_SRC[@]} library sources, the CLI and the tests compile for aarch64-w64-mingw32 with -Werror"
        return 0
    done
    echo "audit arm64: skipped (no clang)"
}

audit() {
    local py cc rc
    py=$(find_python) || die "audit: needs Python 3.8+"
    cc=$(compiler)
    case ${1:-all} in
        binaries)
            [ -x "$CLI" ] || build_cli
            [ -f "$LIB" ] || build_lib
            "$py" -I test/audit.py --binaries build --os "$OS" --cli-max "$(cli_max "$cc")" --glibc-max "$GLIBC_MAX" ;;
        source) "$py" -I test/audit.py --source . ;;
        workflows) "$py" -I test/audit.py --workflows .github/workflows ;;
        privacy)
            if [ "${AUDIT_IDENTITY:-1}" = 0 ]; then "$py" -I test/audit.py --privacy . --any-author
            else "$py" -I test/audit.py --privacy .; fi ;;
        arm64) arm64_check ;;
        wasm)
            rc=0
            build_wasm || rc=$?
            if [ "$rc" = 1 ]; then echo "audit wasm: FAIL (the wasm32 module was not built)" >&2; return 1; fi
            if [ "$rc" = 2 ]; then
                if [ "${REQUIRE_WASM:-0}" = 1 ]; then echo "audit wasm: FAIL (REQUIRE_WASM=1 and no clang with a wasm32 target)" >&2; return 1; fi
                return 0
            fi
            "$py" -I test/audit.py --wasm build/acuens_tls.wasm --wasm-max "$MAX_WASM"
            # the module in a real engine: no import, atls_alloc, entropy through atls_rng_seed, the self-test
            if command -v "${NODE:-node}" >/dev/null 2>&1; then "${NODE:-node}" test/wasm_host.mjs build/acuens_tls.wasm
            else echo "wasm_host: skipped (no node: set NODE)"; fi ;;
        all)
            audit binaries
            "$py" -I test/audit.py --source . --workflows .github/workflows
            audit privacy
            if [ "$OS" = windows ]; then arm64_check; fi
            audit wasm
            echo "audit: all gates PASS" ;;
        *) die "audit: unknown part $1 (binaries, source, workflows, privacy, arm64, wasm, all)" ;;
    esac
}

case ${1:-all} in
    build) build ;;
    test) run_tests ;;
    bench) [ -x "$CLI" ] || build_cli; "$CLI" --bench ;;
    wasm) build_wasm ;;
    audit) audit "${2:-all}" ;;
    all) build; run_tests; "$CLI" --bench; audit all ;;
    *) die "unknown command $1 (build, test, bench, wasm, audit)" ;;
esac
