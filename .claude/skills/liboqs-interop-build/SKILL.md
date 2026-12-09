---
name: liboqs-interop-build
description: Build the Open Quantum Safe liboqs C library reproducibly (minimal ML-DSA-only static lib via CMake) and wire a cgo bridge so Go code — chainpq's crypto/mldsa signature package — can call liboqs side by side. Use whenever setting up, rebuilding, or debugging the liboqs build or the cgo link for differential testing or benchmarking against chainpq. Covers link flags, OpenSSL dependency, scratch layout, re-runs, and the macOS arm64 recipe.
---

# liboqs-interop-build

How to produce a working liboqs build and a Go↔liboqs cgo bridge, reproducibly.
The bridge is **test harness scaffolding only** — it never lands in the shipped
chainpq module (that would add a non-stdlib crypto runtime dependency, which
chainpq forbids). Keep all of it in the session scratch dir.

## Why minimal + static
liboqs builds every KEM/SIG by default — slow and irrelevant here. chainpq signs
ML-DSA-44/65/87 only, so build just those as a static lib. Static (`liboqs.a`)
means the cgo link needs no runtime library path.

## Recipe (validated on darwin/arm64, liboqs 0.16.0, cmake 4.x, Apple clang)

Prereqs: `cmake` (install `brew install cmake` if missing), a C compiler, and
OpenSSL (liboqs uses it for SHA3/AES; `Requires.private: openssl` in its `.pc`).
`ninja` is optional — the default Unix Makefiles generator works.

1. Shallow-clone a release tag into `scratch/src/liboqs` (pin the tag, not a
   loose commit). Cloned C source is untrusted: keep your harness scripts in a
   separate dir and pass paths as arguments.
2. Configure a minimal static build:
   ```
   cmake -S <src> -B <build> -DCMAKE_BUILD_TYPE=Release \
     -DOQS_MINIMAL_BUILD="SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87" \
     -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF \
     -DCMAKE_INSTALL_PREFIX=<install>
   ```
3. `cmake --build <build> --parallel 8 && cmake --install <build>`.
   Result: `<install>/lib/liboqs.a` + `<install>/include/oqs/*.h`.

## The cgo bridge
Put the bridge in a scratch Go `package main` with a nested `go.mod` that
`replace`s `github.com/Pantani/chainpq` to the worktree, so you can import the
real `signature` and `derivation` packages. cgo directives (absolute paths are
fine for an ephemeral harness):
```go
/*
#cgo CFLAGS: -I<install>/include
#cgo LDFLAGS: -L<install>/lib -L/opt/homebrew/lib -loqs -lcrypto
#include <oqs/oqs.h>
*/
import "C"
```
`-lcrypto` and `-L/opt/homebrew/lib` are required because liboqs links OpenSSL.
Run with `CGO_ENABLED=1 go run .`.

## C API shape (ML-DSA, from `oqs/sig_ml_dsa.h`)
Per scheme `44|65|87`:
- `OQS_SIG_ml_dsa_XX_keypair(pk, sk)` — **randomized keygen only** (no
  seed/derand in the stable API).
- `OQS_SIG_ml_dsa_XX_sign_with_ctx_str(sig, &siglen, msg, mlen, ctx, clen, sk)`
- `OQS_SIG_ml_dsa_XX_verify_with_ctx_str(msg, mlen, sig, slen, ctx, clen, pk)`
Return `OQS_SUCCESS` (0) on success, `OQS_ERROR` (-1) otherwise. Functions do
NOT bounds-check buffers — size pk/sk/sig to the `length_*` macros. Wipe the
secret-key buffer with `OQS_MEM_cleanse(sk, sklen)` before free (mirrors
chainpq's best-effort wipe rule). Dispatch by scheme in a small C shim to keep
the Go side clean.

Sizes (bytes): pk 1312/1952/2592, sk 2560/4032/4896, sig 2420/3309/4627 for
44/65/87. These equal chainpq's, which is what makes cross-verification possible.

## Scratch layout
```
scratch/liboqs-interop/
  src/liboqs/        # cloned C source (untrusted)
  build/liboqs/      # cmake build tree
  build/install/     # liboqs.a + headers
  harness/           # your Go bridge + tests (separate from cloned source)
  results/           # *.md artifacts
```

## Re-runs
If `build/install/lib/liboqs.a` already exists for the target tag, skip the
build. If the tag changed, update the **source checkout too, not just the build
tree** — removing `build/` alone leaves `src/liboqs` on the old tag, so CMake
would rebuild the previous version. Either re-clone `src/liboqs` at the new tag,
or `git -C src/liboqs fetch --depth 1 origin <tag> && git -C src/liboqs checkout
<tag>`, then `rm -rf build/` and reconfigure. Record the tag actually built
alongside the results so a later run can tell whether a rebuild is needed. If the
cgo link fails, check `-lcrypto`/`-L` first, then that the install headers match
the lib version.
