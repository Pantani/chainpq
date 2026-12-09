//go:build liboqs

package liboqs

// The cgo preamble deliberately hardcodes no include/library paths: supply them
// through CGO_CFLAGS / CGO_LDFLAGS (see doc.go) so the same source builds on any
// machine and in CI. liboqs links OpenSSL, so the link line needs -lcrypto in
// addition to -loqs.

/*
#include <oqs/oqs.h>
#include <stdlib.h>

// xq_verify dispatches the FIPS 204 external (context) verify to the right
// ML-DSA parameter set. Returns OQS_SUCCESS (0) on a valid signature.
static OQS_STATUS xq_verify(int s,
        const uint8_t *msg, size_t mlen,
        const uint8_t *sig, size_t slen,
        const uint8_t *ctx, size_t clen,
        const uint8_t *pk) {
    switch (s) {
    case 44: return OQS_SIG_ml_dsa_44_verify_with_ctx_str(msg, mlen, sig, slen, ctx, clen, pk);
    case 65: return OQS_SIG_ml_dsa_65_verify_with_ctx_str(msg, mlen, sig, slen, ctx, clen, pk);
    case 87: return OQS_SIG_ml_dsa_87_verify_with_ctx_str(msg, mlen, sig, slen, ctx, clen, pk);
    }
    return OQS_ERROR;
}

static OQS_STATUS xq_keypair(int s, uint8_t *pk, uint8_t *sk) {
    switch (s) {
    case 44: return OQS_SIG_ml_dsa_44_keypair(pk, sk);
    case 65: return OQS_SIG_ml_dsa_65_keypair(pk, sk);
    case 87: return OQS_SIG_ml_dsa_87_keypair(pk, sk);
    }
    return OQS_ERROR;
}

static OQS_STATUS xq_sign(int s, uint8_t *sig, size_t *siglen,
        const uint8_t *msg, size_t mlen, const uint8_t *ctx, size_t clen,
        const uint8_t *sk) {
    switch (s) {
    case 44: return OQS_SIG_ml_dsa_44_sign_with_ctx_str(sig, siglen, msg, mlen, ctx, clen, sk);
    case 65: return OQS_SIG_ml_dsa_65_sign_with_ctx_str(sig, siglen, msg, mlen, ctx, clen, sk);
    case 87: return OQS_SIG_ml_dsa_87_sign_with_ctx_str(sig, siglen, msg, mlen, ctx, clen, sk);
    }
    return OQS_ERROR;
}

static const char *xq_version(void) { return OQS_VERSION_TEXT; }
*/
import "C"

import "unsafe"

// FIPS 204 encoded lengths liboqs uses, keyed by the short scheme id (44/65/87).
var oqsPKLen = map[int]int{44: 1312, 65: 1952, 87: 2592}
var oqsSKLen = map[int]int{44: 2560, 65: 4032, 87: 4896}
var oqsSigLen = map[int]int{44: 2420, 65: 3309, 87: 4627}

// PKLen, SKLen, and SigLen report liboqs' encoded sizes for a short scheme id.
func PKLen(scheme int) int  { return oqsPKLen[scheme] }
func SKLen(scheme int) int  { return oqsSKLen[scheme] }
func SigLen(scheme int) int { return oqsSigLen[scheme] }

// cptr returns a *C.uint8_t for a Go slice, or a pointer to a 1-byte scratch for
// an empty slice (an empty context is valid and common).
func cptr(b []byte, scratch *byte) *C.uint8_t {
	if len(b) == 0 {
		return (*C.uint8_t)(unsafe.Pointer(scratch))
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0]))
}

// Version reports the liboqs version string linked into this test binary.
func Version() string { return C.GoString(C.xq_version()) }

// Verify verifies sig over msg (with context ctx) under pk using liboqs.
//
// liboqs' verify takes a public-key pointer with NO length argument: it reads
// exactly length_public_key bytes. So a short pk would be an out-of-bounds read,
// and a pk with an extra byte could verify in liboqs while chainpq rejects it on
// length. We therefore validate the pk length here and treat a mismatch as a
// bridge-side rejection (return false) — distinct from a liboqs verdict on a
// correctly sized key. (sig carries its own length argument, so liboqs bounds it.)
func Verify(scheme int, pk, msg, sig, ctx []byte) bool {
	want, ok := oqsPKLen[scheme]
	if !ok || len(pk) != want {
		return false
	}
	var sc byte
	rc := C.xq_verify(C.int(scheme),
		cptr(msg, &sc), C.size_t(len(msg)),
		cptr(sig, &sc), C.size_t(len(sig)),
		cptr(ctx, &sc), C.size_t(len(ctx)),
		cptr(pk, &sc))
	return rc == C.OQS_SUCCESS
}

// KeypairSign makes a fresh (randomized) liboqs keypair and signs msg under
// ctx, returning the public key and signature; ok is false on liboqs error. The
// secret key is wiped (OQS_MEM_cleanse) before return, mirroring chainpq's
// best-effort wipe rule.
func KeypairSign(scheme int, msg, ctx []byte) (pk, sig []byte, ok bool) {
	pk = make([]byte, oqsPKLen[scheme])
	sk := make([]byte, oqsSKLen[scheme])
	sig = make([]byte, oqsSigLen[scheme])
	defer C.OQS_MEM_cleanse(unsafe.Pointer(&sk[0]), C.size_t(len(sk)))

	if C.xq_keypair(C.int(scheme), (*C.uint8_t)(unsafe.Pointer(&pk[0])),
		(*C.uint8_t)(unsafe.Pointer(&sk[0]))) != C.OQS_SUCCESS {
		return nil, nil, false
	}
	var sc byte
	var siglen C.size_t
	if C.xq_sign(C.int(scheme),
		(*C.uint8_t)(unsafe.Pointer(&sig[0])), &siglen,
		cptr(msg, &sc), C.size_t(len(msg)),
		cptr(ctx, &sc), C.size_t(len(ctx)),
		(*C.uint8_t)(unsafe.Pointer(&sk[0]))) != C.OQS_SUCCESS {
		return nil, nil, false
	}
	return pk, sig[:int(siglen)], true
}

// Keypair and Sign expose the two operations separately for benchmarking.
func Keypair(scheme int, pk, sk []byte) bool {
	return C.xq_keypair(C.int(scheme), (*C.uint8_t)(unsafe.Pointer(&pk[0])),
		(*C.uint8_t)(unsafe.Pointer(&sk[0]))) == C.OQS_SUCCESS
}

func Sign(scheme int, sig, msg, ctx, sk []byte) int {
	var sc byte
	var siglen C.size_t
	rc := C.xq_sign(C.int(scheme),
		(*C.uint8_t)(unsafe.Pointer(&sig[0])), &siglen,
		cptr(msg, &sc), C.size_t(len(msg)),
		cptr(ctx, &sc), C.size_t(len(ctx)),
		(*C.uint8_t)(unsafe.Pointer(&sk[0])))
	if rc != C.OQS_SUCCESS {
		return 0
	}
	return int(siglen)
}
