// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
)

// Signature payload format versions defined in the Biscuit specification
// (SPECIFICATIONS.md, "Signed payload generation").
const (
	// signatureVersionV0 is the legacy block signature payload format
	// (deprecated in the specification, kept for Ed25519-only v3.0-v3.2 tokens
	// so existing tokens keep producing identical bytes).
	signatureVersionV0 uint32 = 0

	// signatureVersionV1 is the tagged block signature payload format that
	// binds every block after the authority block to the previous block's
	// signature. Required for non-Ed25519 keys, third-party blocks, and
	// Datalog v3.3 blocks.
	signatureVersionV1 uint32 = 1

	// p256CompressedPublicKeySize is the SEC 1 v2.0 §2.3.3 compressed point
	// encoding length for secp256r1 (1 prefix byte 0x02/0x03 + 32-byte X).
	p256CompressedPublicKeySize = 33

	// p256PrivateKeySize is the SEC 1 v2.0 §2.3.6 raw big-endian scalar length
	// for secp256r1 stored in pb.Proof.NextSecret.
	p256PrivateKeySize = 32
)

// Signature payload v1 domain separation tags from SPECIFICATIONS.md
// ("Signed payload generation -> Version 1") and biscuit-rust's
// src/crypto/mod.rs.
var (
	sigTagBlock       = []byte("\x00BLOCK\x00")
	sigTagExternal    = []byte("\x00EXTERNAL\x00")
	sigTagVersion     = []byte("\x00VERSION\x00")
	sigTagPayload     = []byte("\x00PAYLOAD\x00")
	sigTagAlgorithm   = []byte("\x00ALGORITHM\x00")
	sigTagNextKey     = []byte("\x00NEXTKEY\x00")
	sigTagPrevSig     = []byte("\x00PREVSIG\x00")
	sigTagExternalSig = []byte("\x00EXTERNALSIG\x00")
)

// publicKeyInfo validates key and returns its Biscuit protobuf algorithm and
// spec-encoded public key bytes:
//   - Ed25519: 32-byte compressed Edwards Y (RFC 8032 §5.1.2). A plain []byte
//     is treated as an Ed25519 key for v2 backwards compatibility.
//   - ECDSA secp256r1: 33-byte compressed SEC 1 point (SEC 1 v2.0 §2.3.3,
//     prefix 0x02 or 0x03).
func publicKeyInfo(key crypto.PublicKey) (pb.PublicKey_Algorithm, []byte, error) {
	switch k := key.(type) {
	case []byte:
		return publicKeyInfo(ed25519.PublicKey(k))
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return 0, nil, ErrInvalidKeySize
		}
		return pb.PublicKey_Ed25519, slices.Clone(k), nil
	case *ecdsa.PublicKey:
		if k == nil || k.Curve != elliptic.P256() {
			return 0, nil, ErrUnsupportedAlgorithm
		}
		if k.X == nil || k.Y == nil {
			return 0, nil, ErrInvalidKeySize
		}
		// (*ecdsa.PublicKey).Bytes validates that the point is on P-256 and
		// not at infinity, returning the 65-byte uncompressed SEC 1 form
		// (0x04 || X[32] || Y[32]).
		uncompressed, err := k.Bytes()
		if err != nil {
			return 0, nil, ErrInvalidKeySize
		}
		compressed := make([]byte, p256CompressedPublicKeySize)
		compressed[0] = 0x02 | (uncompressed[64] & 1)
		copy(compressed[1:], uncompressed[1:33])
		return pb.PublicKey_SECP256R1, compressed, nil
	default:
		return 0, nil, fmt.Errorf("%w: %T", ErrUnsupportedAlgorithm, key)
	}
}

// validateSigner verifies that signer can sign Biscuit block payloads with a
// supported algorithm (Ed25519 or ECDSA over P-256) and returns its algorithm.
//
// In addition to concrete ed25519.PrivateKey and *ecdsa.PrivateKey values, any
// stdlib crypto.Signer (or crypto.MessageSigner, e.g. backed by KMS or an HSM)
// whose Public() key is a valid Ed25519 or P-256 public key is accepted.
func validateSigner(signer crypto.Signer) (pb.PublicKey_Algorithm, error) {
	if signer == nil {
		return 0, fmt.Errorf("%w: <nil>", ErrUnsupportedAlgorithm)
	}
	switch k := signer.(type) {
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return 0, ErrInvalidKeySize
		}
		return pb.PublicKey_Ed25519, nil
	case *ecdsa.PrivateKey:
		if k == nil || k.Curve != elliptic.P256() {
			return 0, ErrUnsupportedAlgorithm
		}
		if k.D == nil || k.X == nil || k.Y == nil {
			return 0, ErrInvalidKeySize
		}
		priv, err := k.ECDH()
		if err != nil {
			return 0, ErrInvalidKeySize
		}
		pub, err := k.PublicKey.ECDH()
		if err != nil {
			return 0, ErrInvalidKeySize
		}
		if !bytes.Equal(priv.PublicKey().Bytes(), pub.Bytes()) {
			return 0, ErrInvalidKeySize
		}
		return pb.PublicKey_SECP256R1, nil
	default:
		alg, _, err := publicKeyInfo(signer.Public())
		if err != nil {
			return 0, err
		}
		return alg, nil
	}
}

// signPayload signs payload with signer using the Biscuit specification's
// signature format for signer's key algorithm:
//   - Ed25519: pure Ed25519 signature (64-byte R || S, RFC 8032 §5.1.6).
//   - ECDSA secp256r1: ASN.1 DER (r, s) over SHA-256 (SEC 1 v2.0 §C.5).
//
// Signing delegates to stdlib crypto.SignMessage so both concrete stdlib keys
// and opaque crypto.Signer / crypto.MessageSigner implementations are supported.
func signPayload(signer crypto.Signer, rng io.Reader, payload []byte) ([]byte, error) {
	alg, err := validateSigner(signer)
	if err != nil {
		return nil, err
	}
	if rng == nil {
		rng = rand.Reader
	}
	switch alg {
	case pb.PublicKey_Ed25519:
		return crypto.SignMessage(signer, rng, payload, crypto.Hash(0))
	case pb.PublicKey_SECP256R1:
		return crypto.SignMessage(signer, rng, payload, crypto.SHA256)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

// verifyPayload checks signature over payload against pub using the Biscuit
// specification's verification rules:
//   - Ed25519: strict verification rejecting small-order public keys and
//     small-order signature points R (matching biscuit-rust / ed25519-dalek).
//   - ECDSA secp256r1: ASN.1 DER verification over SHA-256.
func verifyPayload(pub crypto.PublicKey, payload, signature []byte) error {
	switch k := pub.(type) {
	case []byte:
		return verifyPayload(ed25519.PublicKey(k), payload, signature)
	case ed25519.PublicKey:
		if len(k) != ed25519.PublicKeySize {
			return ErrInvalidKeySize
		}
		if !verifyEd25519(k, payload, signature) {
			return ErrInvalidSignature
		}
		return nil
	case *ecdsa.PublicKey:
		if _, _, err := publicKeyInfo(k); err != nil {
			return err
		}
		digest := sha256.Sum256(payload)
		if !ecdsa.VerifyASN1(k, digest[:], signature) {
			return ErrInvalidSignature
		}
		return nil
	default:
		return fmt.Errorf("%w: %T", ErrUnsupportedAlgorithm, pub)
	}
}

// parsePublicKey decodes a public key from pb.PublicKey according to the
// Biscuit specification:
//   - Ed25519: 32-byte compressed Edwards Y.
//   - ECDSA secp256r1: 33-byte compressed SEC 1 point (prefixes 0x02 or 0x03).
//     Uncompressed points (0x04) and off-curve points are rejected.
func parsePublicKey(alg pb.PublicKey_Algorithm, raw []byte) (crypto.PublicKey, error) {
	switch alg {
	case pb.PublicKey_Ed25519:
		if len(raw) != ed25519.PublicKeySize {
			return nil, ErrInvalidKeySize
		}
		return ed25519.PublicKey(slices.Clone(raw)), nil
	case pb.PublicKey_SECP256R1:
		if len(raw) != p256CompressedPublicKeySize || (raw[0] != 0x02 && raw[0] != 0x03) {
			return nil, ErrInvalidKeySize
		}
		x, y := elliptic.UnmarshalCompressed(elliptic.P256(), raw)
		if x == nil {
			return nil, ErrInvalidKeySize
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

// parsePrivateKey decodes an ephemeral next-block private key from
// pb.Proof.NextSecret according to the Biscuit specification:
//   - Ed25519: 32-byte seed (RFC 8032 §5.1.5).
//   - ECDSA secp256r1: 32-byte big-endian scalar in [1, n-1] (SEC 1 v2.0 §2.3.6),
//     validated via stdlib ecdsa.ParseRawPrivateKey.
func parsePrivateKey(alg pb.PublicKey_Algorithm, raw []byte) (crypto.Signer, error) {
	switch alg {
	case pb.PublicKey_Ed25519:
		if len(raw) != ed25519.SeedSize {
			return nil, ErrInvalidKeySize
		}
		return ed25519.NewKeyFromSeed(raw), nil
	case pb.PublicKey_SECP256R1:
		key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), raw)
		if err != nil {
			return nil, ErrInvalidKeySize
		}
		return key, nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

// encodePrivateKey returns the Biscuit pb.Proof.NextSecret byte encoding for
// an ephemeral next-block private key:
//   - Ed25519: 32-byte seed.
//   - ECDSA secp256r1: 32-byte big-endian scalar via (*ecdsa.PrivateKey).Bytes.
func encodePrivateKey(signer crypto.Signer) ([]byte, error) {
	switch k := signer.(type) {
	case ed25519.PrivateKey:
		if len(k) != ed25519.PrivateKeySize {
			return nil, ErrInvalidKeySize
		}
		return k.Seed(), nil
	case *ecdsa.PrivateKey:
		if k == nil || k.Curve != elliptic.P256() {
			return nil, ErrUnsupportedAlgorithm
		}
		raw, err := k.Bytes()
		if err != nil {
			return nil, ErrInvalidKeySize
		}
		return raw, nil
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedAlgorithm, signer)
	}
}

// generateNextKey creates a fresh ephemeral next-block key pair for alg.
func generateNextKey(alg pb.PublicKey_Algorithm, rng io.Reader) (crypto.Signer, error) {
	if rng == nil {
		rng = rand.Reader
	}
	switch alg {
	case pb.PublicKey_Ed25519:
		_, key, err := ed25519.GenerateKey(rng)
		if err != nil {
			return nil, err
		}
		return key, nil
	case pb.PublicKey_SECP256R1:
		key, err := ecdsa.GenerateKey(elliptic.P256(), rng)
		if err != nil {
			return nil, err
		}
		return key, nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlgorithm, alg)
	}
}

// signatureVersion chooses the signature payload format for a newly signed
// block, matching biscuit-rust's block_signature_version:
//   - Version 1 is required when either the signing key or next key is not
//     Ed25519, when the block carries an external signature, when the block's
//     Datalog version is v3.3 (schema version 6) or higher, or when any
//     previous block in the token used version 1.
//   - Otherwise version 0 is used so Ed25519-only v3.0-v3.2 tokens keep
//     producing identical bytes.
func signatureVersion(signerAlg, nextAlg pb.PublicKey_Algorithm, blockVersion uint32, hasExternalSig bool, previous ...*pb.SignedBlock) uint32 {
	if signerAlg != pb.PublicKey_Ed25519 || nextAlg != pb.PublicKey_Ed25519 || hasExternalSig || blockVersion >= 6 {
		return signatureVersionV1
	}
	for _, sb := range previous {
		if sb.GetVersion() >= signatureVersionV1 {
			return signatureVersionV1
		}
	}
	return signatureVersionV0
}

// blockSignaturePayload builds the bytes signed for a block according to
// block.GetVersion() (SPECIFICATIONS.md, "Signed payload generation", and
// biscuit-rust's generate_*_block_signature_payload_v{0,1}). prev must be nil
// for the authority block and the immediately preceding signed block for every
// subsequent block.
//
// Version 0 (legacy):
//
//	block.Block || [externalSignature.Signature] || le32(nextKey.Algorithm) || nextKey.Key
//
// Version 1 (tagged, previous-signature bound):
//
//	"\0BLOCK\0" || "\0VERSION\0" || le32(1) ||
//	"\0PAYLOAD\0" || block.Block ||
//	"\0ALGORITHM\0" || le32(nextKey.Algorithm) ||
//	"\0NEXTKEY\0" || nextKey.Key ||
//	["\0PREVSIG\0" || prev.Signature] ||           (non-authority blocks only)
//	["\0EXTERNALSIG\0" || externalSignature.Signature]
func blockSignaturePayload(block, prev *pb.SignedBlock) ([]byte, error) {
	var alg [4]byte
	binary.LittleEndian.PutUint32(alg[:], uint32(block.GetNextKey().GetAlgorithm().Number()))
	nextKey := block.GetNextKey().GetKey()
	extSig := block.GetExternalSignature().GetSignature()

	switch block.GetVersion() {
	case signatureVersionV0:
		out := make([]byte, 0, len(block.Block)+len(extSig)+len(alg)+len(nextKey))
		out = append(out, block.Block...)
		if block.GetExternalSignature() != nil {
			out = append(out, extSig...)
		}
		out = append(out, alg[:]...)
		out = append(out, nextKey...)
		return out, nil
	case signatureVersionV1:
		var ver [4]byte
		binary.LittleEndian.PutUint32(ver[:], signatureVersionV1)
		n := len(sigTagBlock) + len(sigTagVersion) + len(ver) +
			len(sigTagPayload) + len(block.Block) +
			len(sigTagAlgorithm) + len(alg) +
			len(sigTagNextKey) + len(nextKey)
		if prev != nil {
			n += len(sigTagPrevSig) + len(prev.GetSignature())
		}
		if block.GetExternalSignature() != nil {
			n += len(sigTagExternalSig) + len(extSig)
		}
		out := make([]byte, 0, n)
		out = append(out, sigTagBlock...)
		out = append(out, sigTagVersion...)
		out = append(out, ver[:]...)
		out = append(out, sigTagPayload...)
		out = append(out, block.Block...)
		out = append(out, sigTagAlgorithm...)
		out = append(out, alg[:]...)
		out = append(out, sigTagNextKey...)
		out = append(out, nextKey...)
		if prev != nil {
			out = append(out, sigTagPrevSig...)
			out = append(out, prev.GetSignature()...)
		}
		if block.GetExternalSignature() != nil {
			out = append(out, sigTagExternalSig...)
			out = append(out, extSig...)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("biscuit: unsupported signature payload version %d", block.GetVersion())
	}
}

// externalSignaturePayload builds the bytes signed by a third party for a
// third-party block (SPECIFICATIONS.md, "external signature payload v1", and
// biscuit-rust's generate_external_signature_payload_v1):
//
//	"\0EXTERNAL\0" || "\0VERSION\0" || le32(version) ||
//	"\0PAYLOAD\0" || payload ||
//	"\0PREVSIG\0" || previousSignature
func externalSignaturePayload(payload, previousSignature []byte, version uint32) []byte {
	var ver [4]byte
	binary.LittleEndian.PutUint32(ver[:], version)
	n := len(sigTagExternal) + len(sigTagVersion) + len(ver) +
		len(sigTagPayload) + len(payload) +
		len(sigTagPrevSig) + len(previousSignature)
	out := make([]byte, 0, n)
	out = append(out, sigTagExternal...)
	out = append(out, sigTagVersion...)
	out = append(out, ver[:]...)
	out = append(out, sigTagPayload...)
	out = append(out, payload...)
	out = append(out, sigTagPrevSig...)
	out = append(out, previousSignature...)
	return out
}

// verifyExternalSignature checks a third-party block's external signature
// against previousSignature (the signature of the preceding block).
// Third-party blocks require signature payload version 1 (SPECIFICATIONS.md).
func verifyExternalSignature(block *pb.SignedBlock, previousSignature []byte) error {
	if block.GetVersion() != signatureVersionV1 {
		return fmt.Errorf("biscuit: third-party blocks require block signature version 1, got %d", block.GetVersion())
	}
	ext := block.GetExternalSignature()
	if ext == nil {
		return nil
	}
	pub, err := parsePublicKey(ext.GetPublicKey().GetAlgorithm(), ext.GetPublicKey().GetKey())
	if err != nil {
		return err
	}
	if ext.GetPublicKey().GetAlgorithm() == pb.PublicKey_Ed25519 && len(ext.GetSignature()) != ed25519.SignatureSize {
		return ErrInvalidSignatureSize
	}
	payload := externalSignaturePayload(block.GetBlock(), previousSignature, signatureVersionV1)
	if err := verifyPayload(pub, payload, ext.GetSignature()); err != nil {
		return fmt.Errorf("biscuit: invalid external signature: %w", err)
	}
	return nil
}

// sealSignaturePayload builds the bytes signed for pb.Proof.FinalSignature
// when sealing a token (matching biscuit-rust's generate_seal_signature_payload_v0):
//
//	last.Block || le32(last.NextKey.Algorithm) || last.NextKey.Key || last.Signature
func sealSignaturePayload(last *pb.SignedBlock) []byte {
	var alg [4]byte
	binary.LittleEndian.PutUint32(alg[:], uint32(last.GetNextKey().GetAlgorithm().Number()))
	nextKey := last.GetNextKey().GetKey()
	sig := last.GetSignature()
	out := make([]byte, 0, len(last.Block)+len(alg)+len(nextKey)+len(sig))
	out = append(out, last.Block...)
	out = append(out, alg[:]...)
	out = append(out, nextKey...)
	out = append(out, sig...)
	return out
}

// verifyEd25519 rejects what crypto/ed25519 rejects and also a public key or a
// signature point R of small order, as biscuit-rust does (verify_strict of
// ed25519-dalek). A point of small order needs no secret: every message has
// a signature that verifies under a public key of small order.
func verifyEd25519(publicKey ed25519.PublicKey, payload, signature []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false
	}
	if ed25519SmallOrder(publicKey) || ed25519SmallOrder(signature[:32]) {
		return false
	}
	return ed25519.Verify(publicKey, payload, signature)
}

// ed25519SmallOrderY are the encodings of the y coordinate of the eight
// points of the curve whose order is 1, 2, 4 or 8, the last two being the
// encodings of 0 and 1 that are not reduced: crypto/ed25519 and
// ed25519-dalek both accept them.
var ed25519SmallOrderY = [...][32]byte{
	{},     // 0, order 4
	{0x01}, // 1, order 1
	{ // order 8
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	},
	{ // order 8
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
	},
	{ // p-1, order 2
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{ // p, which is 0
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{ // p+1, which is 1
		0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
}

// ed25519SmallOrder reports whether the 32 bytes encode a point of small
// order. The top bit is the sign of x and does not change the order.
func ed25519SmallOrder(point []byte) bool {
	if len(point) != 32 {
		return false
	}
	var y [32]byte
	copy(y[:], point)
	y[31] &= 0x7f
	for i := range ed25519SmallOrderY {
		if y == ed25519SmallOrderY[i] {
			return true
		}
	}
	return false
}

// isMissingPublicKey reports whether key represents an absent public key
// (untyped nil, empty Ed25519/byte slice, or typed nil *ecdsa.PublicKey).
func isMissingPublicKey(key crypto.PublicKey) bool {
	switch k := key.(type) {
	case nil:
		return true
	case []byte:
		return len(k) == 0
	case ed25519.PublicKey:
		return len(k) == 0
	case *ecdsa.PublicKey:
		return k == nil
	default:
		return false
	}
}

// checkSignedBlockFormat rejects a signed block that no key can make valid,
// before signature verification:
//   - a next key that cannot be decoded for its declared algorithm,
//   - an empty signature, or an Ed25519 signature of the wrong size for
//     signedBy (ECDSA signatures are ASN.1 DER and checked during
//     verification; authority block signature size is checked during
//     verification once the root key is known),
//   - an unknown signature payload version,
//   - an external signature on the authority block, or with an invalid key or
//     Ed25519 signature size.
func checkSignedBlockFormat(sb *pb.SignedBlock, signedBy *pb.PublicKey) error {
	if _, err := parsePublicKey(sb.GetNextKey().GetAlgorithm(), sb.GetNextKey().GetKey()); err != nil {
		return err
	}
	if len(sb.GetSignature()) == 0 {
		return ErrInvalidSignatureSize
	}
	if signedBy != nil && signedBy.GetAlgorithm() == pb.PublicKey_Ed25519 && len(sb.GetSignature()) != ed25519.SignatureSize {
		return ErrInvalidSignatureSize
	}
	switch sb.GetVersion() {
	case signatureVersionV0, signatureVersionV1:
	default:
		return fmt.Errorf("biscuit: unsupported signature payload version %d", sb.GetVersion())
	}
	if ext := sb.GetExternalSignature(); ext != nil {
		// SPECIFICATIONS.md: the authority block cannot carry an external
		// signature, and third-party blocks require signature payload v1.
		if signedBy == nil {
			return errors.New("biscuit: the authority block cannot carry an external signature")
		}
		if sb.GetVersion() != signatureVersionV1 {
			return fmt.Errorf("biscuit: third-party blocks require block signature version 1, got %d", sb.GetVersion())
		}
		if _, err := parsePublicKey(ext.GetPublicKey().GetAlgorithm(), ext.GetPublicKey().GetKey()); err != nil {
			return err
		}
		if len(ext.GetSignature()) == 0 {
			return ErrInvalidSignatureSize
		}
		if ext.GetPublicKey().GetAlgorithm() == pb.PublicKey_Ed25519 && len(ext.GetSignature()) != ed25519.SignatureSize {
			return ErrInvalidSignatureSize
		}
	}
	return nil
}

// checkProofFormat validates container.Proof against the algorithm of the last
// block's NextKey during Unmarshal, matching biscuit-rust's
// SerializedBiscuit::deserialize.
func checkProofFormat(proof *pb.Proof, lastNextKey *pb.PublicKey) error {
	alg := lastNextKey.GetAlgorithm()
	switch p := proof.GetContent().(type) {
	case *pb.Proof_NextSecret:
		if _, err := parsePrivateKey(alg, p.NextSecret); err != nil {
			return err
		}
		return nil
	case *pb.Proof_FinalSignature:
		if alg == pb.PublicKey_Ed25519 && len(p.FinalSignature) != ed25519.SignatureSize {
			return ErrInvalidSignatureSize
		}
		if len(p.FinalSignature) == 0 {
			return ErrInvalidSignatureSize
		}
		return nil
	default:
		return errors.New("biscuit: cannot find proof")
	}
}
