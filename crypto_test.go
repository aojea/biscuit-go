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
	"encoding/hex"
	"errors"
	"io"
	"math/big"
	"os"
	"slices"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

// opaqueSigner implements only crypto.Signer (not crypto.MessageSigner),
// mimicking a KMS or HSM client that receives a pre-hashed digest for ECDSA
// and the raw message for Ed25519.
type opaqueSigner struct {
	inner     crypto.Signer
	signCalls int
	lastOpts  crypto.SignerOpts
	signErr   error
}

func (s *opaqueSigner) Public() crypto.PublicKey {
	return s.inner.Public()
}

func (s *opaqueSigner) Sign(rng io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signCalls++
	s.lastOpts = opts
	if s.signErr != nil {
		return nil, s.signErr
	}
	return s.inner.Sign(rng, digest, opts)
}

// opaqueMessageSigner implements crypto.MessageSigner, receiving the unhashed
// payload directly from crypto.SignMessage.
type opaqueMessageSigner struct {
	inner            crypto.Signer
	signMessageCalls int
	lastOpts         crypto.SignerOpts
	signErr          error
}

func (s *opaqueMessageSigner) Public() crypto.PublicKey {
	return s.inner.Public()
}

func (s *opaqueMessageSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("unexpected Sign call on MessageSigner")
}

func (s *opaqueMessageSigner) SignMessage(rng io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signMessageCalls++
	s.lastOpts = opts
	if s.signErr != nil {
		return nil, s.signErr
	}
	if opts != nil && opts.HashFunc() != 0 {
		h := opts.HashFunc().New()
		h.Write(msg)
		return s.inner.Sign(rng, h.Sum(nil), opts)
	}
	return s.inner.Sign(rng, msg, opts)
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func mustGenerateP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey(P256): %v", err)
	}
	return key
}

func mustGenerateEd25519(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	return pub, priv
}

func TestSECP256R1Lifecycle(t *testing.T) {
	rootPriv := mustGenerateP256(t)
	rootPub := &rootPriv.PublicKey
	const rootKeyID uint32 = 7

	builder := NewBuilderWithSigner(rootPriv, WithRNG(rand.Reader), WithRootKeyID(rootKeyID))
	if err := builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "right", IDs: []Term{String("/a/file1"), String("read")}},
	}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	if err := builder.AddAuthorityFact(Fact{
		Predicate: Predicate{Name: "right", IDs: []Term{String("/a/file2"), String("read")}},
	}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}

	b1, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if got := b1.container.Authority.GetVersion(); got != signatureVersionV1 {
		t.Fatalf("authority signature version = %d, want %d", got, signatureVersionV1)
	}
	if got := b1.container.Authority.GetNextKey().GetAlgorithm(); got != pb.PublicKey_SECP256R1 {
		t.Fatalf("authority next key algorithm = %v, want SECP256R1", got)
	}
	if nk := b1.container.Authority.GetNextKey().GetKey(); len(nk) != p256CompressedPublicKeySize || (nk[0] != 0x02 && nk[0] != 0x03) {
		t.Fatalf("authority next key = %x (len %d), want 33-byte SEC 1 compressed point", nk, len(nk))
	}
	if secret := b1.container.Proof.GetNextSecret(); len(secret) != p256PrivateKeySize {
		t.Fatalf("authority next secret len = %d, want %d", len(secret), p256PrivateKeySize)
	}

	// Seal directly on an authority-only P-256 token (also exercises nil rng default).
	sealedAuth, err := b1.Seal(nil)
	if err != nil {
		t.Fatalf("Seal authority-only token: %v", err)
	}
	sealedAuthRaw, err := sealedAuth.Serialize()
	if err != nil {
		t.Fatalf("Serialize sealed authority token: %v", err)
	}
	sealedAuthDeser, err := Unmarshal(sealedAuthRaw)
	if err != nil {
		t.Fatalf("Unmarshal sealed authority token: %v", err)
	}
	if _, err := sealedAuthDeser.AuthorizerFrom(RootKey(rootPub)); err != nil {
		t.Fatalf("AuthorizerFrom sealed authority token: %v", err)
	}
	if _, err := sealedAuthDeser.Append(rand.Reader, sealedAuthDeser.CreateBlock().Build()); err == nil {
		t.Fatal("Append on sealed P-256 token succeeded, want error")
	}
	if _, err := sealedAuthDeser.Seal(rand.Reader); err == nil {
		t.Fatal("Seal on already-sealed P-256 token succeeded, want error")
	}

	// Round-trip, attenuate twice (including nil rng), then seal.
	b1Raw, err := b1.Serialize()
	if err != nil {
		t.Fatalf("Serialize b1: %v", err)
	}
	b1Deser, err := Unmarshal(b1Raw)
	if err != nil {
		t.Fatalf("Unmarshal b1: %v", err)
	}

	blk1 := b1Deser.CreateBlock()
	if err := blk1.AddCheck(Check{
		Queries: []Rule{{
			Head: Predicate{Name: "caveat1", IDs: []Term{Variable("0")}},
			Body: []Predicate{
				{Name: "resource", IDs: []Term{Variable("0")}},
				{Name: "operation", IDs: []Term{String("read")}},
				{Name: "right", IDs: []Term{Variable("0"), String("read")}},
			},
		}},
	}); err != nil {
		t.Fatalf("blk1.AddCheck: %v", err)
	}
	b2, err := b1Deser.Append(nil, blk1.Build())
	if err != nil {
		t.Fatalf("Append block 1: %v", err)
	}
	if b2.BlockCount() != 1 {
		t.Fatalf("BlockCount = %d, want 1", b2.BlockCount())
	}
	if got := b2.container.Blocks[0].GetVersion(); got != signatureVersionV1 {
		t.Fatalf("block 1 signature version = %d, want %d", got, signatureVersionV1)
	}

	blk2 := b2.CreateBlock()
	if err := blk2.AddCheck(Check{
		Queries: []Rule{{
			Head: Predicate{Name: "caveat2", IDs: []Term{String("/a/file1")}},
			Body: []Predicate{
				{Name: "resource", IDs: []Term{String("/a/file1")}},
			},
		}},
	}); err != nil {
		t.Fatalf("blk2.AddCheck: %v", err)
	}
	b3, err := b2.Append(rand.Reader, blk2.Build())
	if err != nil {
		t.Fatalf("Append block 2: %v", err)
	}
	if got := len(b3.RevocationIds()); got != 3 {
		t.Fatalf("len(RevocationIds) = %d, want 3", got)
	}

	b3Sealed, err := b3.Seal(rand.Reader)
	if err != nil {
		t.Fatalf("Seal b3: %v", err)
	}
	if b3Sealed.RootKeyID() == nil || *b3Sealed.RootKeyID() != rootKeyID {
		t.Fatalf("sealed RootKeyID = %v, want %d", b3Sealed.RootKeyID(), rootKeyID)
	}

	b3Raw, err := b3Sealed.Serialize()
	if err != nil {
		t.Fatalf("Serialize b3Sealed: %v", err)
	}
	b3Deser, err := Unmarshal(b3Raw)
	if err != nil {
		t.Fatalf("Unmarshal b3Sealed: %v", err)
	}

	provider := RootKeysByID(map[uint32]crypto.PublicKey{rootKeyID: rootPub}, nil)
	auth, err := b3Deser.AuthorizerFrom(provider)
	if err != nil {
		t.Fatalf("AuthorizerFrom(valid): %v", err)
	}
	auth.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("/a/file1")}}})
	auth.AddFact(Fact{Predicate: Predicate{Name: "operation", IDs: []Term{String("read")}}})
	auth.AddPolicy(DefaultAllowPolicy)
	if err := auth.Authorize(); err != nil {
		t.Fatalf("Authorize allowed request: %v", err)
	}

	authDenied, err := b3Deser.AuthorizerFrom(provider)
	if err != nil {
		t.Fatalf("AuthorizerFrom(denied): %v", err)
	}
	authDenied.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("/a/file2")}}})
	authDenied.AddFact(Fact{Predicate: Predicate{Name: "operation", IDs: []Term{String("read")}}})
	authDenied.AddPolicy(DefaultAllowPolicy)
	if err := authDenied.Authorize(); err == nil {
		t.Fatal("Authorize denied request succeeded, want error")
	}

	// Wrong P-256 key fails verification.
	otherP256 := mustGenerateP256(t)
	if _, err := b3Deser.AuthorizerFrom(RootKey(&otherP256.PublicKey)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("AuthorizerFrom(wrong P-256 key) = %v, want %v", err, ErrInvalidSignature)
	}
	// Wrong algorithm (Ed25519 key against P-256 ASN.1 DER signature) fails verification.
	otherEdPub, _ := mustGenerateEd25519(t)
	if _, err := b3Deser.AuthorizerFrom(RootKey(otherEdPub)); !errors.Is(err, ErrInvalidSignatureSize) {
		t.Fatalf("AuthorizerFrom(Ed25519 key on P-256 token) = %v, want %v", err, ErrInvalidSignatureSize)
	}
}

func TestOpaqueSigners(t *testing.T) {
	edPub, edPriv := mustGenerateEd25519(t)
	p256Priv := mustGenerateP256(t)
	p256Pub := &p256Priv.PublicKey

	edOpaque := &opaqueSigner{inner: edPriv}
	edMsgOpaque := &opaqueMessageSigner{inner: edPriv}
	p256Opaque := &opaqueSigner{inner: p256Priv}
	p256MsgOpaque := &opaqueMessageSigner{inner: p256Priv}

	cases := []struct {
		name        string
		signer      crypto.Signer
		verifyKey   crypto.PublicKey
		wantAlg     pb.PublicKey_Algorithm
		wantVersion uint32
		checkCalls  func(t *testing.T)
	}{
		{
			name:        "Ed25519 crypto.Signer",
			signer:      edOpaque,
			verifyKey:   edPub,
			wantAlg:     pb.PublicKey_Ed25519,
			wantVersion: signatureVersionV0,
			checkCalls: func(t *testing.T) {
				if edOpaque.signCalls != 1 || edOpaque.lastOpts != crypto.Hash(0) {
					t.Fatalf("Sign calls=%d opts=%v, want 1 and Hash(0)", edOpaque.signCalls, edOpaque.lastOpts)
				}
			},
		},
		{
			name:        "Ed25519 crypto.MessageSigner",
			signer:      edMsgOpaque,
			verifyKey:   edPub,
			wantAlg:     pb.PublicKey_Ed25519,
			wantVersion: signatureVersionV0,
			checkCalls: func(t *testing.T) {
				if edMsgOpaque.signMessageCalls != 1 || edMsgOpaque.lastOpts != crypto.Hash(0) {
					t.Fatalf("SignMessage calls=%d opts=%v, want 1 and Hash(0)", edMsgOpaque.signMessageCalls, edMsgOpaque.lastOpts)
				}
			},
		},
		{
			name:        "P-256 crypto.Signer",
			signer:      p256Opaque,
			verifyKey:   p256Pub,
			wantAlg:     pb.PublicKey_SECP256R1,
			wantVersion: signatureVersionV1,
			checkCalls: func(t *testing.T) {
				if p256Opaque.signCalls != 1 || p256Opaque.lastOpts != crypto.SHA256 {
					t.Fatalf("Sign calls=%d opts=%v, want 1 and SHA256", p256Opaque.signCalls, p256Opaque.lastOpts)
				}
			},
		},
		{
			name:        "P-256 crypto.MessageSigner",
			signer:      p256MsgOpaque,
			verifyKey:   p256Pub,
			wantAlg:     pb.PublicKey_SECP256R1,
			wantVersion: signatureVersionV1,
			checkCalls: func(t *testing.T) {
				if p256MsgOpaque.signMessageCalls != 1 || p256MsgOpaque.lastOpts != crypto.SHA256 {
					t.Fatalf("SignMessage calls=%d opts=%v, want 1 and SHA256", p256MsgOpaque.signMessageCalls, p256MsgOpaque.lastOpts)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := NewBuilderWithSigner(tc.signer)
			if err := b.AddAuthorityFact(Fact{Predicate: Predicate{Name: "user", IDs: []Term{String("alice")}}}); err != nil {
				t.Fatalf("AddAuthorityFact: %v", err)
			}
			tok, err := b.Build()
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			tc.checkCalls(t)

			if got := tok.container.Authority.GetVersion(); got != tc.wantVersion {
				t.Fatalf("authority version = %d, want %d", got, tc.wantVersion)
			}
			if tc.wantVersion == signatureVersionV0 && tok.container.Authority.Version != nil {
				t.Fatal("v0 authority block should omit Version field on wire")
			}
			if got := tok.container.Authority.GetNextKey().GetAlgorithm(); got != tc.wantAlg {
				t.Fatalf("nextKey alg = %v, want %v", got, tc.wantAlg)
			}

			appended, err := tok.Append(rand.Reader, tok.CreateBlock().Build())
			if err != nil {
				t.Fatalf("Append: %v", err)
			}
			sealed, err := appended.Seal(rand.Reader)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			raw, err := sealed.Serialize()
			if err != nil {
				t.Fatalf("Serialize: %v", err)
			}
			deser, err := Unmarshal(raw)
			if err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if _, err := deser.AuthorizerFrom(RootKey(tc.verifyKey)); err != nil {
				t.Fatalf("AuthorizerFrom: %v", err)
			}
		})
	}

	t.Run("signer error propagated", func(t *testing.T) {
		wantErr := errors.New("kms unavailable")
		_, err := NewBuilderWithSigner(&opaqueSigner{inner: p256Priv, signErr: wantErr}).Build()
		if !errors.Is(err, wantErr) {
			t.Fatalf("Build error = %v, want %v", err, wantErr)
		}
	})

	t.Run("unsupported opaque signer curve rejected", func(t *testing.T) {
		p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatalf("GenerateKey(P384): %v", err)
		}
		_, err = NewBuilderWithSigner(&opaqueSigner{inner: p384}).Build()
		if !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("Build(P-384 opaque) = %v, want %v", err, ErrUnsupportedAlgorithm)
		}
	})
}

func TestMixedAlgorithmChains(t *testing.T) {
	edPub, edPriv := mustGenerateEd25519(t)
	p256Priv := mustGenerateP256(t)
	p256Pub := &p256Priv.PublicKey

	marshalEmptyBlock := func(t *testing.T) []byte {
		t.Helper()
		pbBlock, err := tokenBlockToProtoBlock(&Block{
			symbols: defaultSymbolTable.Clone().SplitOff(defaultSymbolTable.Len()),
			version: blockVersion3_0,
		}, nil)
		if err != nil {
			t.Fatalf("tokenBlockToProtoBlock: %v", err)
		}
		raw, err := proto.Marshal(pbBlock)
		if err != nil {
			t.Fatalf("proto.Marshal: %v", err)
		}
		return raw
	}

	chains := []struct {
		name     string
		root     crypto.Signer
		rootPub  crypto.PublicKey
		nextAlgs []pb.PublicKey_Algorithm
		wantVers []uint32
	}{
		{
			name:     "Ed25519 -> P256 -> Ed25519 -> Ed25519",
			root:     edPriv,
			rootPub:  edPub,
			nextAlgs: []pb.PublicKey_Algorithm{pb.PublicKey_SECP256R1, pb.PublicKey_Ed25519, pb.PublicKey_Ed25519},
			wantVers: []uint32{1, 1, 1},
		},
		{
			name:     "P256 -> Ed25519 -> P256 -> Ed25519",
			root:     p256Priv,
			rootPub:  p256Pub,
			nextAlgs: []pb.PublicKey_Algorithm{pb.PublicKey_Ed25519, pb.PublicKey_SECP256R1, pb.PublicKey_Ed25519},
			wantVers: []uint32{1, 1, 1},
		},
		{
			name:     "Ed25519 -> Ed25519 -> P256 -> Ed25519 (v0 upgrades to v1)",
			root:     edPriv,
			rootPub:  edPub,
			nextAlgs: []pb.PublicKey_Algorithm{pb.PublicKey_Ed25519, pb.PublicKey_SECP256R1, pb.PublicKey_Ed25519},
			wantVers: []uint32{0, 1, 1},
		},
	}

	for _, tc := range chains {
		t.Run(tc.name, func(t *testing.T) {
			emptyBytes := marshalEmptyBlock(t)
			var signed []*pb.SignedBlock
			signer := tc.root
			var nextSecret []byte

			for i, nextAlg := range tc.nextAlgs {
				sb, sec, err := signBlock(signer, nextAlg, emptyBytes, blockVersion3_0, nil, rand.Reader, signed...)
				if err != nil {
					t.Fatalf("signBlock[%d]: %v", i, err)
				}
				if sb.GetVersion() != tc.wantVers[i] {
					t.Fatalf("block[%d] version = %d, want %d", i, sb.GetVersion(), tc.wantVers[i])
				}
				signed = append(signed, sb)
				nextSecret = sec
				signer, err = parsePrivateKey(nextAlg, nextSecret)
				if err != nil {
					t.Fatalf("parsePrivateKey[%d]: %v", i, err)
				}
			}

			container := &pb.Biscuit{
				Authority: signed[0],
				Blocks:    signed[1:],
				Proof:     &pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: nextSecret}},
			}
			raw, err := proto.Marshal(container)
			if err != nil {
				t.Fatalf("marshal open mixed token: %v", err)
			}
			tok, err := Unmarshal(raw)
			if err != nil {
				t.Fatalf("Unmarshal open mixed token: %v", err)
			}
			if _, err := tok.AuthorizerFrom(RootKey(tc.rootPub)); err != nil {
				t.Fatalf("AuthorizerFrom open mixed token: %v", err)
			}

			// Append and seal on top of the mixed chain.
			appended, err := tok.Append(rand.Reader, tok.CreateBlock().Build())
			if err != nil {
				t.Fatalf("Append on mixed token: %v", err)
			}
			sealed, err := appended.Seal(rand.Reader)
			if err != nil {
				t.Fatalf("Seal on mixed token: %v", err)
			}
			sealedRaw, err := sealed.Serialize()
			if err != nil {
				t.Fatalf("Serialize sealed mixed token: %v", err)
			}
			sealedDeser, err := Unmarshal(sealedRaw)
			if err != nil {
				t.Fatalf("Unmarshal sealed mixed token: %v", err)
			}
			if _, err := sealedDeser.AuthorizerFrom(RootKey(tc.rootPub)); err != nil {
				t.Fatalf("AuthorizerFrom sealed mixed token: %v", err)
			}
		})
	}
}

func TestTamperingAndReplayRejection(t *testing.T) {
	rootPriv := mustGenerateP256(t)
	rootPub := &rootPriv.PublicKey

	buildTwoBlock := func(t *testing.T) *Biscuit {
		t.Helper()
		b := NewBuilderWithSigner(rootPriv)
		if err := b.AddAuthorityFact(Fact{Predicate: Predicate{Name: "right", IDs: []Term{String("a")}}}); err != nil {
			t.Fatalf("AddAuthorityFact: %v", err)
		}
		t0, err := b.Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		blk1 := t0.CreateBlock()
		if err := blk1.AddFact(Fact{Predicate: Predicate{Name: "b1", IDs: []Term{String("x")}}}); err != nil {
			t.Fatalf("blk1.AddFact: %v", err)
		}
		t1, err := t0.Append(rand.Reader, blk1.Build())
		if err != nil {
			t.Fatalf("Append 1: %v", err)
		}
		blk2 := t1.CreateBlock()
		if err := blk2.AddFact(Fact{Predicate: Predicate{Name: "b2", IDs: []Term{String("y")}}}); err != nil {
			t.Fatalf("blk2.AddFact: %v", err)
		}
		t2, err := t1.Append(rand.Reader, blk2.Build())
		if err != nil {
			t.Fatalf("Append 2: %v", err)
		}
		return t2
	}

	t.Run("tampered authority block bytes", func(t *testing.T) {
		tok := buildTwoBlock(t)
		tok.container = proto.Clone(tok.container).(*pb.Biscuit)
		tok.container.Authority.Block[len(tok.container.Authority.Block)-1] ^= 0x01
		if _, err := tok.AuthorizerFrom(RootKey(rootPub)); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("got %v, want %v", err, ErrInvalidSignature)
		}
	})

	t.Run("tampered authority signature", func(t *testing.T) {
		tok := buildTwoBlock(t)
		tok.container = proto.Clone(tok.container).(*pb.Biscuit)
		tok.container.Authority.Signature[len(tok.container.Authority.Signature)-1] ^= 0x01
		if _, err := tok.AuthorizerFrom(RootKey(rootPub)); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("got %v, want %v", err, ErrInvalidSignature)
		}
	})

	t.Run("tampered middle block bytes", func(t *testing.T) {
		tok := buildTwoBlock(t)
		tok.container = proto.Clone(tok.container).(*pb.Biscuit)
		tok.container.Blocks[0].Block[len(tok.container.Blocks[0].Block)-1] ^= 0x01
		if _, err := tok.AuthorizerFrom(RootKey(rootPub)); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("got %v, want %v", err, ErrInvalidSignature)
		}
	})

	t.Run("v1 previous-signature binding rejects forged re-signing of middle block", func(t *testing.T) {
		// Re-sign authority with a fresh signature over the same block and
		// same NextKey; block 1's v1 signature binds to Authority.Signature so
		// verification MUST fail at block 1 even though Authority verifies.
		tok := buildTwoBlock(t)
		tok.container = proto.Clone(tok.container).(*pb.Biscuit)
		payload, err := blockSignaturePayload(tok.container.Authority, nil)
		if err != nil {
			t.Fatalf("blockSignaturePayload: %v", err)
		}
		origSig := slices.Clone(tok.container.Authority.Signature)
		newSig, err := signPayload(rootPriv, rand.Reader, payload)
		if err != nil {
			t.Fatalf("signPayload: %v", err)
		}
		if bytes.Equal(origSig, newSig) {
			t.Fatal("ECDSA generated identical signature unexpectedly")
		}
		tok.container.Authority.Signature = newSig
		if _, err := tok.AuthorizerFrom(RootKey(rootPub)); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("got %v, want %v", err, ErrInvalidSignature)
		}
	})

	t.Run("reordered blocks rejected", func(t *testing.T) {
		tok := buildTwoBlock(t)
		tok.container = proto.Clone(tok.container).(*pb.Biscuit)
		tok.container.Blocks[0], tok.container.Blocks[1] = tok.container.Blocks[1], tok.container.Blocks[0]
		if _, err := tok.AuthorizerFrom(RootKey(rootPub)); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("got %v, want %v", err, ErrInvalidSignature)
		}
	})

	t.Run("mismatched P-256 next secret proof rejected", func(t *testing.T) {
		tok := buildTwoBlock(t)
		tok.container = proto.Clone(tok.container).(*pb.Biscuit)
		other := mustGenerateP256(t)
		rawOther, err := other.Bytes()
		if err != nil {
			t.Fatalf("other.Bytes: %v", err)
		}
		tok.container.Proof = &pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: rawOther}}
		if _, err := tok.AuthorizerFrom(RootKey(rootPub)); err == nil || err.Error() != "biscuit: invalid last signature" {
			t.Fatalf("got %v, want 'biscuit: invalid last signature'", err)
		}
	})

	t.Run("tampered P-256 final signature and trailing DER byte rejected", func(t *testing.T) {
		tok, err := buildTwoBlock(t).Seal(rand.Reader)
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}

		tampered := proto.Clone(tok.container).(*pb.Biscuit)
		sig := slices.Clone(tampered.Proof.GetFinalSignature())
		sig[len(sig)-1] ^= 0x01
		tampered.Proof = &pb.Proof{Content: &pb.Proof_FinalSignature{FinalSignature: sig}}
		raw, err := proto.Marshal(tampered)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		deser, err := Unmarshal(raw)
		if err != nil {
			t.Fatalf("Unmarshal: %v", err)
		}
		if _, err := deser.AuthorizerFrom(RootKey(rootPub)); err == nil || err.Error() != "biscuit: invalid last signature" {
			t.Fatalf("tampered final sig = %v, want 'biscuit: invalid last signature'", err)
		}

		trailing := proto.Clone(tok.container).(*pb.Biscuit)
		trailing.Proof = &pb.Proof{Content: &pb.Proof_FinalSignature{
			FinalSignature: append(slices.Clone(tok.container.Proof.GetFinalSignature()), 0x00),
		}}
		rawTrailing, err := proto.Marshal(trailing)
		if err != nil {
			t.Fatalf("marshal trailing: %v", err)
		}
		deserTrailing, err := Unmarshal(rawTrailing)
		if err != nil {
			t.Fatalf("Unmarshal trailing: %v", err)
		}
		if _, err := deserTrailing.AuthorizerFrom(RootKey(rootPub)); err == nil || err.Error() != "biscuit: invalid last signature" {
			t.Fatalf("trailing DER byte = %v, want 'biscuit: invalid last signature'", err)
		}
	})

	t.Run("unsupported signature payload version rejected on Unmarshal and verify", func(t *testing.T) {
		tok := buildTwoBlock(t)
		c := proto.Clone(tok.container).(*pb.Biscuit)
		badVer := uint32(2)
		c.Authority.Version = &badVer
		raw, err := proto.Marshal(c)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, err := Unmarshal(raw); err == nil {
			t.Fatal("Unmarshal accepted signature payload version 2")
		}
		tok.container = c
		if _, err := tok.AuthorizerFrom(RootKey(rootPub)); err == nil {
			t.Fatal("AuthorizerFrom accepted signature payload version 2")
		}
	})

	t.Run("external signature on authority or non-authority block rejected", func(t *testing.T) {
		edPub, edPriv := mustGenerateEd25519(t)
		alg := pb.PublicKey_Ed25519
		ext := &pb.ExternalSignature{
			Signature: ed25519.Sign(edPriv, []byte("ext")),
			PublicKey: &pb.PublicKey{Algorithm: &alg, Key: edPub},
		}

		// Authority block carrying external signature is rejected at both Unmarshal and verify.
		tok := buildTwoBlock(t)
		authExt := proto.Clone(tok.container).(*pb.Biscuit)
		authExt.Authority.ExternalSignature = ext
		rawAuthExt, err := proto.Marshal(authExt)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, err := Unmarshal(rawAuthExt); err == nil {
			t.Fatal("Unmarshal accepted external signature on authority block")
		}
		tokAuthExt := *tok
		tokAuthExt.container = authExt
		if _, err := tokAuthExt.AuthorizerFrom(RootKey(rootPub)); err == nil {
			t.Fatal("AuthorizerFrom accepted external signature on authority block")
		}

		// Non-authority block carrying external signature is not silently skipped during verify.
		blkExt := proto.Clone(tok.container).(*pb.Biscuit)
		blkExt.Blocks[0].ExternalSignature = ext
		tokBlkExt := *tok
		tokBlkExt.container = blkExt
		if _, err := tokBlkExt.AuthorizerFrom(RootKey(rootPub)); err == nil {
			t.Fatal("AuthorizerFrom silently skipped unverified external signature on block")
		}
	})

	t.Run("empty container and missing proof rejected cleanly without panic", func(t *testing.T) {
		var empty Biscuit
		if _, err := empty.AuthorizerFrom(RootKey(rootPub)); err == nil {
			t.Fatal("AuthorizerFrom on empty Biscuit succeeded, want error")
		}
		if _, err := empty.Seal(rand.Reader); err == nil {
			t.Fatal("Seal on empty Biscuit succeeded, want error")
		}
		if _, err := empty.Append(rand.Reader, &Block{}); err == nil {
			t.Fatal("Append on empty Biscuit succeeded, want error")
		}

		tok := buildTwoBlock(t)
		noProof := *tok
		noProof.container = proto.Clone(tok.container).(*pb.Biscuit)
		noProof.container.Proof = nil
		if _, err := noProof.AuthorizerFrom(RootKey(rootPub)); err == nil || err.Error() != "biscuit: cannot find proof" {
			t.Fatalf("missing proof = %v, want 'biscuit: cannot find proof'", err)
		}

		badSecret := *tok
		badSecret.container = proto.Clone(tok.container).(*pb.Biscuit)
		badSecret.container.Proof = &pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: make([]byte, p256PrivateKeySize)}}
		if _, err := badSecret.AuthorizerFrom(RootKey(rootPub)); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("zero next secret in verify = %v, want %v", err, ErrInvalidKeySize)
		}
	})
}

func TestSignaturePayloadVectors(t *testing.T) {
	edAlg := pb.PublicKey_Ed25519
	p256Alg := pb.PublicKey_SECP256R1
	v0 := signatureVersionV0
	v1 := signatureVersionV1
	v2 := uint32(2)

	blockData := []byte("block-data")
	nextKeyBytes := []byte("next-key-bytes")
	prevSig := []byte("prev-sig-bytes")
	extSig := []byte("ext-sig-bytes")

	le32 := func(v uint32) []byte {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], v)
		return b[:]
	}

	concat := func(parts ...[]byte) []byte {
		var out []byte
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}

	cases := []struct {
		name    string
		block   *pb.SignedBlock
		prev    *pb.SignedBlock
		want    []byte
		wantErr bool
	}{
		{
			name: "v0 authority",
			block: &pb.SignedBlock{
				Block:   blockData,
				NextKey: &pb.PublicKey{Algorithm: &edAlg, Key: nextKeyBytes},
				Version: &v0,
			},
			want: concat(blockData, le32(0), nextKeyBytes),
		},
		{
			name: "v0 block with external signature",
			block: &pb.SignedBlock{
				Block:             blockData,
				NextKey:           &pb.PublicKey{Algorithm: &edAlg, Key: nextKeyBytes},
				ExternalSignature: &pb.ExternalSignature{Signature: extSig},
			},
			prev: &pb.SignedBlock{Signature: prevSig},
			want: concat(blockData, extSig, le32(0), nextKeyBytes),
		},
		{
			name: "v1 authority (no PREVSIG)",
			block: &pb.SignedBlock{
				Block:   blockData,
				NextKey: &pb.PublicKey{Algorithm: &p256Alg, Key: nextKeyBytes},
				Version: &v1,
			},
			want: concat(
				[]byte("\x00BLOCK\x00\x00VERSION\x00"), le32(1),
				[]byte("\x00PAYLOAD\x00"), blockData,
				[]byte("\x00ALGORITHM\x00"), le32(1),
				[]byte("\x00NEXTKEY\x00"), nextKeyBytes,
			),
		},
		{
			name: "v1 appended block (with PREVSIG)",
			block: &pb.SignedBlock{
				Block:   blockData,
				NextKey: &pb.PublicKey{Algorithm: &p256Alg, Key: nextKeyBytes},
				Version: &v1,
			},
			prev: &pb.SignedBlock{Signature: prevSig},
			want: concat(
				[]byte("\x00BLOCK\x00\x00VERSION\x00"), le32(1),
				[]byte("\x00PAYLOAD\x00"), blockData,
				[]byte("\x00ALGORITHM\x00"), le32(1),
				[]byte("\x00NEXTKEY\x00"), nextKeyBytes,
				[]byte("\x00PREVSIG\x00"), prevSig,
			),
		},
		{
			name: "v1 appended block with external signature",
			block: &pb.SignedBlock{
				Block:             blockData,
				NextKey:           &pb.PublicKey{Algorithm: &p256Alg, Key: nextKeyBytes},
				Version:           &v1,
				ExternalSignature: &pb.ExternalSignature{Signature: extSig},
			},
			prev: &pb.SignedBlock{Signature: prevSig},
			want: concat(
				[]byte("\x00BLOCK\x00\x00VERSION\x00"), le32(1),
				[]byte("\x00PAYLOAD\x00"), blockData,
				[]byte("\x00ALGORITHM\x00"), le32(1),
				[]byte("\x00NEXTKEY\x00"), nextKeyBytes,
				[]byte("\x00PREVSIG\x00"), prevSig,
				[]byte("\x00EXTERNALSIG\x00"), extSig,
			),
		},
		{
			name: "v2 unsupported",
			block: &pb.SignedBlock{
				Block:   blockData,
				NextKey: &pb.PublicKey{Algorithm: &edAlg, Key: nextKeyBytes},
				Version: &v2,
			},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := blockSignaturePayload(tc.block, tc.prev)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !bytes.Equal(got, tc.want) {
				t.Fatalf("payload mismatch:\ngot:  %x\nwant: %x", got, tc.want)
			}
		})
	}

	// Seal payload matches biscuit-rust's generate_seal_signature_payload_v0.
	last := &pb.SignedBlock{
		Block:     blockData,
		NextKey:   &pb.PublicKey{Algorithm: &p256Alg, Key: nextKeyBytes},
		Signature: prevSig,
	}
	wantSeal := concat(blockData, le32(1), nextKeyBytes, prevSig)
	if got := sealSignaturePayload(last); !bytes.Equal(got, wantSeal) {
		t.Fatalf("sealSignaturePayload mismatch:\ngot:  %x\nwant: %x", got, wantSeal)
	}

	// signatureVersion selection rules.
	if got := signatureVersion(pb.PublicKey_Ed25519, pb.PublicKey_Ed25519, 3, false); got != signatureVersionV0 {
		t.Fatalf("Ed25519/v3 = %d, want 0", got)
	}
	if got := signatureVersion(pb.PublicKey_SECP256R1, pb.PublicKey_Ed25519, 3, false); got != signatureVersionV1 {
		t.Fatalf("P256 signer = %d, want 1", got)
	}
	if got := signatureVersion(pb.PublicKey_Ed25519, pb.PublicKey_SECP256R1, 3, false); got != signatureVersionV1 {
		t.Fatalf("P256 next = %d, want 1", got)
	}
	if got := signatureVersion(pb.PublicKey_Ed25519, pb.PublicKey_Ed25519, 3, true); got != signatureVersionV1 {
		t.Fatalf("hasExternalSig = %d, want 1", got)
	}
	if got := signatureVersion(pb.PublicKey_Ed25519, pb.PublicKey_Ed25519, 6, false); got != signatureVersionV1 {
		t.Fatalf("blockVersion 6 = %d, want 1", got)
	}
	if got := signatureVersion(pb.PublicKey_Ed25519, pb.PublicKey_Ed25519, 3, false, &pb.SignedBlock{Version: &v1}); got != signatureVersionV1 {
		t.Fatalf("previous block v1 = %d, want 1", got)
	}
}

func TestKeyValidationEdgeCases(t *testing.T) {
	edPub, edPriv := mustGenerateEd25519(t)
	p256Priv := mustGenerateP256(t)
	p256Pub := &p256Priv.PublicKey
	p384Priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey(P384): %v", err)
	}

	// publicKeyInfo cases
	t.Run("publicKeyInfo", func(t *testing.T) {
		alg, raw, err := publicKeyInfo([]byte(edPub))
		if err != nil || alg != pb.PublicKey_Ed25519 || !bytes.Equal(raw, edPub) {
			t.Fatalf("publicKeyInfo([]byte) = (%v, %x, %v)", alg, raw, err)
		}

		alg, compressed, err := publicKeyInfo(p256Pub)
		if err != nil || alg != pb.PublicKey_SECP256R1 || len(compressed) != p256CompressedPublicKeySize {
			t.Fatalf("publicKeyInfo(P256) = (%v, len=%d, %v)", alg, len(compressed), err)
		}
		parsed, err := parsePublicKey(pb.PublicKey_SECP256R1, compressed)
		if err != nil {
			t.Fatalf("parsePublicKey(compressed): %v", err)
		}
		if !parsed.(*ecdsa.PublicKey).Equal(p256Pub) {
			t.Fatal("compressed P-256 round-trip did not equal original key")
		}

		badKeys := []struct {
			name string
			key  crypto.PublicKey
			want error
		}{
			{"short ed25519", ed25519.PublicKey{1, 2, 3}, ErrInvalidKeySize},
			{"short byte slice", []byte{1, 2, 3}, ErrInvalidKeySize},
			{"nil ecdsa", (*ecdsa.PublicKey)(nil), ErrUnsupportedAlgorithm},
			{"P-384 ecdsa", &p384Priv.PublicKey, ErrUnsupportedAlgorithm},
			{"nil X/Y", &ecdsa.PublicKey{Curve: elliptic.P256()}, ErrInvalidKeySize},
			{"point at infinity", &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(0), Y: big.NewInt(0)}, ErrInvalidKeySize},
			{"off-curve point", &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, ErrInvalidKeySize},
			{"unsupported type", "not-a-key", ErrUnsupportedAlgorithm},
			{"untyped nil", nil, ErrUnsupportedAlgorithm},
		}
		for _, tc := range badKeys {
			t.Run(tc.name, func(t *testing.T) {
				if _, _, err := publicKeyInfo(tc.key); !errors.Is(err, tc.want) {
					t.Fatalf("publicKeyInfo(%s) = %v, want %v", tc.name, err, tc.want)
				}
			})
		}
	})

	// validateSigner cases
	t.Run("validateSigner", func(t *testing.T) {
		if alg, err := validateSigner(edPriv); err != nil || alg != pb.PublicKey_Ed25519 {
			t.Fatalf("validateSigner(edPriv) = (%v, %v)", alg, err)
		}
		if alg, err := validateSigner(p256Priv); err != nil || alg != pb.PublicKey_SECP256R1 {
			t.Fatalf("validateSigner(p256Priv) = (%v, %v)", alg, err)
		}

		otherP256 := mustGenerateP256(t)
		mismatched := &ecdsa.PrivateKey{PublicKey: otherP256.PublicKey, D: p256Priv.D}
		zeroD := &ecdsa.PrivateKey{PublicKey: p256Priv.PublicKey, D: big.NewInt(0)}
		overflowD := &ecdsa.PrivateKey{PublicKey: p256Priv.PublicKey, D: new(big.Int).Set(elliptic.P256().Params().N)}
		offCurvePub := &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)},
			D:         p256Priv.D,
		}

		badSigners := []struct {
			name   string
			signer crypto.Signer
			want   error
		}{
			{"nil signer", nil, ErrUnsupportedAlgorithm},
			{"short ed25519", ed25519.PrivateKey{1, 2, 3}, ErrInvalidKeySize},
			{"nil ed25519", ed25519.PrivateKey(nil), ErrInvalidKeySize},
			{"typed nil ecdsa", (*ecdsa.PrivateKey)(nil), ErrUnsupportedAlgorithm},
			{"P-384 ecdsa", p384Priv, ErrUnsupportedAlgorithm},
			{"nil D", &ecdsa.PrivateKey{PublicKey: p256Priv.PublicKey}, ErrInvalidKeySize},
			{"zero D", zeroD, ErrInvalidKeySize},
			{"D == N", overflowD, ErrInvalidKeySize},
			{"off-curve PublicKey", offCurvePub, ErrInvalidKeySize},
			{"mismatched (D, X, Y)", mismatched, ErrInvalidKeySize},
		}
		for _, tc := range badSigners {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := validateSigner(tc.signer); !errors.Is(err, tc.want) {
					t.Fatalf("validateSigner(%s) = %v, want %v", tc.name, err, tc.want)
				}
				// Ensure NewBuilderWithSigner returns the same validation error on Build.
				if _, err := NewBuilderWithSigner(tc.signer).Build(); !errors.Is(err, tc.want) {
					t.Fatalf("NewBuilderWithSigner(%s).Build() = %v, want %v", tc.name, err, tc.want)
				}
			})
		}
	})

	// parsePublicKey, parsePrivateKey, encodePrivateKey, generateNextKey, verifyPayload
	t.Run("wire parsing and encoding", func(t *testing.T) {
		uncompressed, err := p256Pub.Bytes()
		if err != nil {
			t.Fatalf("p256Pub.Bytes: %v", err)
		}
		if _, err := parsePublicKey(pb.PublicKey_SECP256R1, uncompressed); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("parsePublicKey(uncompressed 0x04) = %v, want %v", err, ErrInvalidKeySize)
		}
		badPrefix := make([]byte, p256CompressedPublicKeySize)
		badPrefix[0] = 0x05
		if _, err := parsePublicKey(pb.PublicKey_SECP256R1, badPrefix); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("parsePublicKey(prefix 0x05) = %v, want %v", err, ErrInvalidKeySize)
		}
		// Find an X coordinate that has no valid Y on P-256.
		invalidCompressed := make([]byte, p256CompressedPublicKeySize)
		invalidCompressed[0] = 0x02
		for b := byte(1); b < 255; b++ {
			invalidCompressed[32] = b
			if x, _ := elliptic.UnmarshalCompressed(elliptic.P256(), invalidCompressed); x == nil {
				break
			}
		}
		if _, err := parsePublicKey(pb.PublicKey_SECP256R1, invalidCompressed); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("parsePublicKey(off-curve compressed) = %v, want %v", err, ErrInvalidKeySize)
		}
		if _, err := parsePublicKey(pb.PublicKey_Algorithm(99), make([]byte, 32)); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("parsePublicKey(alg 99) = %v, want %v", err, ErrUnsupportedAlgorithm)
		}

		// parsePrivateKey edge cases for P-256 and Ed25519.
		zeroScalar := make([]byte, p256PrivateKeySize)
		if _, err := parsePrivateKey(pb.PublicKey_SECP256R1, zeroScalar); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("parsePrivateKey(zero P-256 scalar) = %v, want %v", err, ErrInvalidKeySize)
		}
		nBytes := elliptic.P256().Params().N.FillBytes(make([]byte, p256PrivateKeySize))
		if _, err := parsePrivateKey(pb.PublicKey_SECP256R1, nBytes); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("parsePrivateKey(P-256 scalar == N) = %v, want %v", err, ErrInvalidKeySize)
		}
		if _, err := parsePrivateKey(pb.PublicKey_SECP256R1, []byte{1, 2, 3}); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("parsePrivateKey(short P-256 scalar) = %v, want %v", err, ErrInvalidKeySize)
		}
		if _, err := parsePrivateKey(pb.PublicKey_Algorithm(99), make([]byte, 32)); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("parsePrivateKey(alg 99) = %v, want %v", err, ErrUnsupportedAlgorithm)
		}

		// encodePrivateKey edge cases.
		rawP256, err := encodePrivateKey(p256Priv)
		if err != nil || len(rawP256) != p256PrivateKeySize {
			t.Fatalf("encodePrivateKey(p256Priv) = (len=%d, %v)", len(rawP256), err)
		}
		if _, err := encodePrivateKey(ed25519.PrivateKey{1, 2, 3}); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("encodePrivateKey(short ed25519) = %v, want %v", err, ErrInvalidKeySize)
		}
		if _, err := encodePrivateKey(p384Priv); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("encodePrivateKey(P-384) = %v, want %v", err, ErrUnsupportedAlgorithm)
		}
		if _, err := encodePrivateKey(&opaqueSigner{inner: p256Priv}); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("encodePrivateKey(opaqueSigner) = %v, want %v", err, ErrUnsupportedAlgorithm)
		}

		// generateNextKey edge cases.
		if _, err := generateNextKey(pb.PublicKey_Algorithm(99), rand.Reader); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("generateNextKey(alg 99) = %v, want %v", err, ErrUnsupportedAlgorithm)
		}
		readFail := errors.New("entropy failure")
		if _, err := generateNextKey(pb.PublicKey_Ed25519, errReader{readFail}); !errors.Is(err, readFail) {
			t.Fatalf("generateNextKey(Ed25519, errReader) = %v, want %v", err, readFail)
		}
		if _, err := generateNextKey(pb.PublicKey_SECP256R1, errReader{readFail}); !errors.Is(err, readFail) {
			t.Fatalf("generateNextKey(P-256, errReader) = %v, want %v", err, readFail)
		}

		// verifyPayload edge cases.
		msg := []byte("hello biscuit")
		edSig := ed25519.Sign(edPriv, msg)
		if err := verifyPayload([]byte(edPub), msg, edSig); err != nil {
			t.Fatalf("verifyPayload([]byte ed25519): %v", err)
		}
		if err := verifyPayload(ed25519.PublicKey{1}, msg, edSig); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("verifyPayload(short ed25519) = %v, want %v", err, ErrInvalidKeySize)
		}
		if err := verifyPayload("unsupported", msg, edSig); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("verifyPayload(string) = %v, want %v", err, ErrUnsupportedAlgorithm)
		}
		if err := verifyPayload(&p384Priv.PublicKey, msg, edSig); !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("verifyPayload(P-384) = %v, want %v", err, ErrUnsupportedAlgorithm)
		}

		digest := sha256.Sum256(msg)
		p256Sig, err := ecdsa.SignASN1(rand.Reader, p256Priv, digest[:])
		if err != nil {
			t.Fatalf("ecdsa.SignASN1: %v", err)
		}
		if err := verifyPayload(p256Pub, msg, p256Sig); err != nil {
			t.Fatalf("verifyPayload(P-256 valid): %v", err)
		}
		if err := verifyPayload(p256Pub, msg, append(slices.Clone(p256Sig), 0x00)); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("verifyPayload(P-256 trailing byte) = %v, want %v", err, ErrInvalidSignature)
		}
	})

	// checkSignedBlockFormat & checkProofFormat edge cases.
	t.Run("format validation", func(t *testing.T) {
		edAlg := pb.PublicKey_Ed25519
		p256Alg := pb.PublicKey_SECP256R1
		validEdKey := &pb.PublicKey{Algorithm: &edAlg, Key: edPub}
		_, compP256, err := publicKeyInfo(p256Pub)
		if err != nil {
			t.Fatalf("publicKeyInfo(p256Pub): %v", err)
		}
		validP256Key := &pb.PublicKey{Algorithm: &p256Alg, Key: compP256}

		if err := checkSignedBlockFormat(&pb.SignedBlock{NextKey: validEdKey, Signature: nil}, nil); !errors.Is(err, ErrInvalidSignatureSize) {
			t.Fatalf("empty authority sig = %v, want %v", err, ErrInvalidSignatureSize)
		}
		if err := checkSignedBlockFormat(&pb.SignedBlock{NextKey: validEdKey, Signature: make([]byte, 63)}, validEdKey); !errors.Is(err, ErrInvalidSignatureSize) {
			t.Fatalf("short Ed25519 block sig = %v, want %v", err, ErrInvalidSignatureSize)
		}
		v1 := signatureVersionV1
		if err := checkSignedBlockFormat(&pb.SignedBlock{
			NextKey:           validEdKey,
			Signature:         make([]byte, 64),
			Version:           &v1,
			ExternalSignature: &pb.ExternalSignature{PublicKey: &pb.PublicKey{Algorithm: &edAlg, Key: []byte{1}}},
		}, validEdKey); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("bad external key = %v, want %v", err, ErrInvalidKeySize)
		}
		if err := checkSignedBlockFormat(&pb.SignedBlock{
			NextKey:           validEdKey,
			Signature:         make([]byte, 64),
			Version:           &v1,
			ExternalSignature: &pb.ExternalSignature{PublicKey: validEdKey, Signature: nil},
		}, validEdKey); !errors.Is(err, ErrInvalidSignatureSize) {
			t.Fatalf("empty external sig = %v, want %v", err, ErrInvalidSignatureSize)
		}
		if err := checkSignedBlockFormat(&pb.SignedBlock{
			NextKey:           validEdKey,
			Signature:         make([]byte, 64),
			Version:           &v1,
			ExternalSignature: &pb.ExternalSignature{PublicKey: validEdKey, Signature: make([]byte, 63)},
		}, validEdKey); !errors.Is(err, ErrInvalidSignatureSize) {
			t.Fatalf("short Ed25519 external sig = %v, want %v", err, ErrInvalidSignatureSize)
		}

		if err := checkProofFormat(&pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: make([]byte, 32)}}, validP256Key); !errors.Is(err, ErrInvalidKeySize) {
			t.Fatalf("zero P-256 next secret = %v, want %v", err, ErrInvalidKeySize)
		}
		if err := checkProofFormat(&pb.Proof{Content: &pb.Proof_FinalSignature{FinalSignature: nil}}, validP256Key); !errors.Is(err, ErrInvalidSignatureSize) {
			t.Fatalf("empty P-256 final sig = %v, want %v", err, ErrInvalidSignatureSize)
		}
	})
}

func TestRootKeyProviderAndAuthorizerFrom(t *testing.T) {
	edPub, edPriv := mustGenerateEd25519(t)
	p256Priv := mustGenerateP256(t)
	p256Pub := &p256Priv.PublicKey

	edTokNoID, err := NewBuilder(edPriv).Build()
	if err != nil {
		t.Fatalf("Build edTokNoID: %v", err)
	}
	edTokWithID, err := NewBuilder(edPriv, WithRootKeyID(1)).Build()
	if err != nil {
		t.Fatalf("Build edTokWithID: %v", err)
	}
	p256TokWithID, err := NewBuilderWithSigner(p256Priv, WithRootKeyID(2)).Build()
	if err != nil {
		t.Fatalf("Build p256TokWithID: %v", err)
	}

	keys := map[uint32]crypto.PublicKey{
		1: edPub,
		2: p256Pub,
		3: (*ecdsa.PublicKey)(nil),
		4: []byte{},
	}
	provider := RootKeysByID(keys, edPub)

	if _, err := edTokNoID.AuthorizerFrom(provider); err != nil {
		t.Fatalf("AuthorizerFrom default key: %v", err)
	}
	if _, err := edTokWithID.AuthorizerFrom(provider); err != nil {
		t.Fatalf("AuthorizerFrom ID=1 (Ed25519): %v", err)
	}
	if _, err := p256TokWithID.AuthorizerFrom(provider); err != nil {
		t.Fatalf("AuthorizerFrom ID=2 (P-256): %v", err)
	}
	if _, err := edTokNoID.AuthorizerFrom(RootKey([]byte(edPub))); err != nil {
		t.Fatalf("AuthorizerFrom RootKey([]byte): %v", err)
	}
	if _, err := edTokNoID.AuthorizerFor(WithRootPublicKeys(nil, &edPub)); err != nil {
		t.Fatalf("AuthorizerFor WithRootPublicKeys default: %v", err)
	}

	// Missing keys return ErrNoPublicKeyAvailable.
	missingProviders := []struct {
		name     string
		tok      *Biscuit
		provider RootKeyProvider
	}{
		{"nil default", edTokNoID, RootKeysByID(keys, nil)},
		{"typed nil *ecdsa.PublicKey default", edTokNoID, RootKeysByID(keys, (*ecdsa.PublicKey)(nil))},
		{"empty ed25519 default", edTokNoID, RootKeysByID(keys, ed25519.PublicKey(nil))},
		{"empty []byte default", edTokNoID, RootKeysByID(keys, []byte{})},
		{"unknown ID", p256TokWithID, RootKeysByID(map[uint32]crypto.PublicKey{99: p256Pub}, p256Pub)},
		{"RootKey(nil)", edTokNoID, RootKey(nil)},
		{"RootKey(typed nil *ecdsa.PublicKey)", edTokNoID, RootKey((*ecdsa.PublicKey)(nil))},
	}
	for _, tc := range missingProviders {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := tc.tok.AuthorizerFrom(tc.provider); !errors.Is(err, ErrNoPublicKeyAvailable) {
				t.Fatalf("AuthorizerFrom(%s) = %v, want %v", tc.name, err, ErrNoPublicKeyAvailable)
			}
		})
	}

	// Nil providers and provider errors.
	if _, err := edTokNoID.AuthorizerFrom(nil); err == nil {
		t.Fatal("AuthorizerFrom(nil) succeeded, want error")
	}
	if _, err := edTokNoID.AuthorizerFor(nil); err == nil {
		t.Fatal("AuthorizerFor(nil) succeeded, want error")
	}
	providerErr := errors.New("keyring unavailable")
	_, err = edTokNoID.AuthorizerFrom(func(*uint32) (crypto.PublicKey, error) {
		return nil, providerErr
	})
	if !errors.Is(err, providerErr) {
		t.Fatalf("AuthorizerFrom(providerErr) = %v, want %v", err, providerErr)
	}
}

// TestSampleSECP256R1 verifies the official Biscuit specification test vector
// test036_secp256r1.bc (Ed25519 root key + SECP256R1 next/block keys), checks
// its revocation IDs, and verifies attenuating and sealing it in Go.
func TestSampleSECP256R1(t *testing.T) {
	raw, err := os.ReadFile("samples/data/current/test036_secp256r1.bc")
	if err != nil {
		t.Fatalf("read sample: %v", err)
	}
	rootKeyBytes, err := hex.DecodeString("1055c750b1a1505937af1537c626ba3263995c33a64758aaafb1275b0312e284")
	if err != nil {
		t.Fatalf("decode root key: %v", err)
	}
	rootKey := ed25519.PublicKey(rootKeyBytes)

	tok, err := Unmarshal(raw)
	if err != nil {
		t.Fatalf("Unmarshal test036_secp256r1.bc: %v", err)
	}

	wantRevocationIDs := []string{
		"628b9a6d74cc80b3ece50befd1f5f0f025c0a35d51708b2e77c11aed5f968b93b4096c87ed8169605716de934e155443f140334d71708fcc4247e5a0a518b30d",
		"3046022100b60674854a12814cc36c8aab9600c1d9f9d3160e2334b72c0feede5a56213ea5022100a4f4bbf2dc33b309267af39fce76612017ddb6171e9cd2a3aa8a853f45f1675f",
	}
	gotIDs := tok.RevocationIds()
	if len(gotIDs) != len(wantRevocationIDs) {
		t.Fatalf("len(RevocationIds) = %d, want %d", len(gotIDs), len(wantRevocationIDs))
	}
	for i, want := range wantRevocationIDs {
		if got := hex.EncodeToString(gotIDs[i]); got != want {
			t.Fatalf("RevocationIds[%d] = %s, want %s", i, got, want)
		}
	}

	// Verify the spec token as-is.
	auth, err := tok.AuthorizerFrom(RootKey(rootKey))
	if err != nil {
		t.Fatalf("AuthorizerFrom(sample): %v", err)
	}
	auth.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("file1")}}})
	auth.AddFact(Fact{Predicate: Predicate{Name: "operation", IDs: []Term{String("read")}}})
	auth.AddPolicy(DefaultAllowPolicy)
	if err := auth.Authorize(); err != nil {
		t.Fatalf("Authorize(sample): %v", err)
	}

	// Attenuate and seal the spec token (using its P-256 NextSecret) and verify again.
	blk := tok.CreateBlock()
	if err := blk.AddCheck(Check{
		Queries: []Rule{{
			Head: Predicate{Name: "only_file1"},
			Body: []Predicate{{Name: "resource", IDs: []Term{String("file1")}}},
		}},
	}); err != nil {
		t.Fatalf("blk.AddCheck: %v", err)
	}
	attenuated, err := tok.Append(rand.Reader, blk.Build())
	if err != nil {
		t.Fatalf("Append to spec P-256 token: %v", err)
	}
	sealed, err := attenuated.Seal(rand.Reader)
	if err != nil {
		t.Fatalf("Seal attenuated spec P-256 token: %v", err)
	}
	sealedRaw, err := sealed.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	sealedDeser, err := Unmarshal(sealedRaw)
	if err != nil {
		t.Fatalf("Unmarshal sealed attenuated spec token: %v", err)
	}
	auth2, err := sealedDeser.AuthorizerFrom(RootKey(rootKey))
	if err != nil {
		t.Fatalf("AuthorizerFrom(sealed attenuated): %v", err)
	}
	auth2.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("file1")}}})
	auth2.AddFact(Fact{Predicate: Predicate{Name: "operation", IDs: []Term{String("read")}}})
	auth2.AddPolicy(DefaultAllowPolicy)
	if err := auth2.Authorize(); err != nil {
		t.Fatalf("Authorize(sealed attenuated): %v", err)
	}
}

// TestRustInteropSECP256R1Golden verifies a pure secp256r1 sealed token
// (P-256 root key, P-256 block keys, P-256 FinalSignature, root_key_id=43)
// produced by biscuit-rust v6.0.0.
func TestRustInteropSECP256R1Golden(t *testing.T) {
	pubHex := "03a1747cd0fc4aa14fc243ac0e1a2e925580c42a77a0c34cd754a8362ae06ba8bf"
	tokHex := "082b128b010a180a0566696c65311803220d0a0b080412031880081202180012250801122103cf2d05d223795b31a1519657663c9b9a8968406a3b1a3228d2fb4f44a102b9861a463044022010826e6bf03bf9a354d3087ae3a5dade2fa5b57b01d73ba5caaecc02076fa58602203624323ff0e32d75c5c7045fd8bcd522b0ac1d86a5b65c2090bfd293f046117d28011a86010a131803320f0a0d0a02081b120708021203188008122508011221027bfa5a8e2e98f83401b66f1d6443606a1696cec2e6554c9205d8f490d9384dac1a463044022011fd1c84e5a5a2ae2945085730e6413c583208829d540592e385dede46c3fa3e02204098f128f1722a0e55d8f7d8ba0eb77da6b56f899ce20ebcf60e36c30530e55e28012249124730450220168b9631191577a74599509be59ea0675e8e3d3f6c1217e63f4cc74b7325fa8b022100e5404b10f91a389c97c6de2a63465983b6983a6cb2a3f19cf8bedeadb65dc79b"

	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil {
		t.Fatalf("decode pubHex: %v", err)
	}
	rootPub, err := parsePublicKey(pb.PublicKey_SECP256R1, pubBytes)
	if err != nil {
		t.Fatalf("parsePublicKey: %v", err)
	}
	tokBytes, err := hex.DecodeString(tokHex)
	if err != nil {
		t.Fatalf("decode tokHex: %v", err)
	}

	tok, err := Unmarshal(tokBytes)
	if err != nil {
		t.Fatalf("Unmarshal rust pure P-256 sealed token: %v", err)
	}
	if tok.RootKeyID() == nil || *tok.RootKeyID() != 43 {
		t.Fatalf("RootKeyID = %v, want 43", tok.RootKeyID())
	}

	auth, err := tok.AuthorizerFrom(RootKeysByID(map[uint32]crypto.PublicKey{43: rootPub}, nil))
	if err != nil {
		t.Fatalf("AuthorizerFrom: %v", err)
	}
	auth.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("file1")}}})
	auth.AddPolicy(DefaultAllowPolicy)
	if err := auth.Authorize(); err != nil {
		t.Fatalf("Authorize allowed: %v", err)
	}

	authDenied, err := tok.AuthorizerFrom(RootKey(rootPub))
	if err != nil {
		t.Fatalf("AuthorizerFrom denied: %v", err)
	}
	authDenied.AddFact(Fact{Predicate: Predicate{Name: "resource", IDs: []Term{String("file2")}}})
	authDenied.AddPolicy(DefaultAllowPolicy)
	if err := authDenied.Authorize(); err == nil {
		t.Fatal("Authorize denied succeeded, want error")
	}
}
