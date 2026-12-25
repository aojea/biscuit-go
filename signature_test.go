// Copyright (c) 2026 Contributors to the Eclipse Foundation.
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
	"encoding/hex"
	"errors"
	"math/big"
	"slices"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

func TestBlockSignaturePayload(t *testing.T) {
	edAlg := pb.PublicKey_Ed25519
	prev := &pb.SignedBlock{Signature: []byte("prev-sig")}

	tests := []struct {
		name    string
		block   *pb.SignedBlock
		prev    *pb.SignedBlock
		wantErr bool
	}{
		{
			name: "v0 authority",
			block: &pb.SignedBlock{
				Block:   []byte("payload"),
				NextKey: &pb.PublicKey{Algorithm: &edAlg, Key: []byte("nextkey")},
			},
		},
		{
			name: "v1 authority",
			block: &pb.SignedBlock{
				Block:   []byte("payload"),
				NextKey: &pb.PublicKey{Algorithm: &edAlg, Key: []byte("nextkey")},
				Version: proto.Uint32(signatureVersionV1),
			},
		},
		{
			name: "v1 with prev and external sig",
			block: &pb.SignedBlock{
				Block:             []byte("payload"),
				NextKey:           &pb.PublicKey{Algorithm: &edAlg, Key: []byte("nextkey")},
				ExternalSignature: &pb.ExternalSignature{Signature: []byte("ext")},
				Version:           proto.Uint32(signatureVersionV1),
			},
			prev: prev,
		},
		{
			name: "unsupported version",
			block: &pb.SignedBlock{
				Block:   []byte("payload"),
				NextKey: &pb.PublicKey{Algorithm: &edAlg, Key: []byte("nextkey")},
				Version: proto.Uint32(99),
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := blockSignaturePayload(tc.block, tc.prev)
			if (err != nil) != tc.wantErr {
				t.Fatalf("blockSignaturePayload() err = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && len(got) == 0 {
				t.Fatal("blockSignaturePayload() returned empty slice")
			}
		})
	}
}

func TestMalleatedP256Signature(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("hello"))
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	alt, ok := malleatedP256Signature(sig)
	if !ok {
		t.Fatal("malleatedP256Signature returned false for valid signature")
	}
	if bytes.Equal(sig, alt) {
		t.Fatal("malleated signature equals original")
	}
	if !ecdsa.VerifyASN1(&priv.PublicKey, digest[:], alt) {
		t.Fatal("malleated signature failed verification")
	}
	back, ok := malleatedP256Signature(alt)
	if !ok || !bytes.Equal(back, sig) {
		t.Fatal("double malleation did not return original signature")
	}

	if _, ok := malleatedP256Signature([]byte("not-der")); ok {
		t.Fatal("accepted invalid DER bytes")
	}
}

func TestParsePublicKeyAndPublicKeyFrom(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	edPK, err := PublicKeyFrom(edPub)
	if err != nil {
		t.Fatalf("PublicKeyFrom(ed25519): %v", err)
	}
	p256PK, err := PublicKeyFrom(&p256Priv.PublicKey)
	if err != nil {
		t.Fatalf("PublicKeyFrom(p256): %v", err)
	}

	tests := []struct {
		name    string
		input   string
		want    PublicKey
		wantErr bool
	}{
		{name: "ed25519 roundtrip", input: edPK.String(), want: edPK},
		{name: "secp256r1 roundtrip", input: p256PK.String(), want: p256PK},
		{name: "missing slash", input: "ed25519", wantErr: true},
		{name: "unknown algorithm", input: "rsa/" + hex.EncodeToString(edPub), wantErr: true},
		{name: "bad hex", input: "ed25519/zzzz", wantErr: true},
		{name: "short ed25519", input: "ed25519/0011", wantErr: true},
		{name: "bad secp256r1 point", input: "secp256r1/0011", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePublicKey(tc.input)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParsePublicKey(%q) err = %v, wantErr %v", tc.input, err, tc.wantErr)
			}
			if !tc.wantErr && !got.Equal(tc.want) {
				t.Fatalf("ParsePublicKey(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestSecp256r1TokenLifecycleAndRevocationIds(t *testing.T) {
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	builder := NewBuilderWithSigner(rootKey)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "right", IDs: []Term{String("file1"), String("read")}}}); err != nil {
		t.Fatal(err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	bb := tok.CreateBlock()
	if err := bb.AddCheck(Check{
		Kind: CheckKindOne,
		Queries: []Rule{{
			Body: []Predicate{{Name: "right", IDs: []Term{String("file1"), String("read")}}},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	tok, err = tok.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	// RevocationIds returns all original signatures first in block order,
	// followed by the malleated (r, n - s) ECDSA forms in block order.
	revIDs := tok.RevocationIds()
	if len(revIDs) != 4 {
		t.Fatalf("len(RevocationIds) = %d, want 4", len(revIDs))
	}
	sig0 := tok.container.Authority.Signature
	sig1 := tok.container.Blocks[0].Signature
	alt0, ok0 := malleatedP256Signature(sig0)
	alt1, ok1 := malleatedP256Signature(sig1)
	if !ok0 || !ok1 {
		t.Fatal("expected valid malleated P-256 signatures")
	}
	wantIDs := [][]byte{sig0, sig1, alt0, alt1}
	for i, want := range wantIDs {
		if !bytes.Equal(revIDs[i], want) {
			t.Fatalf("RevocationIds()[%d] = %x, want %x", i, revIDs[i], want)
		}
	}

	sealed, err := tok.Seal(rand.Reader)
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	raw, err := sealed.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	parsed, err := Unmarshal(raw)
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}

	auth, err := parsed.AuthorizerFrom(&rootKey.PublicKey)
	if err != nil {
		t.Fatalf("AuthorizerFrom: %v", err)
	}
	auth.AddPolicy(DefaultAllowPolicy)
	if err := auth.Authorize(); err != nil {
		t.Fatalf("Authorize: %v", err)
	}

	// AuthorizerFrom also accepts a parsed biscuit.PublicKey directly.
	rootPK, err := PublicKeyFrom(&rootKey.PublicKey)
	if err != nil {
		t.Fatalf("PublicKeyFrom: %v", err)
	}
	authFromPK, err := parsed.AuthorizerFrom(rootPK)
	if err != nil {
		t.Fatalf("AuthorizerFrom(biscuit.PublicKey): %v", err)
	}
	authFromPK.AddPolicy(DefaultAllowPolicy)
	if err := authFromPK.Authorize(); err != nil {
		t.Fatalf("Authorize(biscuit.PublicKey): %v", err)
	}

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.AuthorizerFrom(&otherKey.PublicKey); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("AuthorizerFrom(wrong key) err = %v, want %v", err, ErrInvalidSignature)
	}
}

func TestPublicKeyFromValidation(t *testing.T) {
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		pub       crypto.PublicKey
		wantErrIs error
	}{
		{name: "nil interface", pub: nil, wantErrIs: ErrUnsupportedAlgorithm},
		{name: "short ed25519", pub: ed25519.PublicKey{1, 2, 3}, wantErrIs: ErrInvalidKeySize},
		{name: "nil ecdsa pointer", pub: (*ecdsa.PublicKey)(nil), wantErrIs: ErrInvalidKeySize},
		{name: "p384 unsupported", pub: &p384.PublicKey, wantErrIs: ErrUnsupportedAlgorithm},
		{name: "nil coordinates", pub: &ecdsa.PublicKey{Curve: elliptic.P256()}, wantErrIs: ErrInvalidKeySize},
		{name: "infinity point", pub: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(0), Y: big.NewInt(0)}, wantErrIs: ErrInvalidKeySize},
		{name: "off-curve point", pub: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, wantErrIs: ErrInvalidKeySize},
		{name: "nil PublicKey pointer", pub: (*PublicKey)(nil), wantErrIs: ErrInvalidKeySize},
		{name: "short biscuit.PublicKey", pub: PublicKey{Algorithm: pb.PublicKey_Ed25519, Key: []byte{1, 2}}, wantErrIs: ErrInvalidKeySize},
		{name: "bad P-256 biscuit.PublicKey", pub: PublicKey{Algorithm: pb.PublicKey_SECP256R1, Key: []byte{0x02, 0x01}}, wantErrIs: ErrInvalidKeySize},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := PublicKeyFrom(tc.pub); !errors.Is(err, tc.wantErrIs) {
				t.Fatalf("PublicKeyFrom() err = %v, want errors.Is %v", err, tc.wantErrIs)
			}
		})
	}

	// Valid biscuit.PublicKey value and pointer round-trip cleanly.
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPK, err := PublicKeyFrom(edPub)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []crypto.PublicKey{edPK, &edPK} {
		got, err := PublicKeyFrom(candidate)
		if err != nil || !got.Equal(edPK) {
			t.Fatalf("PublicKeyFrom(%T) = (%v, %v), want (%v, nil)", candidate, got, err, edPK)
		}
	}
}

func TestFromDatalogScopeOutOfRange(t *testing.T) {
	tbl := datalog.NewPublicKeyTable()
	tbl.Insert(datalog.PublicKey{Algorithm: pb.PublicKey_Ed25519, Key: make([]byte, ed25519.PublicKeySize)})

	if _, err := fromDatalogScope(tbl, datalog.Scope{
		Type:                datalog.ScopePublicKey,
		PublicKeyTableIndex: 1 << 63,
	}); err == nil {
		t.Fatal("fromDatalogScope accepted high-bit out-of-range index")
	}
}

func TestAuthorityExternalSignatureRejected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := NewBuilder(priv).Build()
	if err != nil {
		t.Fatal(err)
	}
	edAlg := pb.PublicKey_Ed25519
	tok.container.Authority.ExternalSignature = &pb.ExternalSignature{
		Signature: make([]byte, ed25519.SignatureSize),
		PublicKey: &pb.PublicKey{Algorithm: &edAlg, Key: pub},
	}

	if _, err := tok.Authorizer(pub); err == nil {
		t.Fatal("Authorizer accepted authority block with ExternalSignature")
	}
	raw, err := tok.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unmarshal(raw); err == nil {
		t.Fatal("Unmarshal accepted authority block with ExternalSignature")
	}
}

func TestPublicKeyTableOverlapRejected(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := PublicKeyFrom(pub)
	if err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(priv)
	b.AddAuthorityScope(TrustingPublicKey(pk))
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}

	// Manually craft a block that re-declares the same public key.
	dupBlock := NewBlockBuilder(defaultSymbolTable).(*blockBuilder)
	dupBlock.AddScope(TrustingPublicKey(pk))
	if _, err := tok.Append(rand.Reader, dupBlock.Build()); !errors.Is(err, ErrPublicKeyTableOverlap) {
		t.Fatalf("Append overlapping public key err = %v, want %v", err, ErrPublicKeyTableOverlap)
	}

	// Duplicate public key inside a single serialized block must fail Unmarshal.
	edAlg := pb.PublicKey_Ed25519
	pbBlk := &pb.Block{
		Version: proto.Uint32(MinSchemaVersion),
		PublicKeys: []*pb.PublicKey{
			{Algorithm: &edAlg, Key: pub},
			{Algorithm: &edAlg, Key: pub},
		},
	}
	if _, err := protoBlockToTokenBlock(pbBlk); !errors.Is(err, ErrPublicKeyTableOverlap) {
		t.Fatalf("protoBlockToTokenBlock duplicate key err = %v, want %v", err, ErrPublicKeyTableOverlap)
	}
}

func TestScopeBuilderAndAuthorizerMethods(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(priv)
	b.AddAuthorityScope(TrustingAuthority())
	if err := b.AddAuthorityFact(Fact{Predicate{Name: "a", IDs: []Term{Integer(1)}}}); err != nil {
		t.Fatal(err)
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}

	bb := tok.CreateBlock()
	bb.AddScope(TrustingPrevious())
	if err := bb.AddFact(Fact{Predicate{Name: "b", IDs: []Term{Integer(2)}}}); err != nil {
		t.Fatal(err)
	}
	if err := bb.AddCheck(Check{
		Kind: CheckKindOne,
		Queries: []Rule{{
			Body: []Predicate{
				{Name: "a", IDs: []Term{Integer(1)}},
				{Name: "b", IDs: []Term{Integer(2)}},
			},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	tok, err = tok.Append(rand.Reader, bb.Build())
	if err != nil {
		t.Fatal(err)
	}

	auth, err := tok.Authorizer(pub)
	if err != nil {
		t.Fatal(err)
	}
	auth.AddScope(TrustingAuthority())
	auth.AddRule(Rule{
		Head: Predicate{Name: "derived", IDs: []Term{Variable("x")}},
		Body: []Predicate{{Name: "a", IDs: []Term{Variable("x")}}},
	})
	auth.AddPolicy(Policy{
		Kind: PolicyKindAllow,
		Queries: []Rule{{
			Body: []Predicate{{Name: "derived", IDs: []Term{Integer(1)}}},
		}},
	})

	// PrintWorld must not mutate authorizer symbols or publicKeys.
	a := auth.(*authorizer)
	symsBefore := slices.Clone(*a.symbols)
	pksBefore := slices.Clone(*a.publicKeys)
	if world := auth.PrintWorld(); world == "" {
		t.Fatal("PrintWorld returned empty string")
	}
	if !slices.Equal(symsBefore, *a.symbols) {
		t.Fatalf("PrintWorld mutated symbols: got %v, want %v", *a.symbols, symsBefore)
	}
	if !slices.EqualFunc(pksBefore, *a.publicKeys, datalog.PublicKey.Equal) {
		t.Fatalf("PrintWorld mutated publicKeys: got %v, want %v", *a.publicKeys, pksBefore)
	}

	if err := auth.Authorize(); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
}

func TestRevocationIdsMixedAlgorithms(t *testing.T) {
	// Simulate an Ed25519-signed authority block whose NextKey is P-256, followed
	// by a P-256-signed block 1 (same shape as test036_secp256r1.bc).
	edSig := make([]byte, ed25519.SignatureSize)
	for i := range edSig {
		edSig[i] = byte(i + 1)
	}
	p256Priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("block1"))
	p256Sig, err := ecdsa.SignASN1(rand.Reader, p256Priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	alt1, ok := malleatedP256Signature(p256Sig)
	if !ok {
		t.Fatal("malleatedP256Signature failed")
	}

	p256Alg := pb.PublicKey_SECP256R1
	edAlg := pb.PublicKey_Ed25519
	b := &Biscuit{
		container: &pb.Biscuit{
			Authority: &pb.SignedBlock{
				Signature: edSig,
				NextKey:   &pb.PublicKey{Algorithm: &p256Alg},
			},
			Blocks: []*pb.SignedBlock{
				{
					Signature: p256Sig,
					NextKey:   &pb.PublicKey{Algorithm: &edAlg},
				},
			},
		},
	}

	revIDs := b.RevocationIds()
	want := [][]byte{edSig, p256Sig, alt1}
	if len(revIDs) != len(want) {
		t.Fatalf("len(RevocationIds) = %d, want %d", len(revIDs), len(want))
	}
	for i := range want {
		if !bytes.Equal(revIDs[i], want[i]) {
			t.Fatalf("RevocationIds()[%d] = %x, want %x", i, revIDs[i], want[i])
		}
	}
}
