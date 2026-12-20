// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

func mustSerialize(t *testing.T, b *Biscuit) []byte {
	t.Helper()
	raw, err := b.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	return raw
}

func TestPublicKeyParse(t *testing.T) {
	pub, _ := mustGenerateEd25519(t)
	key, err := PublicKeyFrom(pub)
	if err != nil {
		t.Fatalf("PublicKeyFrom: %v", err)
	}
	parsed, err := ParsePublicKey(key.String())
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if !key.Equal(parsed) {
		t.Fatalf("ParsePublicKey = %v, want %v", parsed, key)
	}

	// A scope holds its key as data, as in biscuit-rust: the bytes do not
	// have to be a key of the algorithm.
	short, err := ParsePublicKey("ed25519/abcd")
	if err != nil {
		t.Fatalf("ParsePublicKey(short): %v", err)
	}
	want := PublicKey{Algorithm: datalog.AlgorithmEd25519, Key: []byte{0xab, 0xcd}}
	if !short.Equal(want) {
		t.Fatalf("ParsePublicKey(short) = %v, want %v", short, want)
	}
	if _, err = ParsePublicKey("ed25519/xyz"); err == nil || !strings.Contains(err.Error(), "invalid public key") {
		t.Fatalf("ParsePublicKey(bad hex) = %v, want invalid public key", err)
	}
	if _, err = ParsePublicKey("nokey"); err == nil || !strings.Contains(err.Error(), "expected algorithm/hex") {
		t.Fatalf("ParsePublicKey(nokey) = %v, want expected algorithm/hex", err)
	}
}

// A block of biscuit-rust can carry a scope key that is not a key of its
// algorithm: the block is read, and the key is the key of no block.
func TestScopeKeyIsData(t *testing.T) {
	_, privateRoot := mustGenerateEd25519(t)
	key, err := ParsePublicKey("secp256r1/0102")
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityCheck(Check{Queries: []Rule{{
		Head:   Predicate{Name: "query"},
		Body:   []Predicate{{Name: "group", IDs: []Term{String("admin")}}},
		Scopes: []Scope{{Kind: ScopePublicKey, PublicKey: key}},
	}}}); err != nil {
		t.Fatalf("AddAuthorityCheck: %v", err)
	}
	token, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	deser, err := Unmarshal(mustSerialize(t, token))
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if len(deser.publicKeys) != 1 || !deser.publicKeys[0].Equal(key) {
		t.Fatalf("publicKeys = %v, want [%v]", deser.publicKeys, key)
	}
	if !strings.Contains(deser.String(), "trusting secp256r1/0102") {
		t.Fatalf("String missing trusting clause:\n%s", deser.String())
	}

	// An algorithm that the schema does not define is not data: biscuit-rust
	// reads it as Ed25519, and the key would be equal to another key.
	for _, algorithm := range []pb.PublicKey_Algorithm{2, 100, -1} {
		_, err = protoBlockToTokenBlock(&pb.Block{
			Version:    proto.Uint32(4),
			PublicKeys: []*pb.PublicKey{{Algorithm: algorithm.Enum(), Key: []byte{1, 2}}},
		}, nil)
		if !errors.Is(err, ErrUnsupportedAlgorithm) {
			t.Fatalf("algorithm %d: got %v, want %v", algorithm, err, ErrUnsupportedAlgorithm)
		}
	}
}

// Scopes round-trip through the token: keys are interned once per token and
// blocks carry only the keys they introduce; blocks with scopes are v4.
func TestScopesRoundTrip(t *testing.T) {
	publicRoot, privateRoot := mustGenerateEd25519(t)
	pub1, _ := mustGenerateEd25519(t)
	pub2, _ := mustGenerateEd25519(t)
	trust1, err := TrustingPublicKey(pub1)
	if err != nil {
		t.Fatalf("TrustingPublicKey(pub1): %v", err)
	}
	trust2, err := TrustingPublicKey(pub2)
	if err != nil {
		t.Fatalf("TrustingPublicKey(pub2): %v", err)
	}

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityCheck(Check{Queries: []Rule{{
		Head:   Predicate{Name: "query"},
		Body:   []Predicate{{Name: "group", IDs: []Term{String("admin")}}},
		Scopes: []Scope{{Kind: ScopePrevious}, trust1},
	}}}); err != nil {
		t.Fatalf("AddAuthorityCheck: %v", err)
	}
	b1, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if b1.authority.version != 4 {
		t.Fatalf("authority version = %d, want 4", b1.authority.version)
	}
	if !slices.EqualFunc(b1.authority.publicKeys, []datalog.PublicKey{trust1.PublicKey}, datalog.PublicKey.Equal) {
		t.Fatalf("authority publicKeys = %v, want [%v]", b1.authority.publicKeys, trust1.PublicKey)
	}

	block := b1.CreateBlock()
	block.AddScope(Scope{Kind: ScopeAuthority})
	if err := block.AddRule(Rule{
		Head:   Predicate{Name: "allowed", IDs: []Term{Variable("u")}},
		Body:   []Predicate{{Name: "user", IDs: []Term{Variable("u")}}},
		Scopes: []Scope{trust1, trust2},
	}); err != nil {
		t.Fatalf("AddRule: %v", err)
	}
	b2, err := b1.Append(rand.Reader, block.Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	// trust1 is already in the token's table, only trust2 is new.
	if !slices.EqualFunc(b2.blocks[0].publicKeys, []datalog.PublicKey{trust2.PublicKey}, datalog.PublicKey.Equal) {
		t.Fatalf("block 0 publicKeys = %v, want [%v]", b2.blocks[0].publicKeys, trust2.PublicKey)
	}

	deser, err := Unmarshal(mustSerialize(t, b2))
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if !slices.EqualFunc(deser.publicKeys, publicKeyTable{trust1.PublicKey, trust2.PublicKey}, datalog.PublicKey.Equal) {
		t.Fatalf("deser publicKeys = %v", deser.publicKeys)
	}
	if !slices.EqualFunc(deser.blocks[0].scopes, []Scope{{Kind: ScopeAuthority}}, datalog.Scope.Equal) {
		t.Fatalf("block 0 scopes = %v", deser.blocks[0].scopes)
	}
	if !slices.EqualFunc(deser.blocks[0].rules[0].Scopes, []Scope{trust1, trust2}, datalog.Scope.Equal) {
		t.Fatalf("block 0 rule scopes = %v", deser.blocks[0].rules[0].Scopes)
	}
	if !slices.EqualFunc(deser.authority.checks[0].Queries[0].Scopes, []Scope{{Kind: ScopePrevious}, trust1}, datalog.Scope.Equal) {
		t.Fatalf("authority check scopes = %v", deser.authority.checks[0].Queries[0].Scopes)
	}
	if !strings.Contains(deser.String(), "trusting previous, "+trust1.PublicKey.String()) {
		t.Fatalf("String missing trusting clause:\n%s", deser.String())
	}
	if !strings.Contains(deser.Code()[0], "trusting authority;") {
		t.Fatalf("Code[0] missing block scope:\n%s", deser.Code()[0])
	}

	if _, err := deser.AuthorizerFrom(RootKey(publicRoot)); err != nil {
		t.Fatalf("AuthorizerFrom: %v", err)
	}
}

// The scopes of a parsed block go to the block it is added to, for the
// authority block as for the others.
func TestAddBlockKeepsScopes(t *testing.T) {
	_, privateRoot := mustGenerateEd25519(t)
	pub, _ := mustGenerateEd25519(t)
	trust, err := TrustingPublicKey(pub)
	if err != nil {
		t.Fatalf("TrustingPublicKey: %v", err)
	}
	parsed := ParsedBlock{
		Facts:  []Fact{{Predicate{Name: "right", IDs: []Term{String("read")}}}},
		Scopes: []Scope{trust},
	}

	builder := NewBuilder(privateRoot)
	if err := builder.AddBlock(parsed); err != nil {
		t.Fatalf("AddBlock: %v", err)
	}
	token, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if !slices.EqualFunc(token.authority.scopes, []Scope{trust}, datalog.Scope.Equal) || token.authority.version != 4 {
		t.Fatalf("authority scopes=%v version=%d", token.authority.scopes, token.authority.version)
	}

	block := token.CreateBlock()
	if err := block.AddBlock(ParsedBlock{Scopes: []Scope{{Kind: ScopePrevious}}}); err != nil {
		t.Fatalf("block.AddBlock: %v", err)
	}
	token, err = token.Append(rand.Reader, block.Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	deser, err := Unmarshal(mustSerialize(t, token))
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if !slices.EqualFunc(deser.authority.scopes, []Scope{trust}, datalog.Scope.Equal) {
		t.Fatalf("deser authority scopes = %v", deser.authority.scopes)
	}
	if !slices.EqualFunc(deser.blocks[0].scopes, []Scope{{Kind: ScopePrevious}}, datalog.Scope.Equal) {
		t.Fatalf("deser block 0 scopes = %v", deser.blocks[0].scopes)
	}
}

// A block declares only the keys the token does not have yet. Skipping a
// repeated key would number the keys after it differently from the other
// implementations, so the block is refused instead.
func TestPublicKeyTableOverlap(t *testing.T) {
	_, privateRoot := mustGenerateEd25519(t)
	pub, _ := mustGenerateEd25519(t)
	trust, err := TrustingPublicKey(pub)
	if err != nil {
		t.Fatalf("TrustingPublicKey: %v", err)
	}
	trusting := Check{Queries: []Rule{{
		Head:   Predicate{Name: "query"},
		Body:   []Predicate{{Name: "group", IDs: []Term{String("admin")}}},
		Scopes: []Scope{trust},
	}}}

	b0, err := NewBuilder(privateRoot).Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	// Both blocks are built from b0, which does not know the key: each declares it.
	first, stale := b0.CreateBlock(), b0.CreateBlock()
	if err := first.AddCheck(trusting); err != nil {
		t.Fatalf("first.AddCheck: %v", err)
	}
	if err := stale.AddCheck(trusting); err != nil {
		t.Fatalf("stale.AddCheck: %v", err)
	}

	b1, err := b0.Append(rand.Reader, first.Build())
	if err != nil {
		t.Fatalf("Append first: %v", err)
	}
	if _, err = b1.Append(rand.Reader, stale.Build()); !errors.Is(err, ErrPublicKeyTableOverlap) {
		t.Fatalf("Append stale = %v, want %v", err, ErrPublicKeyTableOverlap)
	}

	for _, tc := range []struct {
		name   string
		tamper func(*pb.Biscuit)
	}{
		{
			name: "key declared twice by a block",
			tamper: func(c *pb.Biscuit) {
				editSignedBlock(t, c.Blocks[0], func(b *pb.Block) { b.PublicKeys = append(b.PublicKeys, b.PublicKeys[0]) })
			},
		},
		{
			name: "key declared by an earlier block",
			tamper: func(c *pb.Biscuit) {
				editSignedBlock(t, c.Authority, func(b *pb.Block) { b.PublicKeys = []*pb.PublicKey{tokenPublicKeyToProtoPublicKey(trust.PublicKey)} })
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			container := proto.Clone(b1.container).(*pb.Biscuit)
			tc.tamper(container)
			serialized, err := proto.Marshal(container)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if _, err = Unmarshal(serialized); !errors.Is(err, ErrPublicKeyTableOverlap) {
				t.Fatalf("Unmarshal(%s) = %v, want %v", tc.name, err, ErrPublicKeyTableOverlap)
			}
		})
	}
}

func editSignedBlock(t *testing.T, sb *pb.SignedBlock, edit func(*pb.Block)) {
	t.Helper()
	block := new(pb.Block)
	if err := proto.Unmarshal(sb.Block, block); err != nil {
		t.Fatalf("unmarshal block: %v", err)
	}
	edit(block)
	edited, err := proto.Marshal(block)
	if err != nil {
		t.Fatalf("marshal block: %v", err)
	}
	sb.Block = edited
}

// A block's rules and checks read the authority block, the authorizer and
// their own block unless a scope says otherwise.
func TestScopesAuthorization(t *testing.T) {
	publicRoot, privateRoot := mustGenerateEd25519(t)

	b1, err := NewBuilder(privateRoot).Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	block1 := b1.CreateBlock()
	if err := block1.AddFact(Fact{Predicate{Name: "block1", IDs: []Term{Integer(1)}}}); err != nil {
		t.Fatalf("AddFact: %v", err)
	}
	b2, err := b1.Append(rand.Reader, block1.Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	authorize := func(t *testing.T, check Check) error {
		t.Helper()
		block2 := b2.CreateBlock()
		if err := block2.AddCheck(check); err != nil {
			t.Fatalf("AddCheck: %v", err)
		}
		b3, err := b2.Append(rand.Reader, block2.Build())
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
		ab, err := b3.AuthorizerFrom(RootKey(publicRoot))
		if err != nil {
			t.Fatalf("AuthorizerFrom: %v", err)
		}
		ab.AddPolicy(DefaultAllowPolicy)
		return ab.Authorize()
	}

	query := Rule{Head: Predicate{Name: "query"}, Body: []Predicate{{Name: "block1", IDs: []Term{Variable("x")}}}}

	if err := authorize(t, Check{Queries: []Rule{query}}); err == nil || !strings.Contains(err.Error(), "failed to verify block #2 check #0") {
		t.Fatalf("default scope = %v, want block #2 check #0 failure", err)
	}

	previous := query
	previous.Scopes = []Scope{{Kind: ScopePrevious}}
	if err := authorize(t, Check{Queries: []Rule{previous}}); err != nil {
		t.Fatalf("trusting previous = %v, want nil", err)
	}

	authority := query
	authority.Scopes = []Scope{{Kind: ScopeAuthority}}
	if err := authorize(t, Check{Queries: []Rule{authority}}); err == nil || !strings.Contains(err.Error(), "failed to verify block #2 check #0") {
		t.Fatalf("trusting authority = %v, want block #2 check #0 failure", err)
	}

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	trust, err := TrustingPublicKey(pub)
	if err != nil {
		t.Fatalf("TrustingPublicKey: %v", err)
	}
	keyed := query
	keyed.Scopes = []Scope{trust}
	if err := authorize(t, Check{Queries: []Rule{keyed}}); err == nil || !strings.Contains(err.Error(), "failed to verify block #2 check #0") {
		t.Fatalf("trusting unknown key = %v, want block #2 check #0 failure", err)
	}

	for _, q := range []Rule{query, previous} {
		ab, err := b2.AuthorizerFrom(RootKey(publicRoot))
		if err != nil {
			t.Fatalf("AuthorizerFrom: %v", err)
		}
		ab.AddPolicy(Policy{Kind: PolicyKindAllow, Queries: []Rule{q}})
		if err := ab.Authorize(); !errors.Is(err, ErrNoMatchingPolicy) {
			t.Fatalf("authorizer scope = %v, want %v", err, ErrNoMatchingPolicy)
		}
	}
}
