// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto"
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

// The flow of the spec: the holder issues a request, the third party signs a
// block for it, the holder appends it; rules see its facts only when they
// trust the third party's key.
func TestThirdPartyBlock(t *testing.T) {
	ecKey := mustGenerateP256(t)
	edPub, edPriv := mustGenerateEd25519(t)

	for _, tc := range []struct {
		name    string
		private crypto.Signer
		public  crypto.PublicKey
	}{
		{"ed25519", edPriv, edPub},
		{"secp256r1", ecKey, &ecKey.PublicKey},
		{"opaque secp256r1 MessageSigner", &opaqueMessageSigner{inner: ecKey}, &ecKey.PublicKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publicRoot, privateRoot := mustGenerateEd25519(t)
			thirdPartyPublic := tc.public
			trust, err := TrustingPublicKey(thirdPartyPublic)
			if err != nil {
				t.Fatalf("TrustingPublicKey: %v", err)
			}

			builder := NewBuilder(privateRoot)
			if err := builder.AddAuthorityFact(Fact{Predicate{Name: "right", IDs: []Term{String("read")}}}); err != nil {
				t.Fatalf("AddAuthorityFact: %v", err)
			}
			if err := builder.AddAuthorityCheck(Check{Queries: []Rule{{
				Head:   Predicate{Name: "query"},
				Body:   []Predicate{{Name: "group", IDs: []Term{String("admin")}}},
				Scopes: []Scope{trust},
			}}}); err != nil {
				t.Fatalf("AddAuthorityCheck: %v", err)
			}
			token, err := builder.Build()
			if err != nil {
				t.Fatalf("Build: %v", err)
			}

			// Holder side: the request travels serialized.
			request, err := token.ThirdPartyRequest()
			if err != nil {
				t.Fatalf("ThirdPartyRequest: %v", err)
			}
			requestBytes, err := request.Serialize()
			if err != nil {
				t.Fatalf("request.Serialize: %v", err)
			}

			// Third party side: a block with its own symbols, signed with its key.
			request, err = UnmarshalThirdPartyBlockRequest(requestBytes)
			if err != nil {
				t.Fatalf("UnmarshalThirdPartyBlockRequest: %v", err)
			}
			blockBuilder := NewThirdPartyBlockBuilder()
			if err := blockBuilder.AddFact(Fact{Predicate{Name: "group", IDs: []Term{String("admin")}}}); err != nil {
				t.Fatalf("AddFact: %v", err)
			}
			if err := blockBuilder.AddCheck(Check{Queries: []Rule{{
				Head: Predicate{Name: "query"},
				Body: []Predicate{{Name: "right", IDs: []Term{String("read")}}},
			}}}); err != nil {
				t.Fatalf("AddCheck: %v", err)
			}
			contents, err := request.CreateBlock(tc.private, blockBuilder)
			if err != nil {
				t.Fatalf("CreateBlock: %v", err)
			}
			contentsBytes, err := contents.Serialize()
			if err != nil {
				t.Fatalf("contents.Serialize: %v", err)
			}

			// Holder side again.
			contents, err = UnmarshalThirdPartyBlockContents(contentsBytes)
			if err != nil {
				t.Fatalf("UnmarshalThirdPartyBlockContents: %v", err)
			}
			appended, err := token.AppendThirdPartyBlock(nil, thirdPartyPublic, contents)
			if err != nil {
				t.Fatalf("AppendThirdPartyBlock: %v", err)
			}
			if !slices.Equal(*token.symbols, *appended.symbols) {
				t.Fatalf("third-party block mutated token symbols: got %v, want %v", *appended.symbols, *token.symbols)
			}
			if appended.blocks[0].version != 5 || appended.blocks[0].externalKey == nil {
				t.Fatalf("block 0 version=%d externalKey=%v", appended.blocks[0].version, appended.blocks[0].externalKey)
			}

			deser, err := Unmarshal(mustSerialize(t, appended))
			if err != nil {
				t.Fatalf("Unmarshal: %v", err)
			}
			if !strings.Contains(deser.Code()[0], `group("admin")`) {
				t.Fatalf("Code[0] missing group fact:\n%s", deser.Code()[0])
			}

			ab, err := deser.AuthorizerFrom(RootKey(publicRoot))
			if err != nil {
				t.Fatalf("AuthorizerFrom: %v", err)
			}
			ab.AddPolicy(DefaultAllowPolicy)
			if err := ab.Authorize(); err != nil {
				t.Fatalf("Authorize: %v", err)
			}
			if !strings.Contains(ab.PrintWorld(), "// origin: [1]\ngroup(\"admin\");") {
				t.Fatalf("PrintWorld missing origin [1] fact:\n%s", ab.PrintWorld())
			}

			// A policy trusting the key sees the third-party fact; without it, not.
			query := Rule{Head: Predicate{Name: "query"}, Body: []Predicate{{Name: "group", IDs: []Term{String("admin")}}}}
			ab, err = deser.AuthorizerFrom(RootKey(publicRoot))
			if err != nil {
				t.Fatalf("AuthorizerFrom: %v", err)
			}
			ab.AddPolicy(Policy{Kind: PolicyKindAllow, Queries: []Rule{query}})
			if err := ab.Authorize(); !errors.Is(err, ErrNoMatchingPolicy) {
				t.Fatalf("untrusted policy = %v, want %v", err, ErrNoMatchingPolicy)
			}

			trusted := query
			trusted.Scopes = []Scope{trust}
			ab, err = deser.AuthorizerFrom(RootKey(publicRoot))
			if err != nil {
				t.Fatalf("AuthorizerFrom: %v", err)
			}
			ab.AddPolicy(Policy{Kind: PolicyKindAllow, Queries: []Rule{trusted}})
			if err := ab.Authorize(); err != nil {
				t.Fatalf("trusted policy = %v, want nil", err)
			}

			// The block is bound to the token it was requested for.
			otherToken, err := NewBuilder(privateRoot).Build()
			if err != nil {
				t.Fatalf("Build otherToken: %v", err)
			}
			if _, err = otherToken.AppendThirdPartyBlock(nil, thirdPartyPublic, contents); err == nil || !strings.Contains(err.Error(), "invalid external signature") {
				t.Fatalf("replay on other token = %v, want invalid external signature", err)
			}

			// And to the key the holder expects.
			otherPub, _ := mustGenerateEd25519(t)
			if _, err = token.AppendThirdPartyBlock(nil, otherPub, contents); err == nil || !strings.Contains(err.Error(), "third-party block signed by") {
				t.Fatalf("wrong expected key = %v, want third-party block signed by", err)
			}

			// A builder made from the token would use the token's symbol table.
			if _, err = request.CreateBlock(tc.private, token.CreateBlock()); err == nil || !strings.Contains(err.Error(), "NewThirdPartyBlockBuilder") {
				t.Fatalf("CreateBlock with token builder = %v, want NewThirdPartyBlockBuilder error", err)
			}

			// A tampered payload fails verification.
			tampered := *contents
			tampered.payload = slices.Clone(contents.payload)
			tampered.payload[len(tampered.payload)-1] ^= 0xff
			if _, err = token.AppendThirdPartyBlock(nil, thirdPartyPublic, &tampered); err == nil {
				t.Fatal("AppendThirdPartyBlock accepted tampered payload")
			}

			// Sealed tokens reject ThirdPartyRequest and AppendThirdPartyBlock.
			sealed, err := token.Seal(rand.Reader)
			if err != nil {
				t.Fatalf("Seal: %v", err)
			}
			if _, err = sealed.ThirdPartyRequest(); err == nil {
				t.Fatal("ThirdPartyRequest on sealed token succeeded")
			}
			if _, err = sealed.AppendThirdPartyBlock(nil, thirdPartyPublic, contents); err == nil {
				t.Fatal("AppendThirdPartyBlock on sealed token succeeded")
			}
		})
	}
}

// A third-party block's public keys and symbols are its own: the same key
// in the token table and in the block table resolves independently.
func TestThirdPartyBlockIsolatedTables(t *testing.T) {
	publicRoot, privateRoot := mustGenerateEd25519(t)
	pub1, priv1 := mustGenerateEd25519(t)
	pub2, priv2 := mustGenerateEd25519(t)
	trust1, err := TrustingPublicKey(pub1)
	if err != nil {
		t.Fatalf("TrustingPublicKey(pub1): %v", err)
	}
	trust2, err := TrustingPublicKey(pub2)
	if err != nil {
		t.Fatalf("TrustingPublicKey(pub2): %v", err)
	}

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "query", IDs: []Term{Integer(0)}}}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	token, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	appendThirdParty := func(token *Biscuit, priv ed25519.PrivateKey, pub ed25519.PublicKey, block func(BlockBuilder)) *Biscuit {
		t.Helper()
		request, err := token.ThirdPartyRequest()
		if err != nil {
			t.Fatalf("ThirdPartyRequest: %v", err)
		}
		bb := NewThirdPartyBlockBuilder()
		block(bb)
		contents, err := request.CreateBlock(priv, bb)
		if err != nil {
			t.Fatalf("CreateBlock: %v", err)
		}
		next, err := token.AppendThirdPartyBlock(nil, pub, contents)
		if err != nil {
			t.Fatalf("AppendThirdPartyBlock: %v", err)
		}
		return next
	}

	// Block 1 (key 1): query(1), and a rule trusting key 2 that joins with block 2.
	token = appendThirdParty(token, priv1, pub1, func(bb BlockBuilder) {
		if err := bb.AddFact(Fact{Predicate{Name: "query", IDs: []Term{Integer(1)}}}); err != nil {
			t.Fatalf("AddFact: %v", err)
		}
		if err := bb.AddRule(Rule{
			Head:   Predicate{Name: "query", IDs: []Term{Integer(1), Integer(2)}},
			Body:   []Predicate{{Name: "query", IDs: []Term{Integer(1)}}, {Name: "query", IDs: []Term{Integer(2)}}},
			Scopes: []Scope{trust2},
		}); err != nil {
			t.Fatalf("AddRule: %v", err)
		}
	})
	// Block 2 (key 2): query(2), with a check trusting key 1.
	token = appendThirdParty(token, priv2, pub2, func(bb BlockBuilder) {
		if err := bb.AddFact(Fact{Predicate{Name: "query", IDs: []Term{Integer(2)}}}); err != nil {
			t.Fatalf("AddFact: %v", err)
		}
		if err := bb.AddCheck(Check{Queries: []Rule{{
			Head:   Predicate{Name: "query"},
			Body:   []Predicate{{Name: "query", IDs: []Term{Integer(1)}}},
			Scopes: []Scope{trust1},
		}}}); err != nil {
			t.Fatalf("AddCheck: %v", err)
		}
	})
	// Block 3 (first party): a check trusting both keys.
	block3 := token.CreateBlock()
	if err := block3.AddCheck(Check{Queries: []Rule{{
		Head:   Predicate{Name: "query"},
		Body:   []Predicate{{Name: "query", IDs: []Term{Integer(1), Integer(2)}}},
		Scopes: []Scope{trust1, trust2},
	}}}); err != nil {
		t.Fatalf("AddCheck: %v", err)
	}
	token, err = token.Append(rand.Reader, block3.Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	if !slices.EqualFunc(token.publicKeys, publicKeyTable{trust1.PublicKey, trust2.PublicKey}, datalog.PublicKey.Equal) {
		t.Fatalf("token.publicKeys = %v", token.publicKeys)
	}

	deser, err := Unmarshal(mustSerialize(t, token))
	if err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if !slices.EqualFunc(deser.blocks[0].publicKeys, []datalog.PublicKey{trust2.PublicKey}, datalog.PublicKey.Equal) ||
		!slices.EqualFunc(deser.blocks[1].publicKeys, []datalog.PublicKey{trust1.PublicKey}, datalog.PublicKey.Equal) ||
		!slices.EqualFunc(deser.blocks[2].publicKeys, []datalog.PublicKey{trust1.PublicKey, trust2.PublicKey}, datalog.PublicKey.Equal) {
		t.Fatalf("unexpected block public keys: %v, %v, %v", deser.blocks[0].publicKeys, deser.blocks[1].publicKeys, deser.blocks[2].publicKeys)
	}

	ab, err := deser.AuthorizerFrom(RootKey(publicRoot))
	if err != nil {
		t.Fatalf("AuthorizerFrom: %v", err)
	}
	ab.AddPolicy(DefaultAllowPolicy)
	if err := ab.Authorize(); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	if !strings.Contains(ab.PrintWorld(), "// origin: [1, 2]\nquery(1, 2);") {
		t.Fatalf("PrintWorld missing derived cross-block fact:\n%s", ab.PrintWorld())
	}
}

// Unmarshal refuses invalid third-party signed blocks before verification.
func TestUnmarshalRejectsInvalidSignedBlocks(t *testing.T) {
	_, privateRoot := mustGenerateEd25519(t)
	thirdPartyPublic, thirdPartyPrivate := mustGenerateEd25519(t)

	token, err := NewBuilder(privateRoot).Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	request, err := token.ThirdPartyRequest()
	if err != nil {
		t.Fatalf("ThirdPartyRequest: %v", err)
	}
	contents, err := request.CreateBlock(thirdPartyPrivate, NewThirdPartyBlockBuilder())
	if err != nil {
		t.Fatalf("CreateBlock: %v", err)
	}
	token, err = token.AppendThirdPartyBlock(nil, thirdPartyPublic, contents)
	if err != nil {
		t.Fatalf("AppendThirdPartyBlock: %v", err)
	}
	if _, err := Unmarshal(mustSerialize(t, token)); err != nil {
		t.Fatalf("Unmarshal valid token: %v", err)
	}

	for _, tc := range []struct {
		name   string
		tamper func(*pb.Biscuit)
		want   string
	}{
		{
			name:   "external signature on the authority block",
			tamper: func(c *pb.Biscuit) { c.Authority.ExternalSignature = c.Blocks[0].ExternalSignature },
			want:   "the authority block cannot carry an external signature",
		},
		{
			name:   "third-party block with a v0 signature",
			tamper: func(c *pb.Biscuit) { c.Blocks[0].Version = nil },
			want:   "third-party blocks require block signature version 1, got 0",
		},
		{
			name:   "unknown signature version",
			tamper: func(c *pb.Biscuit) { c.Authority.Version = proto.Uint32(2) },
			want:   "unsupported signature payload version 2",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			container := proto.Clone(token.container).(*pb.Biscuit)
			tc.tamper(container)
			serialized, err := proto.Marshal(container)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if _, err = Unmarshal(serialized); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Unmarshal(%s) = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}
}

// The scopes of the authorizer are the default of its rules as well as of its
// checks and policies, in whatever order they are added: AddAuthorizer adds
// the rules of the block before its scopes.
func TestAuthorizerScopesApplyToItsRules(t *testing.T) {
	publicRoot, privateRoot := mustGenerateEd25519(t)
	thirdPartyPublic, thirdPartyPrivate := mustGenerateEd25519(t)
	trust, err := TrustingPublicKey(thirdPartyPublic)
	if err != nil {
		t.Fatalf("TrustingPublicKey: %v", err)
	}

	token, err := NewBuilder(privateRoot).Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	request, err := token.ThirdPartyRequest()
	if err != nil {
		t.Fatalf("ThirdPartyRequest: %v", err)
	}
	block := NewThirdPartyBlockBuilder()
	if err := block.AddFact(Fact{Predicate{Name: "group", IDs: []Term{String("admin")}}}); err != nil {
		t.Fatalf("AddFact: %v", err)
	}
	contents, err := request.CreateBlock(thirdPartyPrivate, block)
	if err != nil {
		t.Fatalf("CreateBlock: %v", err)
	}
	token, err = token.AppendThirdPartyBlock(nil, thirdPartyPublic, contents)
	if err != nil {
		t.Fatalf("AppendThirdPartyBlock: %v", err)
	}

	authorize := func(scopes ...Scope) error {
		authorizer, err := token.AuthorizerFrom(RootKey(publicRoot))
		if err != nil {
			t.Fatalf("AuthorizerFrom: %v", err)
		}
		authorizer.AddAuthorizer(ParsedAuthorizer{
			Block: ParsedBlock{
				Rules: []Rule{{
					Head: Predicate{Name: "is_admin", IDs: []Term{Bool(true)}},
					Body: []Predicate{{Name: "group", IDs: []Term{String("admin")}}},
				}},
				Scopes: scopes,
			},
			Policies: []Policy{{Kind: PolicyKindAllow, Queries: []Rule{{
				Head: Predicate{Name: "query"},
				Body: []Predicate{{Name: "is_admin", IDs: []Term{Bool(true)}}},
			}}}},
		})
		return authorizer.Authorize()
	}

	if err := authorize(); !errors.Is(err, ErrNoMatchingPolicy) {
		t.Fatalf("authorize without scope = %v, want %v", err, ErrNoMatchingPolicy)
	}
	if err := authorize(trust); err != nil {
		t.Fatalf("authorize with trust scope = %v, want nil", err)
	}
}

// A block may refer to the default symbols, to the symbols of the blocks
// before it and to its own. A symbol that only a later block defines is
// refused: that block would decide what the earlier one means.
func TestUnmarshalRejectsUnknownSymbols(t *testing.T) {
	_, privateRoot := mustGenerateEd25519(t)
	check := Check{Queries: []Rule{{
		Head: Predicate{Name: "query"},
		Body: []Predicate{{Name: "resource", IDs: []Term{String("file2")}}},
	}}}

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "right", IDs: []Term{String("file1"), String("read")}}}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	token, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	for range 2 {
		block := token.CreateBlock()
		if err := block.AddCheck(check); err != nil {
			t.Fatalf("AddCheck: %v", err)
		}
		token, err = token.Append(rand.Reader, block.Build())
		if err != nil {
			t.Fatalf("Append: %v", err)
		}
	}
	if !slices.Equal(*token.blocks[0].symbols, datalog.SymbolTable{"file2"}) || len(*token.blocks[1].symbols) != 0 {
		t.Fatalf("unexpected block symbols: %v, %v", *token.blocks[0].symbols, *token.blocks[1].symbols)
	}

	unmarshal := func(container *pb.Biscuit) error {
		serialized, err := proto.Marshal(container)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		_, err = Unmarshal(serialized)
		return err
	}
	if err := unmarshal(token.container); err != nil {
		t.Fatalf("unmarshal valid: %v", err)
	}

	container := proto.Clone(token.container).(*pb.Biscuit)
	editSignedBlock(t, container.Blocks[0], func(b *pb.Block) { b.Symbols = nil })
	editSignedBlock(t, container.Blocks[1], func(b *pb.Block) { b.Symbols = []string{"file2"} })
	if err := unmarshal(container); !errors.Is(err, ErrMissingSymbols) || !strings.Contains(err.Error(), "unknown symbol 1025") {
		t.Fatalf("moved symbol = %v, want ErrMissingSymbols / unknown symbol 1025", err)
	}

	thirdPartyPublic, thirdPartyPrivate := mustGenerateEd25519(t)
	request, err := token.ThirdPartyRequest()
	if err != nil {
		t.Fatalf("ThirdPartyRequest: %v", err)
	}
	block := NewThirdPartyBlockBuilder()
	if err := block.AddFact(Fact{Predicate{Name: "group", IDs: []Term{String("staff")}}}); err != nil {
		t.Fatalf("AddFact: %v", err)
	}
	contents, err := request.CreateBlock(thirdPartyPrivate, block)
	if err != nil {
		t.Fatalf("CreateBlock: %v", err)
	}
	token, err = token.AppendThirdPartyBlock(nil, thirdPartyPublic, contents)
	if err != nil {
		t.Fatalf("AppendThirdPartyBlock: %v", err)
	}
	if err := unmarshal(token.container); err != nil {
		t.Fatalf("unmarshal with third party: %v", err)
	}

	container = proto.Clone(token.container).(*pb.Biscuit)
	editSignedBlock(t, container.Blocks[2], func(b *pb.Block) { b.Symbols = nil })
	if err := unmarshal(container); !errors.Is(err, ErrMissingSymbols) || !strings.Contains(err.Error(), "unknown symbol 1024") {
		t.Fatalf("third-party missing symbol = %v, want ErrMissingSymbols / unknown symbol 1024", err)
	}
}

// A block declares only the symbols it adds to the table.
func TestUnmarshalRejectsSymbolTableOverlap(t *testing.T) {
	_, privateRoot := mustGenerateEd25519(t)
	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "right", IDs: []Term{String("file1")}}}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	token, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	block := token.CreateBlock()
	if err := block.AddCheck(Check{Queries: []Rule{{
		Head: Predicate{Name: "query"},
		Body: []Predicate{{Name: "resource", IDs: []Term{String("file2"), String("file3")}}},
	}}}); err != nil {
		t.Fatalf("AddCheck: %v", err)
	}
	token, err = token.Append(rand.Reader, block.Build())
	if err != nil {
		t.Fatalf("Append: %v", err)
	}

	thirdPartyPublic, thirdPartyPrivate := mustGenerateEd25519(t)
	request, err := token.ThirdPartyRequest()
	if err != nil {
		t.Fatalf("ThirdPartyRequest: %v", err)
	}
	thirdParty := NewThirdPartyBlockBuilder()
	if err := thirdParty.AddFact(Fact{Predicate{Name: "group", IDs: []Term{String("staff")}}}); err != nil {
		t.Fatalf("AddFact: %v", err)
	}
	contents, err := request.CreateBlock(thirdPartyPrivate, thirdParty)
	if err != nil {
		t.Fatalf("CreateBlock: %v", err)
	}
	token, err = token.AppendThirdPartyBlock(nil, thirdPartyPublic, contents)
	if err != nil {
		t.Fatalf("AppendThirdPartyBlock: %v", err)
	}

	unmarshal := func(edit func(*pb.Biscuit)) (*Biscuit, error) {
		container := proto.Clone(token.container).(*pb.Biscuit)
		edit(container)
		serialized, err := proto.Marshal(container)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return Unmarshal(serialized)
	}
	if _, err := unmarshal(func(*pb.Biscuit) {}); err != nil {
		t.Fatalf("unmarshal valid: %v", err)
	}

	for _, tc := range []struct {
		desc    string
		block   func(*pb.Biscuit) *pb.SignedBlock
		symbols []string
		overlap string
	}{
		{
			desc:    "default symbol in the authority block",
			block:   func(c *pb.Biscuit) *pb.SignedBlock { return c.Authority },
			symbols: []string{"right", "file1"},
			overlap: "right",
		},
		{
			desc:    "symbol of a block before",
			block:   func(c *pb.Biscuit) *pb.SignedBlock { return c.Blocks[0] },
			symbols: []string{"file1", "other"},
			overlap: "file1",
		},
		{
			desc:    "default symbol",
			block:   func(c *pb.Biscuit) *pb.SignedBlock { return c.Blocks[0] },
			symbols: []string{"read", "other"},
			overlap: "read",
		},
		{
			desc:    "symbol declared two times",
			block:   func(c *pb.Biscuit) *pb.SignedBlock { return c.Blocks[0] },
			symbols: []string{"other", "other"},
			overlap: "other",
		},
		{
			desc:    "symbol declared two times in a third-party block",
			block:   func(c *pb.Biscuit) *pb.SignedBlock { return c.Blocks[1] },
			symbols: []string{"staff", "staff"},
			overlap: "staff",
		},
		{
			desc:    "default symbol in a third-party block",
			block:   func(c *pb.Biscuit) *pb.SignedBlock { return c.Blocks[1] },
			symbols: []string{"group", "staff"},
			overlap: "group",
		},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			_, err := unmarshal(func(c *pb.Biscuit) {
				editSignedBlock(t, tc.block(c), func(b *pb.Block) { b.Symbols = tc.symbols })
			})
			if !errors.Is(err, ErrSymbolTableOverlap) || !strings.Contains(err.Error(), tc.overlap) {
				t.Fatalf("Unmarshal(%s) = %v, want ErrSymbolTableOverlap containing %q", tc.desc, err, tc.overlap)
			}
		})
	}

	// A third-party block has its own table: it may declare a symbol of the token.
	if _, err := unmarshal(func(c *pb.Biscuit) {
		editSignedBlock(t, c.Blocks[1], func(b *pb.Block) { b.Symbols = []string{"file1"} })
	}); err != nil {
		t.Fatalf("third-party declaring token symbol = %v, want nil", err)
	}
}

// A third-party block has its own symbol table: the same index is another
// string than in the table of the token.
func TestGetBlockIDThirdParty(t *testing.T) {
	_, privateRoot, _ := ed25519.GenerateKey(rand.Reader)
	thirdPartyPublic, thirdPartyPrivate, _ := ed25519.GenerateKey(rand.Reader)
	user := func(name string) Fact {
		return Fact{Predicate{Name: "user", IDs: []Term{String(name)}}}
	}

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "owner", IDs: []Term{String("alice")}}}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	token, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	request, err := token.ThirdPartyRequest()
	if err != nil {
		t.Fatalf("ThirdPartyRequest: %v", err)
	}
	block := NewThirdPartyBlockBuilder()
	if err := block.AddFact(user("bob")); err != nil {
		t.Fatalf("AddFact: %v", err)
	}
	contents, err := request.CreateBlock(thirdPartyPrivate, block)
	if err != nil {
		t.Fatalf("CreateBlock: %v", err)
	}
	token, err = token.AppendThirdPartyBlock(nil, thirdPartyPublic, contents)
	if err != nil {
		t.Fatalf("AppendThirdPartyBlock: %v", err)
	}

	idx, err := token.GetBlockID(user("bob"))
	if err != nil {
		t.Fatalf("GetBlockID(user(\"bob\")) = %v", err)
	}
	if idx != 1 {
		t.Fatalf("GetBlockID(user(\"bob\")) = %d, want 1", idx)
	}
	if _, err := token.GetBlockID(user("alice")); !errors.Is(err, ErrFactNotFound) {
		t.Fatalf("GetBlockID(user(\"alice\")) = %v, want %v", err, ErrFactNotFound)
	}
}
