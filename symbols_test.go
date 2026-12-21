// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto/rand"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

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
}
