// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"github.com/stretchr/testify/require"
)

// The strings of the token get their symbols in the table of the authorizer
// before the strings of the authorizer, as in biscuit-rust: the facts, the
// rules, then the checks of each block. A set of strings has the order of
// the symbols, so this order decides the element that .any() sees first.
func TestAuthorizerGivesTokenSymbolsFirst(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)

	builder := NewBuilder(privateRoot)
	require.NoError(t, builder.AddAuthorityFact(Fact{Predicate{Name: "token", IDs: []Term{String("b")}}}))
	// check if token($x), $x != "c"
	require.NoError(t, builder.AddAuthorityCheck(Check{Queries: []Rule{{
		Head:        Predicate{Name: "query"},
		Body:        []Predicate{{Name: "token", IDs: []Term{Variable("x")}}},
		Expressions: []Expression{{Value{Variable("x")}, Value{String("c")}, BinaryHeterogeneousNotEqual}},
	}}}))
	token, err := builder.Build()
	require.NoError(t, err)

	a, err := token.AuthorizerFrom(RootKey(publicRoot))
	require.NoError(t, err)
	a.AddFact(Fact{Predicate{Name: "letters", IDs: []Term{Set{String("a"), String("b"), String("c")}}}})
	a.AddPolicy(DefaultAllowPolicy)
	require.NoError(t, a.Authorize())
	require.Equal(t, datalog.SymbolTable{"token", "b", "x", "c", "letters", "a", "allow"}, *a.(*authorizer).symbols)

	// check if {"a", "b"}.any($p -> $p == "a" || 1 / 0 == 1): "b" comes
	// first, and the division fails before "a" is seen.
	a, err = token.AuthorizerFrom(RootKey(publicRoot))
	require.NoError(t, err)
	a.AddCheck(Check{Queries: []Rule{{
		Head: Predicate{Name: "query"},
		Expressions: []Expression{{
			Value{Set{String("a"), String("b")}},
			Closure{Params: []Variable{"p"}, Body: Expression{
				Value{Variable("p")}, Value{String("a")}, BinaryHeterogeneousEqual,
				Closure{Body: Expression{Value{Integer(1)}, Value{Integer(0)}, BinaryDiv, Value{Integer(1)}, BinaryHeterogeneousEqual}},
				BinaryLazyOr,
			}},
			BinaryAny,
		}},
	}}})
	a.AddPolicy(DefaultAllowPolicy)
	require.ErrorIs(t, a.Authorize(), datalog.ErrExprDivByZero)
}

// The world prints a set of strings in the order of the symbol table of an
// authorizer snapshot of biscuit-rust, from which the worlds of the
// specification samples come: the policies, then the facts, the rules and
// the checks of the authorizer, then the blocks of the token. This is not
// the order that the authorizer evaluates with.
func TestPrintWorldSnapshotOrder(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)
	letters := func(name string) Fact {
		return Fact{Predicate{Name: name, IDs: []Term{Set{String("a"), String("b"), String("c"), String("d")}}}}
	}

	builder := NewBuilder(privateRoot)
	require.NoError(t, builder.AddAuthorityFact(Fact{Predicate{Name: "token", IDs: []Term{String("d")}}}))
	require.NoError(t, builder.AddAuthorityFact(letters("in_token")))
	token, err := builder.Build()
	require.NoError(t, err)

	a, err := token.AuthorizerFrom(RootKey(publicRoot))
	require.NoError(t, err)
	a.AddFact(Fact{Predicate{Name: "authorizer", IDs: []Term{String("b")}}})
	a.AddFact(letters("in_authorizer"))
	// allow if "c" == "c"
	a.AddPolicy(Policy{Kind: PolicyKindAllow, Queries: []Rule{{
		Head:        Predicate{Name: "query"},
		Expressions: []Expression{{Value{String("c")}, Value{String("c")}, BinaryHeterogeneousEqual}},
	}}})
	require.NoError(t, a.Authorize())

	// The policy has "c", the authorizer has "b" then "a", the token "d".
	world := a.PrintWorld()
	require.Contains(t, world, `in_token({"c", "b", "a", "d"})`)
	require.Contains(t, world, `in_authorizer({"c", "b", "a", "d"})`)
	// The authorizer evaluates with the token first: "d", "a", "b", "c".
	require.Equal(t, datalog.SymbolTable{"token", "d", "in_token", "a", "b", "c", "authorizer", "in_authorizer"}, *a.(*authorizer).symbols)
}

// biscuit-rust gives the symbols of the facts of the authorizer before those
// of its rules, also when a rule is added first. The order of the symbols
// is the order in which a check reads facts that have strings.
func TestAuthorizerRuleSymbolsAfterFacts(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)
	token, err := NewBuilder(privateRoot).Build()
	require.NoError(t, err)

	// seen($s) <- other($s), $s != "x"
	rule := Rule{
		Head:        Predicate{Name: "seen", IDs: []Term{Variable("s")}},
		Body:        []Predicate{{Name: "other", IDs: []Term{Variable("s")}}},
		Expressions: []Expression{{Value{Variable("s")}, Value{String("x")}, BinaryNotEqual}},
	}
	// check if f($s, $t), 10 / $t > 4
	check := Check{Queries: []Rule{{
		Head: Predicate{Name: "query"},
		Body: []Predicate{{Name: "f", IDs: []Term{Variable("s"), Variable("t")}}},
		Expressions: []Expression{{
			Value{Integer(10)}, Value{Variable("t")}, BinaryDiv, Value{Integer(4)}, BinaryGreaterThan,
		}},
	}}}
	authorize := func(save bool, facts ...Fact) error {
		a, err := token.AuthorizerFrom(RootKey(publicRoot))
		require.NoError(t, err)
		a.AddRule(rule)
		a.AddCheck(check)
		a.AddPolicy(DefaultAllowPolicy)
		if save {
			_, err := a.SerializePolicies()
			require.NoError(t, err)
		}
		for _, fact := range facts {
			a.AddFact(fact)
		}
		return a.Authorize()
	}
	x := Fact{Predicate{Name: "f", IDs: []Term{String("x"), Integer(1)}}}
	y := Fact{Predicate{Name: "f", IDs: []Term{String("y"), Integer(0)}}}

	// "y" is the first string of the facts: f("y", 0) is read first, also
	// with "x" in a rule that was added before, and also when the policies
	// are saved before the facts are added.
	require.ErrorIs(t, authorize(false, y, x), datalog.ErrExprDivByZero)
	require.ErrorIs(t, authorize(true, y, x), datalog.ErrExprDivByZero)
	// "x" is the first string: f("x", 1) is read first, and it matches.
	require.NoError(t, authorize(false, x, y))
}

// The builders give the strings their symbols in the order of biscuit-rust,
// so that the same source gives the same symbol table, and thus the same
// print of a set of strings: the name of a predicate before its terms, the
// head of a rule before its body, the elements of a set by value, the
// integer keys of a map before its string keys.
func TestConvertSymbolOrder(t *testing.T) {
	symbols := func(convert func(*datalog.SymbolTable)) []string {
		syms := &datalog.SymbolTable{}
		convert(syms)
		return *syms
	}

	require.Equal(t, []string{"f", "b", "a"}, symbols(func(s *datalog.SymbolTable) {
		Predicate{Name: "f", IDs: []Term{String("b"), String("a")}}.convert(s)
	}))
	require.Equal(t, []string{"r", "x", "f", "b"}, symbols(func(s *datalog.SymbolTable) {
		Rule{
			Head: Predicate{Name: "r", IDs: []Term{Variable("x")}},
			Body: []Predicate{{Name: "f", IDs: []Term{Variable("x"), String("b")}}},
		}.convert(s)
	}))
	require.Equal(t, []string{"a", "b", "c"}, symbols(func(s *datalog.SymbolTable) {
		Set{String("c"), String("a"), String("b"), String("a")}.convert(s)
	}))
	require.Equal(t, []string{"y", "x", "a", "w", "b", "v"}, symbols(func(s *datalog.SymbolTable) {
		Map{{String("b"), String("v")}, {Integer(3), String("x")}, {String("a"), String("w")}, {Integer(1), String("y")}}.convert(s)
	}))
	// A key given twice keeps its last value: the other value has no symbol.
	require.Equal(t, []string{"a", "kept"}, symbols(func(s *datalog.SymbolTable) {
		Map{{String("a"), String("dropped")}, {String("a"), String("kept")}}.convert(s)
	}))

	// The set has the order of the symbols, and not that of the text, when
	// a string had its symbol before.
	syms := &datalog.SymbolTable{}
	b := syms.Insert("b")
	set := Set{String("b"), String("a")}.convert(syms)
	require.Equal(t, datalog.Set{b, syms.Insert("a")}, set)

	// The builder prints a set and a map as the block has them.
	require.Equal(t, "{-1, 9, 10}", Set{Integer(10), Integer(9), Integer(-1), Integer(9)}.String())
	require.Equal(t, `{1: "x", "a": 2, "b": 3}`, Map{
		{String("b"), Integer(1)}, {String("a"), Integer(2)}, {String("b"), Integer(3)}, {Integer(1), String("x")},
	}.String())
}

// A token can have the elements of a set in any order, and an element more
// than once. As biscuit-rust does, the set that is read has each element
// once, in order: .length() and the print do not depend on the token.
func TestConvertSetIsCanonicalV2(t *testing.T) {
	integer := func(i int64) *pb.Term { return &pb.Term{Content: &pb.Term_Integer{Integer: i}} }
	protoSet := &pb.Term{Content: &pb.Term_Set{Set: &pb.TermSet{Set: []*pb.Term{integer(10), integer(9), integer(10), integer(-1)}}}}

	tokenSet, err := protoIDToTokenIDV2(protoSet)
	require.NoError(t, err)
	require.Equal(t, datalog.Set{datalog.Integer(-1), datalog.Integer(9), datalog.Integer(10)}, *tokenSet)
}

// A check reads the facts in the order of their terms, and not in the order
// in which they were added: an expression that fails on a fact after the
// first match is not evaluated.
func TestAuthorizeReadsSortedFacts(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)
	token, err := NewBuilder(privateRoot).Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	// value($k, $x), 10 / $x > 4
	check := Check{Queries: []Rule{{
		Head: Predicate{Name: "query"},
		Body: []Predicate{{Name: "value", IDs: []Term{Variable("k"), Variable("x")}}},
		Expressions: []Expression{{
			Value{Integer(10)}, Value{Variable("x")}, BinaryDiv, Value{Integer(4)}, BinaryGreaterThan,
		}},
	}}}
	// The position of a value is the first term of its fact: the values are
	// read in the order given. They are added last first.
	authorize := func(values ...int64) error {
		a, err := token.AuthorizerFrom(RootKey(publicRoot))
		if err != nil {
			t.Fatalf("AuthorizerFrom: %v", err)
		}
		for i := len(values) - 1; i >= 0; i-- {
			a.AddFact(Fact{Predicate{Name: "value", IDs: []Term{Integer(i), Integer(values[i])}}})
		}
		a.AddCheck(check)
		a.AddPolicy(DefaultAllowPolicy)
		return a.Authorize()
	}
	if err := authorize(1, 0); err != nil {
		t.Fatalf("Authorize(1, 0) = %v, want no error", err)
	}
	if err := authorize(0, 1); !errors.Is(err, datalog.ErrExprDivByZero) {
		t.Fatalf("Authorize(0, 1) = %v, want %v", err, datalog.ErrExprDivByZero)
	}
}
