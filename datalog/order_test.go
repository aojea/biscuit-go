// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// A set has the order of biscuit-rust: the elements by value, a string by
// its index in the symbol table and not by its text. This order is the
// order of the print and the order in which .any() and .all() see the
// elements.
func TestSetOrder(t *testing.T) {
	syms := &SymbolTable{}
	dbg := SymbolDebugger{syms}
	y, x := syms.Insert("y"), syms.Insert("x")

	require.Equal(t, Set{Integer(-1), Integer(9), Integer(10)}, NewSet(Integer(10), Integer(9), Integer(-1), Integer(9)))
	require.Equal(t, Set{y, x}, NewSet(x, y, x))
	require.Equal(t, Set{Bool(false), Bool(true)}, NewSet(Bool(true), Bool(false)))
	require.Equal(t, Set{Bytes{1}, Bytes{1, 0}, Bytes{2}}, NewSet(Bytes{2}, Bytes{1, 0}, Bytes{1}))
	require.Equal(t, Set{Array{Integer(1)}, Array{Integer(1), Integer(0)}, Array{Integer(2)}},
		NewSet(Array{Integer(2)}, Array{Integer(1), Integer(0)}, Array{Integer(1)}))
	require.Equal(t, Set{}, NewSet())

	// A set that is not in order prints in order, and stays as it is.
	set := Set{Integer(10), Integer(9), Integer(-1)}
	require.Equal(t, "{-1, 9, 10}", set.String())
	require.Equal(t, "{-1, 9, 10}", dbg.Term(set))
	require.Equal(t, Set{Integer(10), Integer(9), Integer(-1)}, set)
	require.Equal(t, `{"y", "x"}`, dbg.Term(Set{x, y}))

	// {2, 1}.any($p -> 1 / ($p - 1) == 1): 1 comes first and fails. In the
	// order of the source, 2 would match and the error would not show.
	p := Variable(syms.Insert("p"))
	div := Expression{
		Value{Integer(1)}, Value{p}, Value{Integer(1)}, BinaryOp{Sub{}}, BinaryOp{Div{}},
		Value{Integer(1)}, BinaryOp{Equal{}},
	}
	anyExpr := Expression{Value{Set{Integer(2), Integer(1)}}, Closure{Params: []Variable{p}, Body: div}, BinaryOp{Any{}}}
	_, err := anyExpr.Evaluate(nil, syms)
	require.ErrorIs(t, err, ErrExprDivByZero)

	// {3, 2}.all($p -> 1 / ($p - 3) == 1): 2 comes first and is false.
	div[2] = Value{Integer(3)}
	allExpr := Expression{Value{Set{Integer(3), Integer(2)}}, Closure{Params: []Variable{p}, Body: div}, BinaryOp{All{}}}
	res, err := allExpr.Evaluate(nil, syms)
	require.NoError(t, err)
	require.Equal(t, Bool(false), res)
}

// A check and a policy read the facts by origin, then in the order of their
// terms, and not in the order in which they were added.
func TestWorldQueryMatchReadsSortedFacts(t *testing.T) {
	syms := &SymbolTable{}
	value := syms.Insert("value")
	// value($k, $x), 10 / $x > 4: true for 1, an error for 0.
	rule := Rule{
		Head: Predicate{syms.Insert("ok"), []Term{Variable(0)}},
		Body: []Predicate{{value, []Term{Variable(1), Variable(0)}}},
		Expressions: []Expression{{
			Value{Integer(10)}, Value{Variable(0)}, BinaryOp{Div{}},
			Value{Integer(4)}, BinaryOp{GreaterThan{}},
		}},
	}
	// The position of a value is the first term of its fact: the values are
	// read in the order given. They are added last first.
	world := func(values ...Integer) *World {
		w := NewWorld()
		for i := len(values) - 1; i >= 0; i-- {
			w.AddFact(testOrigin, Fact{Predicate{value, []Term{Integer(i), values[i]}}})
		}
		return w
	}

	if matched, err := world(1, 0).QueryMatch(rule, testTrusted, syms); err != nil || !matched {
		t.Fatalf("QueryMatch(1, 0) = %v, %v, want true", matched, err)
	}
	if _, err := world(0, 1).QueryMatch(rule, testTrusted, syms); !errors.Is(err, ErrExprDivByZero) {
		t.Fatalf("QueryMatch(0, 1) = %v, want %v", err, ErrExprDivByZero)
	}

	// The facts are sorted one time for the checks that read them. A fact
	// that is added after that is read in its place, and a copy of the
	// world has its own facts.
	added := world(1)
	if matched, err := added.QueryMatch(rule, testTrusted, syms); err != nil || !matched {
		t.Fatalf("QueryMatch(1) = %v, %v, want true", matched, err)
	}
	other := added.Clone()
	added.AddFact(testOrigin, Fact{Predicate{value, []Term{Integer(-1), Integer(0)}}})
	if _, err := added.QueryMatch(rule, testTrusted, syms); !errors.Is(err, ErrExprDivByZero) {
		t.Fatalf("QueryMatch after AddFact = %v, want %v", err, ErrExprDivByZero)
	}
	if matched, err := other.QueryMatch(rule, testTrusted, syms); err != nil || !matched {
		t.Fatalf("QueryMatch on the copy = %v, %v, want true", matched, err)
	}
}

// The same check with QueryMatch, which the authorizer uses for a check and
// a policy: it reads the facts in the order of biscuit-rust and stops at
// the first match. The facts are added in another order than the sorted
// one. The world sorts them for its first query ("first") and the queries
// after it read the sorted copy ("next").
func BenchmarkWorldQueryMatch(b *testing.B) {
	for _, n := range []int{10, 100, 1000} {
		syms := &SymbolTable{}
		right := syms.Insert("right")
		resource := syms.Insert("resource")
		operation := syms.Insert("operation")
		check := syms.Insert("check")
		read := syms.Insert("read")
		files := make([]Term, n)
		for i := range n {
			files[i] = syms.Insert(fmt.Sprintf("/file%d", i))
		}

		w := benchWorld()
		for i := range n {
			// 7919 is a prime: each file is added one time.
			w.AddFact(NewOrigin(0), Fact{Predicate{right, []Term{files[i*7919%n], read}}})
		}
		w.AddFact(NewOrigin(0), Fact{Predicate{resource, []Term{files[n-1]}}})
		w.AddFact(NewOrigin(0), Fact{Predicate{operation, []Term{read}}})

		queries := []struct {
			name string
			rule Rule
		}{
			// check if resource($f), operation($op), right($f, $op)
			{"join", Rule{
				Head: Predicate{check, nil},
				Body: []Predicate{
					{resource, []Term{Variable(0)}},
					{operation, []Term{Variable(1)}},
					{right, []Term{Variable(0), Variable(1)}},
				},
			}},
			// check if right("/file<n-1>", "read")
			{"one", Rule{
				Head: Predicate{check, nil},
				Body: []Predicate{{right, []Term{files[n-1], read}}},
			}},
		}
		for _, query := range queries {
			b.Run(fmt.Sprintf("%s/rights=%d/first", query.name, n), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					b.StopTimer()
					fresh := w.Clone()
					b.StartTimer()
					matched, err := fresh.QueryMatch(query.rule, DefaultTrustedOrigins(), syms)
					if err != nil || !matched {
						b.Fatalf("got %v (%v), want a match", matched, err)
					}
				}
			})
			b.Run(fmt.Sprintf("%s/rights=%d/next", query.name, n), func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					matched, err := w.QueryMatch(query.rule, DefaultTrustedOrigins(), syms)
					if err != nil || !matched {
						b.Fatalf("got %v (%v), want a match", matched, err)
					}
				}
			})
		}
	}
}
