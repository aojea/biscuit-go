// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"bytes"
	"cmp"
	"slices"
)

// The specification gives no order to the elements of a set, and says that
// the order in which a check reads the facts is not specified. This file
// gives them the order of biscuit-rust: the two implementations then print
// the same sets, and give the same result when more than one fact, or more
// than one element of a set, makes an expression fail.

// compareTerms orders terms as biscuit-rust does: by type, in the order of
// the TermType values, then by value. A string has the order of its index in
// the symbol table, not of its text. This is the order of the elements of a
// set. The root package has the same function for the terms of a builder,
// where a string has the order of its text: the two must stay the same in
// all other points.
func compareTerms(a, b Term) int {
	if c := cmp.Compare(a.Type(), b.Type()); c != 0 {
		return c
	}
	switch a := a.(type) {
	case Variable:
		if b, ok := b.(Variable); ok {
			return cmp.Compare(a, b)
		}
	case Integer:
		if b, ok := b.(Integer); ok {
			return cmp.Compare(a, b)
		}
	case String:
		if b, ok := b.(String); ok {
			return cmp.Compare(a, b)
		}
	case Date:
		if b, ok := b.(Date); ok {
			return cmp.Compare(a, b)
		}
	case Bytes:
		if b, ok := b.(Bytes); ok {
			return bytes.Compare(a, b)
		}
	case Bool:
		if b, ok := b.(Bool); ok && a != b {
			if b {
				return -1
			}
			return 1
		}
	case Set:
		if b, ok := b.(Set); ok {
			return slices.CompareFunc(sortedSet(a), sortedSet(b), compareTerms)
		}
	case Array:
		if b, ok := b.(Array); ok {
			return slices.CompareFunc(a, b, compareTerms)
		}
	case Map:
		if b, ok := b.(Map); ok {
			return slices.CompareFunc(a, b, func(x, y MapEntry) int {
				if c := compareMapKeys(x.Key, y.Key); c != 0 {
					return c
				}
				return compareTerms(x.Value, y.Value)
			})
		}
	}
	return 0
}

// sortedSet returns the elements of the set in the order of compareTerms.
// It does not change the set.
func sortedSet(s Set) Set {
	if slices.IsSortedFunc(s, compareTerms) {
		return s
	}
	sorted := slices.Clone(s)
	slices.SortStableFunc(sorted, compareTerms)
	return sorted
}

// candidates returns the visible facts in the order in which biscuit-rust
// reads the facts that can match a predicate: by origin, then by their
// terms. The specification does not give an order. A check or a policy
// stops at its first match, so the order decides if a later fact that makes
// an expression fail is read: with the order of biscuit-rust, the two
// implementations give the same result.
//
// The facts are sorted one time, when a check or a policy first reads them,
// and again only after a fact is added: the checks and the policies of an
// authorization read the same sorted facts.
func (w *World) candidates(trusted TrustedOrigins) []factWithOrigin {
	ordered := w.ordered.Load()
	if ordered == nil {
		groups := make([]originFacts, len(w.facts))
		for i, of := range w.facts {
			facts := slices.Clone(of.facts)
			slices.SortStableFunc(facts, func(a, b Fact) int {
				if c := cmp.Compare(a.Name, b.Name); c != 0 {
					return c
				}
				return slices.CompareFunc(a.Terms, b.Terms, compareTerms)
			})
			groups[i] = originFacts{origin: of.origin, facts: facts}
		}
		ordered = &groups
		w.ordered.Store(ordered)
	}
	return flattenTrusted(*ordered, trusted)
}
