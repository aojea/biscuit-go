// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"bytes"
	"cmp"
	"slices"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
)

// The specification does not say in which order a block or an authorizer
// gives the strings their symbols, and gives no order to the elements of a
// set or to the entries of a map. This file gives them the order of
// biscuit-rust: the same source then gives the same symbol table, and a set
// of strings, which the datalog package orders by symbol, has the same order
// in the two implementations.

// compareTerms orders terms as biscuit-rust orders the terms of a builder:
// by type, in the order of the TermType values, then by value. A string has
// the order of its text. The datalog package has the same function for its
// own terms, where a string has the order of its symbol: the two must stay
// the same in all other points.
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
			return cmp.Compare(uint64(time.Time(a).Unix()), uint64(time.Time(b).Unix()))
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
			x, y := slices.Clone(a), slices.Clone(b)
			slices.SortStableFunc(x, compareTerms)
			slices.SortStableFunc(y, compareTerms)
			return slices.CompareFunc(x, y, compareTerms)
		}
	case Array:
		if b, ok := b.(Array); ok {
			return slices.CompareFunc(a, b, compareTerms)
		}
	case Map:
		if b, ok := b.(Map); ok {
			x, y := slices.Clone(a), slices.Clone(b)
			byKey := func(e, f MapEntry) int { return compareTerms(e.Key, f.Key) }
			slices.SortStableFunc(x, byKey)
			slices.SortStableFunc(y, byKey)
			return slices.CompareFunc(x, y, func(e, f MapEntry) int {
				if c := compareTerms(e.Key, f.Key); c != 0 {
					return c
				}
				return compareTerms(e.Value, f.Value)
			})
		}
	}
	return 0
}

// canonical returns the elements as biscuit-rust keeps a set: in the order
// of their value, a string by its text, each element once.
func (a Set) canonical() Set {
	sorted := slices.Clone(a)
	slices.SortStableFunc(sorted, compareTerms)
	return slices.CompactFunc(sorted, func(x, y Term) bool { return compareTerms(x, y) == 0 })
}

// canonical returns the entries as biscuit-rust keeps a map: integer keys
// by value, then string keys by text. A key given twice keeps its last
// value.
func (m Map) canonical() Map {
	sorted := slices.Clone(m)
	slices.SortStableFunc(sorted, func(a, b MapEntry) int { return compareTerms(a.Key, b.Key) })
	entries := sorted[:0]
	for i, e := range sorted {
		if i+1 < len(sorted) && compareTerms(e.Key, sorted[i+1].Key) == 0 {
			continue
		}
		entries = append(entries, e)
	}
	return entries
}

// internTokenSymbols gives the strings of the token their symbols in a
// table: block by block, the facts, the rules, then the checks. The
// authorizer does this before its own content gets symbols, because
// biscuit-rust loads a token in this order. The order of the symbols is the
// order of a set of strings: it decides how the set prints, and which
// element .any() and .all() see first.
//
// A term that does not convert is ignored here: Authorize reports it.
func (v *authorizer) internTokenSymbols(table *datalog.SymbolTable) {
	if v.biscuit == nil || v.biscuit.authority == nil {
		return
	}
	for _, block := range append([]*Block{v.biscuit.authority}, v.biscuit.blocks...) {
		symbols := block.symbolTable(v.biscuit.symbols)
		for _, fact := range *block.facts {
			if f, err := fromDatalogFact(symbols, fact); err == nil {
				f.convert(table)
			}
		}
		for _, rule := range block.rules {
			if r, err := fromDatalogRule(symbols, rule); err == nil {
				r.convert(table)
			}
		}
		for _, check := range block.checks {
			if c, err := fromDatalogCheck(symbols, check); err == nil {
				c.convert(table)
			}
		}
	}
}

// snapshot translates the world to a new symbol table: see PrintWorld.
func (v *authorizer) snapshot() (*datalog.SymbolTable, *datalog.World, error) {
	symbols := defaultSymbolTable.Clone()
	for _, policy := range v.policies {
		for _, query := range policy.Queries {
			query.convert(symbols)
		}
	}
	for _, fact := range v.facts {
		fact.convert(symbols)
	}
	for _, rule := range v.rules {
		rule.convert(symbols)
	}
	for _, check := range v.checks {
		check.convert(symbols)
	}
	v.internTokenSymbols(symbols)

	world := datalog.NewWorld()
	for _, group := range v.world.Facts() {
		for _, f := range group.Facts {
			fact, err := fromDatalogFact(v.symbols, f)
			if err != nil {
				return nil, nil, err
			}
			world.AddFact(group.Origin, fact.convert(symbols))
		}
	}
	loaded := 0
	for _, r := range v.world.Rules() {
		rule, err := fromDatalogRule(v.symbols, r.Rule)
		if err != nil {
			return nil, nil, err
		}
		world.AddRule(r.BlockID, datalog.DefaultTrustedOrigins(), rule.convert(symbols))
		if r.BlockID == datalog.AuthorizerBlockID {
			loaded++
		}
	}
	// The world gets the rules of the authorizer when it is run. A rule
	// that was added after the last run is printed too.
	for _, rule := range v.rules[min(loaded, len(v.rules)):] {
		world.AddRule(datalog.AuthorizerBlockID, datalog.DefaultTrustedOrigins(), rule.convert(symbols))
	}
	return symbols, world, nil
}
