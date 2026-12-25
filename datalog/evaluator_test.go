// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package datalog

import (
	"slices"
	"testing"
	"time"
)

func TestAdvanceCombination(t *testing.T) {
	tests := []struct {
		name      string
		indexes   []int
		pos       int
		factCount int
		wantOK    bool
		want      []int
	}{
		{
			name:      "increment last position",
			indexes:   []int{0, 0},
			pos:       1,
			factCount: 2,
			wantOK:    true,
			want:      []int{0, 1},
		},
		{
			name:      "carry from last position",
			indexes:   []int{0, 1},
			pos:       1,
			factCount: 2,
			wantOK:    true,
			want:      []int{1, 0},
		},
		{
			name:      "exhausted",
			indexes:   []int{1, 1},
			pos:       1,
			factCount: 2,
			wantOK:    false,
			want:      []int{0, 0},
		},
		{
			name:      "prune position 0 resets tail",
			indexes:   []int{0, 2, 1},
			pos:       0,
			factCount: 3,
			wantOK:    true,
			want:      []int{1, 0, 0},
		},
		{
			name:      "prune middle position carries left and resets tail",
			indexes:   []int{0, 2, 1},
			pos:       1,
			factCount: 3,
			wantOK:    true,
			want:      []int{1, 0, 0},
		},
		{
			name:      "zero factCount returns false",
			indexes:   []int{0},
			pos:       0,
			factCount: 0,
			wantOK:    false,
			want:      []int{0},
		},
		{
			name:      "out of range position returns false",
			indexes:   []int{0, 0},
			pos:       2,
			factCount: 2,
			wantOK:    false,
			want:      []int{0, 0},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := slices.Clone(tc.indexes)
			ok := advanceCombination(got, tc.pos, tc.factCount)
			if ok != tc.wantOK || !slices.Equal(got, tc.want) {
				t.Fatalf("advanceCombination(%v, %d, %d) = (%v, %v), want (%v, %v)",
					tc.indexes, tc.pos, tc.factCount, ok, got, tc.wantOK, tc.want)
			}
		})
	}
}

func TestWorldRunResetsDeadline(t *testing.T) {
	now := time.Unix(1000, 0)
	w := NewWorld(WithMaxDuration(time.Millisecond))
	w.clock = func() time.Time { return now }

	syms := &SymbolTable{}
	if err := w.Run(syms); err != nil {
		t.Fatalf("first Run() err = %v", err)
	}
	now = now.Add(time.Hour)
	if err := w.Run(syms); err != nil {
		t.Fatalf("second Run() after clock advance err = %v", err)
	}
}

func TestWorldVerifyCheckKinds(t *testing.T) {
	syms := &SymbolTable{}
	num := syms.Insert("num")
	revoked := syms.Insert("revoked")
	x := Variable(syms.Insert("x"))

	w := NewWorld()
	w.AddFactWithOrigin(NewOrigin(0), Fact{Predicate{Name: num, Terms: []Term{Integer(2)}}})
	w.AddFactWithOrigin(NewOrigin(0), Fact{Predicate{Name: num, Terms: []Term{Integer(4)}}})
	w.AddFactWithOrigin(NewOrigin(1), Fact{Predicate{Name: revoked, Terms: []Term{Integer(1)}}})

	gtZero := Expression{Value{x}, Value{Integer(0)}, BinaryOp{GreaterThan{}}}
	gtThree := Expression{Value{x}, Value{Integer(3)}, BinaryOp{GreaterThan{}}}
	ltTen := Expression{Value{x}, Value{Integer(10)}, BinaryOp{LessThan{}}}

	tests := []struct {
		name    string
		check   Check
		blockID BlockID
		want    bool
	}{
		{
			name:    "empty check always fails",
			check:   Check{Kind: CheckKindReject},
			blockID: AuthorizerBlockID,
			want:    false,
		},
		{
			name: "check if passes on one match",
			check: Check{
				Kind: CheckKindOne,
				Queries: []Rule{{
					Body:        []Predicate{{Name: num, Terms: []Term{x}}},
					Expressions: []Expression{gtThree},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    true,
		},
		{
			name: "check all passes when all matches satisfy expression",
			check: Check{
				Kind: CheckKindAll,
				Queries: []Rule{{
					Body:        []Predicate{{Name: num, Terms: []Term{x}}},
					Expressions: []Expression{gtZero},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    true,
		},
		{
			name: "check all fails when one match fails expression",
			check: Check{
				Kind: CheckKindAll,
				Queries: []Rule{{
					Body:        []Predicate{{Name: num, Terms: []Term{x}}},
					Expressions: []Expression{gtThree},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    false,
		},
		{
			name: "check all with or succeeds if second branch passes",
			check: Check{
				Kind: CheckKindAll,
				Queries: []Rule{
					{Body: []Predicate{{Name: num, Terms: []Term{x}}}, Expressions: []Expression{gtThree}},
					{Body: []Predicate{{Name: num, Terms: []Term{x}}}, Expressions: []Expression{gtZero}},
				},
			},
			blockID: AuthorizerBlockID,
			want:    true,
		},
		{
			name: "reject if with no expressions rejects matching fact",
			check: Check{
				Kind: CheckKindReject,
				Queries: []Rule{{
					Body: []Predicate{{Name: num, Terms: []Term{x}}},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    false,
		},
		{
			name: "reject if with multiple expressions requires all to match to reject",
			check: Check{
				Kind: CheckKindReject,
				Queries: []Rule{{
					Body:        []Predicate{{Name: num, Terms: []Term{x}}},
					Expressions: []Expression{gtThree, ltTen},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    false,
		},
		{
			name: "reject if passes when fact is outside trusted origin",
			check: Check{
				Kind: CheckKindReject,
				Queries: []Rule{{
					Body: []Predicate{{Name: revoked, Terms: []Term{x}}},
				}},
			},
			blockID: AuthorizerBlockID,
			want:    true,
		},
		{
			name: "reject if sees block 1 fact when trusting block 1",
			check: Check{
				Kind: CheckKindReject,
				Queries: []Rule{{
					Body: []Predicate{{Name: revoked, Terms: []Term{x}}},
				}},
			},
			blockID: 1,
			want:    false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := w.VerifyCheck(tc.check, nil, tc.blockID, nil, syms)
			if err != nil {
				t.Fatalf("VerifyCheck() err = %v", err)
			}
			if got != tc.want {
				t.Fatalf("VerifyCheck() = %v, want %v", got, tc.want)
			}
		})
	}
}
