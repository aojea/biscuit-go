// Copyright (c) 2026 Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package parser

import (
	"testing"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

func TestParameterAndSetSyntax(t *testing.T) {
	p := New()
	params := ParametersMap{
		"p":        biscuit.String("ok"),
		"Param":    biscuit.String("OK"),
		"truename": biscuit.String("TN"),
	}

	tests := []struct {
		name    string
		src     string
		want    string
		wantErr bool
	}{
		{name: "lowercase param", src: `f({p})`, want: `f("ok")`},
		{name: "uppercase param", src: `f({Param})`, want: `f("OK")`},
		{name: "ident starting with true", src: `f({truename})`, want: `f("TN")`},
		{name: "empty set", src: `f({,})`, want: `f({,})`},
		{name: "singleton bool true", src: `f({true})`, want: `f({true})`},
		{name: "singleton bool false", src: `f({false})`, want: `f({false})`},
		{name: "singleton int", src: `f({0})`, want: `f({0})`},
		{name: "singleton hex", src: `f({hex:01})`, want: `f({hex:01})`},
		{name: "set with param", src: `f({{p}})`, want: `f({"ok"})`},
		{name: "inner whitespace rejected", src: `f({ p })`, wantErr: true},
		{name: "empty braces rejected", src: `f({})`, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := p.Fact(tc.src, params)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Fact(%q) = %v, want error", tc.src, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Fact(%q) err = %v", tc.src, err)
			}
			if got.String() != tc.want {
				t.Fatalf("Fact(%q) = %q, want %q", tc.src, got.String(), tc.want)
			}
		})
	}
}

func TestScopesAndCheckKinds(t *testing.T) {
	p := New()
	const edHex = "ed25519/acdd6d5b53bfee478bf689f8e012fe7988bf755e3d7c5152947abc149bc20189"

	checkTests := []struct {
		name       string
		src        string
		wantKind   biscuit.CheckKind
		wantScopes int
		wantErr    bool
	}{
		{name: "check if", src: `check if f(1)`, wantKind: biscuit.CheckKindOne},
		{name: "check all", src: `check all f($x), $x > 0`, wantKind: biscuit.CheckKindAll},
		{name: "reject if", src: `reject if revoked($x)`, wantKind: biscuit.CheckKindReject},
		{name: "multiline check all", src: "check\nall f(1)", wantKind: biscuit.CheckKindAll},
		{name: "check with pubkey scope", src: `check if group("admin") trusting ` + edHex, wantKind: biscuit.CheckKindOne, wantScopes: 1},
		{name: "check with multiple scopes", src: `check if f(1) trusting authority, previous, ` + edHex, wantKind: biscuit.CheckKindOne, wantScopes: 3},
		{name: "strict equal", src: `check if f($x), $x === 1`, wantKind: biscuit.CheckKindOne},
		{name: "invalid pubkey rejected", src: `check if f(1) trusting ed25519/1234`, wantErr: true},
	}

	for _, tc := range checkTests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := p.Check(tc.src, nil)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Check(%q) = %+v, want error", tc.src, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Check(%q) err = %v", tc.src, err)
			}
			if got.Kind != tc.wantKind {
				t.Fatalf("Kind = %v, want %v", got.Kind, tc.wantKind)
			}
			if len(got.Queries) == 0 || len(got.Queries[0].Scopes) != tc.wantScopes {
				t.Fatalf("Scopes = %+v, want len %d", got.Queries, tc.wantScopes)
			}
		})
	}

	// Block-level trusting + comments between statements.
	blk, err := p.Block("// lead\ntrusting authority, previous; // inline\na(1); // tail\n", nil)
	if err != nil {
		t.Fatalf("Block: %v", err)
	}
	if len(blk.Scopes) != 2 || len(blk.Facts) != 1 {
		t.Fatalf("Block = %+v, want 2 scopes and 1 fact", blk)
	}

	// Fact with trusting clause must fail.
	if _, err := p.Block(`a(1) trusting authority;`, nil); err == nil {
		t.Fatal("Block accepted trusting clause on a fact")
	}

	// Scoped policy.
	pol, err := p.Policy(`allow if right("read") trusting authority, `+edHex, nil)
	if err != nil {
		t.Fatalf("Policy: %v", err)
	}
	if len(pol.Queries) != 1 || len(pol.Queries[0].Scopes) != 2 {
		t.Fatalf("Policy = %+v, want 1 query with 2 scopes", pol)
	}

	// Per-branch trusting scopes must stay attached only to their own `or` branch.
	orCheck, err := p.Check(`check if a(1) trusting authority or b(2) trusting previous`, nil)
	if err != nil {
		t.Fatalf("Check with per-branch scopes: %v", err)
	}
	if len(orCheck.Queries) != 2 ||
		len(orCheck.Queries[0].Scopes) != 1 || orCheck.Queries[0].Scopes[0].Type != biscuit.ScopeAuthority ||
		len(orCheck.Queries[1].Scopes) != 1 || orCheck.Queries[1].Scopes[0].Type != biscuit.ScopePrevious {
		t.Fatalf("orCheck.Queries = %+v, want per-branch authority and previous scopes", orCheck.Queries)
	}

	orPol, err := p.Policy(`allow if admin($u) or guest($u) trusting `+edHex, nil)
	if err != nil {
		t.Fatalf("Policy with per-branch scopes: %v", err)
	}
	if len(orPol.Queries) != 2 || len(orPol.Queries[0].Scopes) != 0 || len(orPol.Queries[1].Scopes) != 1 {
		t.Fatalf("orPol.Queries = %+v, want 0 scopes on branch 0 and 1 on branch 1", orPol.Queries)
	}
}
