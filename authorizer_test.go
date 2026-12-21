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
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/stretchr/testify/require"
)

func TestAuthorizerAppliesOptions(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "right", IDs: []Term{String("read")}}}); err != nil {
		t.Fatal(err)
	}
	b, err := builder.Build()
	if err != nil {
		t.Fatal(err)
	}

	// The limits apply when the rules generate facts: with a limit of one
	// fact, the fact that this rule adds is one too many, so Authorize only
	// fails if the option reached the authorizer's world.
	v, err := b.Authorizer(publicRoot, WithWorldOptions(datalog.WithMaxFacts(1)))
	if err != nil {
		t.Fatal(err)
	}
	v.AddRule(Rule{
		Head: Predicate{Name: "can", IDs: []Term{Variable("op")}},
		Body: []Predicate{{Name: "right", IDs: []Term{Variable("op")}}},
	})
	v.AddPolicy(DefaultAllowPolicy)
	if err := v.Authorize(); !errors.Is(err, datalog.ErrWorldRunLimitMaxFacts) {
		t.Fatalf("Authorize() = %v, want %v", err, datalog.ErrWorldRunLimitMaxFacts)
	}
}

// The limits of a run are limits for the token: the facts and the rules of
// all the blocks are in one run of the world. A holder of a token can append
// blocks, so limits for each block would not limit the work of an
// authorization. The time limit is a limit of the same run. This test uses
// the two limits that do not depend on the speed of the machine.
func TestAuthorizeRunLimitsCoverAllBlocks(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// derive is the rule to($x) <- from($x).
	derive := func(to, from string) Rule {
		return Rule{
			Head: Predicate{Name: to, IDs: []Term{Variable("x")}},
			Body: []Predicate{{Name: from, IDs: []Term{Variable("x")}}},
		}
	}
	appendBlock := func(t *testing.T, token *Biscuit, facts []Fact, rules []Rule) *Biscuit {
		t.Helper()
		block := token.CreateBlock()
		for _, f := range facts {
			if err := block.AddFact(f); err != nil {
				t.Fatal(err)
			}
		}
		for _, r := range rules {
			if err := block.AddRule(r); err != nil {
				t.Fatal(err)
			}
		}
		token, err := token.Append(rand.Reader, block.Build())
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	authorize := func(t *testing.T, token *Biscuit, limit datalog.WorldOption) error {
		t.Helper()
		a, err := token.Authorizer(publicRoot, WithWorldOptions(limit))
		if err != nil {
			t.Fatal(err)
		}
		a.AddPolicy(DefaultAllowPolicy)
		return a.Authorize()
	}

	t.Run("facts", func(t *testing.T) {
		limit := datalog.WithMaxFacts(6)
		token, err := NewBuilder(privateRoot).Build()
		if err != nil {
			t.Fatal(err)
		}
		// A block has 2 facts and a rule that makes 2 more: 4 facts.
		token = appendBlock(t, token,
			[]Fact{{Predicate{Name: "item", IDs: []Term{Integer(1)}}}, {Predicate{Name: "item", IDs: []Term{Integer(2)}}}},
			[]Rule{derive("seen", "item")})
		if err := authorize(t, token, limit); err != nil {
			t.Fatalf("Authorize() with one block = %v, want no error", err)
		}
		// The second block is below the limit too. The two blocks are not.
		token = appendBlock(t, token,
			[]Fact{{Predicate{Name: "item", IDs: []Term{Integer(3)}}}, {Predicate{Name: "item", IDs: []Term{Integer(4)}}}},
			[]Rule{derive("seen", "item")})
		if err := authorize(t, token, limit); !errors.Is(err, datalog.ErrWorldRunLimitMaxFacts) {
			t.Fatalf("Authorize() with two blocks = %v, want %v", err, datalog.ErrWorldRunLimitMaxFacts)
		}
	})

	t.Run("iterations", func(t *testing.T) {
		limit := datalog.WithMaxIterations(3)
		// The authority block makes b, then c: 2 iterations, and one more
		// that makes nothing.
		builder := NewBuilder(privateRoot)
		if err := builder.AddAuthorityFact(Fact{Predicate{Name: "a", IDs: []Term{Integer(1)}}}); err != nil {
			t.Fatal(err)
		}
		for _, r := range []Rule{derive("b", "a"), derive("c", "b")} {
			if err := builder.AddAuthorityRule(r); err != nil {
				t.Fatal(err)
			}
		}
		token, err := builder.Build()
		if err != nil {
			t.Fatal(err)
		}
		if err := authorize(t, token, limit); err != nil {
			t.Fatalf("Authorize() with the authority block = %v, want no error", err)
		}
		// The block makes d from c, then e: 2 iterations more.
		token = appendBlock(t, token, nil, []Rule{derive("d", "c"), derive("e", "d")})
		if err := authorize(t, token, limit); !errors.Is(err, datalog.ErrWorldRunLimitMaxIterations) {
			t.Fatalf("Authorize() with two blocks = %v, want %v", err, datalog.ErrWorldRunLimitMaxIterations)
		}
	})
}

// NewVerifier(nil) and NewVerifier(&Biscuit{}) evaluate authorizer content
// without panicking.
func TestNewVerifierNilToken(t *testing.T) {
	for _, tc := range []struct {
		name string
		tok  *Biscuit
	}{
		{"nil", nil},
		{"empty", &Biscuit{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := NewVerifier(tc.tok)
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			a.AddFact(Fact{Predicate{Name: "user", IDs: []Term{String("alice")}}})
			a.AddRule(Rule{
				Head: Predicate{Name: "seen", IDs: []Term{Variable("x")}},
				Body: []Predicate{{Name: "user", IDs: []Term{Variable("x")}}},
			})
			a.AddPolicy(Policy{
				Kind:    PolicyKindAllow,
				Queries: []Rule{{Head: Predicate{Name: "allow"}, Body: []Predicate{{Name: "seen", IDs: []Term{String("alice")}}}}},
			})
			if _, err := a.SerializePolicies(); err != nil {
				t.Fatalf("SerializePolicies: %v", err)
			}
			res, err := a.Query(Rule{
				Head: Predicate{Name: "q", IDs: []Term{Variable("x")}},
				Body: []Predicate{{Name: "seen", IDs: []Term{Variable("x")}}},
			})
			if err != nil {
				t.Fatalf("Query: %v", err)
			}
			if len(res) != 1 {
				t.Fatalf("Query len = %d, want 1", len(res))
			}
			if err := a.Authorize(); err != nil {
				t.Fatalf("Authorize: %v", err)
			}
			if got := a.PrintWorld(); !strings.Contains(got, `seen("alice")`) {
				t.Fatalf("PrintWorld missing derived fact:\n%s", got)
			}
		})
	}
}

// Reset drops the facts and derived facts of an earlier Authorize so a reused
// authorizer does not leak facts from one request into the next.
func TestAuthorizerResetClearsFacts(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	token, err := NewBuilder(privateRoot).Build()
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		policy  Policy
		wantErr error
	}{
		{"after allow", DefaultAllowPolicy, nil},
		{"after deny", DefaultDenyPolicy, ErrPolicyDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, err := token.Authorizer(publicRoot)
			if err != nil {
				t.Fatal(err)
			}
			a.AddFact(Fact{Predicate{Name: "user", IDs: []Term{String("alice")}}})
			a.AddPolicy(tc.policy)
			if err := a.Authorize(); !errors.Is(err, tc.wantErr) {
				t.Fatalf("first Authorize() = %v, want %v", err, tc.wantErr)
			}

			a.Reset()
			a.AddFact(Fact{Predicate{Name: "user", IDs: []Term{String("bob")}}})
			a.AddPolicy(Policy{
				Kind:    PolicyKindAllow,
				Queries: []Rule{{Head: Predicate{Name: "allow"}, Body: []Predicate{{Name: "user", IDs: []Term{String("alice")}}}}},
			})
			if err := a.Authorize(); !errors.Is(err, ErrNoMatchingPolicy) {
				t.Fatalf("second Authorize() = %v, want %v (alice must not persist across Reset)", err, ErrNoMatchingPolicy)
			}
		})
	}
}

// SerializePolicies saves only the symbols of the authorizer's own content,
// not the symbols of the token.
func TestSerializePoliciesExcludesTokenSymbols(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b := NewBuilder(privateRoot)
	if err := b.AddAuthorityFact(Fact{Predicate{Name: "token_secret_pred", IDs: []Term{String("token_secret_val")}}}); err != nil {
		t.Fatal(err)
	}
	token, err := b.Build()
	if err != nil {
		t.Fatal(err)
	}
	a, err := token.Authorizer(publicRoot)
	if err != nil {
		t.Fatal(err)
	}
	a.AddFact(Fact{Predicate{Name: "auth_pred", IDs: []Term{String("auth_val")}}})
	a.AddPolicy(DefaultAllowPolicy)

	raw, err := a.SerializePolicies()
	if err != nil {
		t.Fatalf("SerializePolicies: %v", err)
	}
	if strings.Contains(string(raw), "token_secret") {
		t.Fatalf("SerializePolicies leaked token symbols into serialized policies")
	}
	a2, err := token.Authorizer(publicRoot)
	if err != nil {
		t.Fatal(err)
	}
	if err := a2.LoadPolicies(raw); err != nil {
		t.Fatalf("LoadPolicies: %v", err)
	}
	if err := a2.Authorize(); err != nil {
		t.Fatalf("Authorize after LoadPolicies: %v", err)
	}
}

// The world prints the rules of the authorizer as soon as they are added,
// as it does for its facts: before the world is run, and for a rule that
// is added after a run. Each rule is printed one time.
func TestPrintWorldRulesBeforeRun(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)
	token, err := NewBuilder(privateRoot).Build()
	require.NoError(t, err)
	rule := func(name string) Rule {
		return Rule{
			Head: Predicate{Name: name, IDs: []Term{Variable("r")}},
			Body: []Predicate{{Name: "resource", IDs: []Term{Variable("r")}}},
		}
	}

	a, err := token.AuthorizerFrom(RootKey(publicRoot))
	require.NoError(t, err)
	a.AddFact(Fact{Predicate{Name: "resource", IDs: []Term{String("file1")}}})
	a.AddRule(rule("first"))
	a.AddPolicy(DefaultAllowPolicy)
	require.Equal(t, 1, strings.Count(a.PrintWorld(), "first($r) <- resource($r);"))

	require.NoError(t, a.Authorize())
	a.AddRule(rule("second"))
	world := a.PrintWorld()
	require.Equal(t, 1, strings.Count(world, "first($r) <- resource($r);"))
	require.Equal(t, 1, strings.Count(world, "second($r) <- resource($r);"))
}

func TestAuthorizerTimeLimitAppliesToChecksPoliciesAndQuery(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	expensiveJoin := Rule{
		Head: Predicate{Name: "q"},
		Body: []Predicate{
			{Name: "a", IDs: []Term{Variable("x0")}},
			{Name: "a", IDs: []Term{Variable("x1")}},
			{Name: "a", IDs: []Term{Variable("x2")}},
			{Name: "a", IDs: []Term{Variable("x3")}},
			{Name: "none", IDs: []Term{Variable("x4")}},
		},
	}

	addFacts := func(a Authorizer) {
		for i := range 200 {
			a.AddFact(Fact{Predicate{Name: "a", IDs: []Term{Integer(i)}}})
		}
	}

	t.Run("block check timeout", func(t *testing.T) {
		builder := NewBuilder(privateRoot)
		if err := builder.AddAuthorityCheck(Check{Queries: []Rule{expensiveJoin}}); err != nil {
			t.Fatalf("AddAuthorityCheck: %v", err)
		}
		tok, err := builder.Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		a, err := tok.Authorizer(publicRoot, WithWorldOptions(datalog.WithMaxDuration(10*time.Millisecond)))
		if err != nil {
			t.Fatalf("Authorizer: %v", err)
		}
		addFacts(a)
		a.AddPolicy(DefaultAllowPolicy)
		start := time.Now()
		if err := a.Authorize(); !errors.Is(err, datalog.ErrWorldRunLimitTimeout) {
			t.Fatalf("Authorize() = %v, want %v", err, datalog.ErrWorldRunLimitTimeout)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("Authorize() took %v, expected prompt timeout", elapsed)
		}
	})

	t.Run("deny policy timeout does not fall through to allow", func(t *testing.T) {
		tok, err := NewBuilder(privateRoot).Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		a, err := tok.Authorizer(publicRoot, WithWorldOptions(datalog.WithMaxDuration(10*time.Millisecond)))
		if err != nil {
			t.Fatalf("Authorizer: %v", err)
		}
		addFacts(a)
		a.AddPolicy(Policy{Kind: PolicyKindDeny, Queries: []Rule{expensiveJoin}})
		a.AddPolicy(DefaultAllowPolicy)
		start := time.Now()
		if err := a.Authorize(); !errors.Is(err, datalog.ErrWorldRunLimitTimeout) {
			t.Fatalf("Authorize() = %v, want %v", err, datalog.ErrWorldRunLimitTimeout)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("Authorize() took %v, expected prompt timeout", elapsed)
		}
	})

	t.Run("query timeout", func(t *testing.T) {
		tok, err := NewBuilder(privateRoot).Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		a, err := tok.Authorizer(publicRoot, WithWorldOptions(datalog.WithMaxDuration(10*time.Millisecond)))
		if err != nil {
			t.Fatalf("Authorizer: %v", err)
		}
		addFacts(a)
		start := time.Now()
		if _, err := a.Query(expensiveJoin); !errors.Is(err, datalog.ErrWorldRunLimitTimeout) {
			t.Fatalf("Query() = %v, want %v", err, datalog.ErrWorldRunLimitTimeout)
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("Query() took %v, expected prompt timeout", elapsed)
		}
	})
}

func TestVerifierDefaultPolicy(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)
	err := builder.AddAuthorityFact(Fact{Predicate{
		Name: "right",
		IDs: []Term{
			String("/a/file1.txt"),
			String("read"),
		},
	}})
	require.NoError(t, err)

	b, err := builder.Build()
	require.NoError(t, err)

	v, err := b.Authorizer(publicRoot)
	require.NoError(t, err)

	v.AddPolicy(DefaultDenyPolicy)
	err = v.Authorize()
	require.Equal(t, err, ErrPolicyDenied)

	v.Reset()
	v.AddPolicy(DefaultAllowPolicy)
	require.NoError(t, v.Authorize())
}

// An authorizer that is used again runs the rules of the token one time, and
// Reset removes the rules that were added for the run before it.
func TestAuthorizerReuse(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)

	variable := Variable("x")
	rule := func(head, body string) Rule {
		return Rule{
			Head: Predicate{Name: head, IDs: []Term{variable}},
			Body: []Predicate{{Name: body, IDs: []Term{variable}}},
		}
	}
	builder := NewBuilder(privateRoot)
	require.NoError(t, builder.AddAuthorityFact(Fact{Predicate{Name: "value", IDs: []Term{Integer(1)}}}))
	require.NoError(t, builder.AddAuthorityRule(rule("token_rule", "value")))
	b, err := builder.Build()
	require.NoError(t, err)

	v, err := b.AuthorizerFrom(RootKey(publicRoot))
	require.NoError(t, err)
	rules := func() []string {
		var res []string
		for _, r := range v.(*authorizer).world.Rules() {
			res = append(res, r.Rule.Head.Name.String())
		}
		return res
	}
	name := func(s string) string {
		return v.(*authorizer).symbols.Sym(s).String()
	}

	v.AddRule(rule("first_run", "value"))
	v.AddPolicy(DefaultAllowPolicy)
	require.NoError(t, v.Authorize())
	require.ElementsMatch(t, []string{name("first_run"), name("token_rule")}, rules())

	// A second call does not add the rules again.
	require.NoError(t, v.Authorize())
	require.ElementsMatch(t, []string{name("first_run"), name("token_rule")}, rules())

	v.Reset()
	require.Empty(t, rules())
	v.AddRule(rule("second_run", "value"))
	v.AddPolicy(DefaultAllowPolicy)
	require.NoError(t, v.Authorize())
	require.ElementsMatch(t, []string{name("second_run"), name("token_rule")}, rules())
}

func TestVerifierPolicies(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)
	err := builder.AddAuthorityRule(Rule{
		Head: Predicate{Name: "right", IDs: []Term{Variable("file"), Variable("operation")}},
		Body: []Predicate{
			{Name: "resource", IDs: []Term{Variable("file")}},
			{Name: "operation", IDs: []Term{Variable("operation")}},
		},
	})
	require.NoError(t, err)

	b, err := builder.Build()
	require.NoError(t, err)

	v, err := b.Authorizer(publicRoot)
	require.NoError(t, err)

	policy := Policy{Kind: PolicyKindAllow, Queries: []Rule{
		{
			Head: Predicate{Name: "allow_read"},
			Body: []Predicate{
				{Name: "right", IDs: []Term{Variable("file"), Variable("operation")}},
			},
			Expressions: []Expression{
				{
					Value{Term: Variable("operation")},
					Value{Term: String("read")},
					BinaryEqual,
				},
			},
		},
	}}

	v.AddPolicy(policy)
	v.AddFact(Fact{Predicate: Predicate{
		Name: "operation",
		IDs:  []Term{String("read")},
	}})
	v.AddFact(Fact{Predicate: Predicate{
		Name: "resource",
		IDs:  []Term{String("some_file.txt")},
	}})

	require.NoError(t, v.Authorize())

	v, err = b.Authorizer(publicRoot)
	require.NoError(t, err)
	v.AddPolicy(policy)
	v.AddFact(Fact{Predicate: Predicate{
		Name: "operation",
		IDs:  []Term{String("write")},
	}})
	v.AddFact(Fact{Predicate: Predicate{
		Name: "resource",
		IDs:  []Term{String("some_file.txt")},
	}})
	require.Equal(t, v.Authorize(), ErrNoMatchingPolicy)
}

func TestVerifierSerializeLoad(t *testing.T) {
	rng := rand.Reader
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rng)

	builder := NewBuilder(privateRoot)
	b, err := builder.Build()
	require.NoError(t, err)

	v1, err := b.Authorizer(publicRoot)
	require.NoError(t, err)

	policy := Policy{Kind: PolicyKindAllow, Queries: []Rule{
		{
			Head: Predicate{Name: "allow_read", IDs: []Term{Variable("file"), Variable("operation")}},
			Body: []Predicate{
				{Name: "right", IDs: []Term{Variable("file"), Variable("operation")}},
			},
			Expressions: []Expression{
				{
					Value{Term: Variable("operation")},
					Value{Term: String("read")},
					BinaryEqual,
				},
			},
		},
	}}

	fact1 := Fact{Predicate: Predicate{
		Name: "operation",
		IDs:  []Term{String("read")},
	}}
	fact2 := Fact{Predicate: Predicate{
		Name: "resource",
		IDs:  []Term{String("some_file.txt")},
	}}
	rule1 := Rule{
		Head: Predicate{Name: "rule1", IDs: []Term{Variable("test")}},
		Body: []Predicate{
			{Name: "resource", IDs: []Term{String("some_file.txt")}},
		},
		Expressions: []Expression{
			{Value{Term: Integer(1)}, Value{Term: Integer(2)}, BinaryLessThan},
		},
	}
	check1 := Check{Queries: []Rule{rule1}}

	v1.AddFact(fact1)
	v1.AddFact(fact2)
	v1.AddRule(rule1)
	v1.AddCheck(check1)
	v1.AddPolicy(policy)
	s, err := v1.SerializePolicies()
	require.NoError(t, err)

	v2, err := b.Authorizer(publicRoot)
	require.NoError(t, err)

	require.NoError(t, v2.LoadPolicies(s))

	require.Equal(t, v1.(*authorizer).world.Facts(), v2.(*authorizer).world.Facts())
	// Rules stay with the authorizer until the world is run.
	require.Len(t, v1.(*authorizer).rules, 1)
	require.Equal(t, v1.(*authorizer).rules, v2.(*authorizer).rules)
	require.Equal(t, v1.(*authorizer).checks, v2.(*authorizer).checks)
	require.Equal(t, v1.(*authorizer).policies, v2.(*authorizer).policies)
}

// The saved policies have their own symbol table. LoadPolicies translates
// them to the table of the authorizer: pre-existing facts keep their symbols,
// and SerializePolicies does not mutate the authorizer's symbol table.
func TestLoadPoliciesKeepsSymbols(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	fact := func(name, value string) Fact {
		return Fact{Predicate{Name: name, IDs: []Term{String(value)}}}
	}
	newAuth := func(name string) Authorizer {
		t.Helper()
		builder := NewBuilder(privateRoot)
		if err := builder.AddAuthorityFact(fact(name, name+"_value")); err != nil {
			t.Fatalf("AddAuthorityFact: %v", err)
		}
		tok, err := builder.Build()
		if err != nil {
			t.Fatalf("Build: %v", err)
		}
		a, err := tok.Authorizer(publicRoot)
		if err != nil {
			t.Fatalf("Authorizer: %v", err)
		}
		return a
	}

	saver := newAuth("first")
	saver.AddFact(fact("resource", "saved_file"))
	saver.AddRule(Rule{
		Head: Predicate{Name: "allowed_file", IDs: []Term{Variable("f")}},
		Body: []Predicate{{Name: "resource", IDs: []Term{Variable("f")}}},
	})
	saver.AddCheck(Check{Queries: []Rule{{
		Head: Predicate{Name: "q"},
		Body: []Predicate{{Name: "allowed_file", IDs: []Term{String("saved_file")}}},
	}}})
	saver.AddPolicy(Policy{Kind: PolicyKindAllow, Queries: []Rule{{
		Head: Predicate{Name: "allow"},
		Body: []Predicate{{Name: "policy_only_fact", IDs: []Term{String("policy_only_value")}}},
	}}})
	saver.AddPolicy(DefaultAllowPolicy)

	symsBefore := slices.Clone(*saver.(*authorizer).symbols)
	saved, err := saver.SerializePolicies()
	if err != nil {
		t.Fatalf("SerializePolicies: %v", err)
	}
	if !slices.Equal(symsBefore, *saver.(*authorizer).symbols) {
		t.Fatalf("SerializePolicies mutated authorizer symbol table: got %v, want %v", *saver.(*authorizer).symbols, symsBefore)
	}

	loader := newAuth("second")
	loader.AddFact(fact("before", "load"))
	if err := loader.LoadPolicies(saved); err != nil {
		t.Fatalf("LoadPolicies: %v", err)
	}
	if err := loader.Authorize(); err != nil {
		t.Fatalf("Authorize after LoadPolicies: %v", err)
	}

	world := loader.PrintWorld()
	for _, want := range []string{
		`before("load")`,
		`second("second_value")`,
		`resource("saved_file")`,
		`allowed_file("saved_file")`,
	} {
		if !strings.Contains(world, want) {
			t.Fatalf("PrintWorld missing %s:\n%s", want, world)
		}
	}
}

func TestAuthorizerQueryTimeout(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	builder := NewBuilder(privateRoot)
	for i := range 200 {
		if err := builder.AddAuthorityFact(Fact{Predicate{Name: "q", IDs: []Term{Integer(i)}}}); err != nil {
			t.Fatalf("add fact: %v", err)
		}
	}
	token, err := builder.Build()
	if err != nil {
		t.Fatalf("build token: %v", err)
	}

	auth, err := token.AuthorizerFrom(RootKey(publicRoot), WithWorldOptions(datalog.WithMaxDuration(10*time.Millisecond)))
	if err != nil {
		t.Fatalf("authorizer: %v", err)
	}

	query := Rule{
		Head: Predicate{Name: "out", IDs: []Term{Variable("a")}},
		Body: []Predicate{
			{Name: "q", IDs: []Term{Variable("a")}},
			{Name: "q", IDs: []Term{Variable("b")}},
			{Name: "q", IDs: []Term{Variable("c")}},
			{Name: "none", IDs: []Term{Variable("d")}},
		},
	}

	start := time.Now()
	_, err = auth.Query(query)
	if !errors.Is(err, datalog.ErrWorldRunLimitTimeout) {
		t.Fatalf("Query: got %v, want %v", err, datalog.ErrWorldRunLimitTimeout)
	}
	if errors.Is(err, ErrExecution) {
		t.Fatalf("Query timeout should not be wrapped in ErrExecution: %v", err)
	}
	if time.Since(start) >= time.Second {
		t.Fatalf("Query took too long: %v", time.Since(start))
	}
}

// Query runs on the same authority content as Authorize: it sees authority
// facts and rules before Authorize is called, and authority rules still apply
// to facts added after Authorize.
func TestAuthorizerQueryLoadsToken(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "resource", IDs: []Term{String("file1")}}}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	if err := builder.AddAuthorityRule(Rule{
		Head: Predicate{Name: "right", IDs: []Term{Variable("f")}},
		Body: []Predicate{{Name: "resource", IDs: []Term{Variable("f")}}},
	}); err != nil {
		t.Fatalf("AddAuthorityRule: %v", err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	queryRights := func(a Authorizer) []string {
		t.Helper()
		facts, err := a.Query(Rule{
			Head: Predicate{Name: "query", IDs: []Term{Variable("f")}},
			Body: []Predicate{{Name: "right", IDs: []Term{Variable("f")}}},
		})
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		res := make([]string, 0, len(facts))
		for _, f := range facts {
			for _, id := range f.IDs {
				res = append(res, id.String())
			}
		}
		slices.Sort(res)
		return res
	}

	a, err := tok.Authorizer(publicRoot)
	if err != nil {
		t.Fatalf("Authorizer: %v", err)
	}
	if got, want := queryRights(a), []string{`"file1"`}; !slices.Equal(got, want) {
		t.Fatalf("Query before Authorize = %v, want %v", got, want)
	}

	a.AddPolicy(DefaultAllowPolicy)
	if err := a.Authorize(); err != nil {
		t.Fatalf("Authorize: %v", err)
	}
	a.AddFact(Fact{Predicate{Name: "resource", IDs: []Term{String("file2")}}})
	if got, want := queryRights(a), []string{`"file1"`, `"file2"`}; !slices.Equal(got, want) {
		t.Fatalf("Query after Authorize = %v, want %v", got, want)
	}
}

// The checks and the policies share the time limit of the rules
// (WithMaxDuration). A check or a policy with a join
// that is too long stops with the timeout of the run limits, which is not
// an execution error: in the authorizer, in the authority block and in a
// block that is appended to the token.
func TestAuthorizeTimeLimitOnChecksAndPolicies(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)
	// a($x), b($x), c($x) has no match: the join reads each combination of
	// the facts, which takes much more time than the default limit.
	const n = 60
	names := []string{"a", "b", "c"}
	join := Rule{Head: Predicate{Name: "query"}}
	for _, name := range names {
		join.Body = append(join.Body, Predicate{Name: name, IDs: []Term{Variable("x")}})
	}
	check := Check{Queries: []Rule{join}}
	newBuilder := func() Builder {
		builder := NewBuilder(privateRoot)
		for i, name := range names {
			for j := range n {
				require.NoError(t, builder.AddAuthorityFact(Fact{Predicate{Name: name, IDs: []Term{Integer(i*n + j)}}}))
			}
		}
		return builder
	}
	token, err := newBuilder().Build()
	require.NoError(t, err)
	builder := newBuilder()
	require.NoError(t, builder.AddAuthorityCheck(check))
	withAuthorityCheck, err := builder.Build()
	require.NoError(t, err)
	block := token.CreateBlock()
	require.NoError(t, block.AddCheck(check))
	withBlockCheck, err := token.Append(rand.Reader, block.Build())
	require.NoError(t, err)

	for name, testCase := range map[string]struct {
		token *Biscuit
		add   func(Authorizer)
	}{
		"authorizer check": {token, func(a Authorizer) { a.AddCheck(check) }},
		"authority check":  {withAuthorityCheck, func(Authorizer) {}},
		"block check":      {withBlockCheck, func(Authorizer) {}},
		"policy":           {token, func(a Authorizer) { a.AddPolicy(Policy{Kind: PolicyKindDeny, Queries: check.Queries}) }},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := testCase.token.AuthorizerFrom(RootKey(publicRoot))
			require.NoError(t, err)
			testCase.add(a)
			a.AddPolicy(DefaultAllowPolicy)
			err = a.Authorize()
			require.ErrorIs(t, err, datalog.ErrWorldRunLimitTimeout)
			require.NotErrorIs(t, err, ErrExecution)
		})
	}
}

// One expression has the time limit of the rules also. Closures in closures
// on a collection, which a block of a token can have, stop with the timeout
// of the run limits: in a check, in a rule and in a policy. `.try_or()` does
// not replace the timeout with its other value.
func TestAuthorizeTimeLimitOnClosures(t *testing.T) {
	publicRoot, privateRoot, _ := ed25519.GenerateKey(rand.Reader)
	// {0, .., 99}.all($a -> {0, .., 99}.all($b -> {0, .., 99}.all($c -> true)))
	// applies a closure 1 010 100 times, which takes much more time than the
	// default limit.
	list := make(Set, 100)
	for i := range list {
		list[i] = Integer(i)
	}
	nested := Expression{Value{Bool(true)}}
	for _, param := range []Variable{"c", "b", "a"} {
		nested = Expression{Value{list}, Closure{Params: []Variable{param}, Body: nested}, BinaryAll}
	}
	guarded := Expression{Closure{Body: nested}, Value{Bool(true)}, BinaryTryOr}
	query := func(e Expression) []Rule {
		return []Rule{{Head: Predicate{Name: "query"}, Expressions: []Expression{e}}}
	}
	rule := Rule{
		Head:        Predicate{Name: "g", IDs: []Term{Variable("u")}},
		Body:        []Predicate{{Name: "user", IDs: []Term{Variable("u")}}},
		Expressions: []Expression{nested},
	}

	builder := NewBuilder(privateRoot)
	require.NoError(t, builder.AddAuthorityFact(Fact{Predicate{Name: "user", IDs: []Term{Integer(1)}}}))
	token, err := builder.Build()
	require.NoError(t, err)
	with := func(add func(BlockBuilder) error) *Biscuit {
		block := token.CreateBlock()
		require.NoError(t, add(block))
		appended, err := token.Append(rand.Reader, block.Build())
		require.NoError(t, err)
		return appended
	}

	for name, testCase := range map[string]struct {
		token *Biscuit
		add   func(Authorizer)
	}{
		"block check":             {with(func(b BlockBuilder) error { return b.AddCheck(Check{Queries: query(nested)}) }), func(Authorizer) {}},
		"block check with try_or": {with(func(b BlockBuilder) error { return b.AddCheck(Check{Queries: query(guarded)}) }), func(Authorizer) {}},
		"block rule":              {with(func(b BlockBuilder) error { return b.AddRule(rule) }), func(Authorizer) {}},
		"authorizer check":        {token, func(a Authorizer) { a.AddCheck(Check{Queries: query(nested)}) }},
		"policy":                  {token, func(a Authorizer) { a.AddPolicy(Policy{Kind: PolicyKindDeny, Queries: query(nested)}) }},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := testCase.token.AuthorizerFrom(RootKey(publicRoot))
			require.NoError(t, err)
			testCase.add(a)
			a.AddPolicy(DefaultAllowPolicy)
			err = a.Authorize()
			require.ErrorIs(t, err, datalog.ErrWorldRunLimitTimeout)
			require.NotErrorIs(t, err, ErrExecution)
		})
	}
}

// Reusing an authorizer across Authorize/Query/Reset calls does not duplicate
// rules in the world.
func TestAuthorizerReuseNoDuplicateRules(t *testing.T) {
	publicRoot, privateRoot, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}

	rule := func(head, body string) Rule {
		return Rule{
			Head: Predicate{Name: head, IDs: []Term{Variable("x")}},
			Body: []Predicate{{Name: body, IDs: []Term{Variable("x")}}},
		}
	}
	builder := NewBuilder(privateRoot)
	if err := builder.AddAuthorityFact(Fact{Predicate{Name: "value", IDs: []Term{Integer(1)}}}); err != nil {
		t.Fatalf("AddAuthorityFact: %v", err)
	}
	if err := builder.AddAuthorityRule(rule("token_rule", "value")); err != nil {
		t.Fatalf("AddAuthorityRule: %v", err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	a, err := tok.Authorizer(publicRoot)
	if err != nil {
		t.Fatalf("Authorizer: %v", err)
	}
	a.AddRule(rule("first_run", "value"))
	if _, err := a.Query(Rule{Head: Predicate{Name: "q"}, Body: []Predicate{{Name: "first_run", IDs: []Term{Variable("x")}}}}); err != nil {
		t.Fatalf("first Query: %v", err)
	}
	if got := len(a.(*authorizer).world.Rules()); got != 2 {
		t.Fatalf("rules after first Query = %d, want 2", got)
	}

	a.AddPolicy(DefaultAllowPolicy)
	if err := a.Authorize(); err != nil {
		t.Fatalf("Authorize: %v", err)
	}

	a.Reset()
	a.AddRule(rule("second_run", "value"))
	if _, err := a.Query(Rule{Head: Predicate{Name: "q"}, Body: []Predicate{{Name: "second_run", IDs: []Term{Variable("x")}}}}); err != nil {
		t.Fatalf("Query after Reset: %v", err)
	}
	if got := len(a.(*authorizer).world.Rules()); got != 2 {
		t.Fatalf("rules after Reset + Query = %d, want 2 (first_run must not persist)", got)
	}
}
