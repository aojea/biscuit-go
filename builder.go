// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

var (
	// ErrDuplicateFact is not returned: a block can have the same fact more
	// than once.
	//
	// Deprecated: the builders do not return this error.
	ErrDuplicateFact     = errors.New("biscuit: fact already exists")
	ErrInvalidBlockIndex = errors.New("biscuit: invalid block index")
)

type Builder interface {
	AddBlock(block ParsedBlock) error
	AddAuthorityFact(fact Fact) error
	AddAuthorityRule(rule Rule) error
	AddAuthorityCheck(check Check) error
	// AddAuthorityScope sets the default scope of the authority block's
	// rules and checks; see Scope.
	AddAuthorityScope(scope Scope)
	SetContext(string)
	Build() (*Biscuit, error)
}

type builderOptions struct {
	rng       io.Reader
	rootKey   crypto.Signer
	rootKeyID *uint32

	symbolsStart int
	symbols      *datalog.SymbolTable
	facts        *datalog.FactSet
	rules        []datalog.Rule
	checks       []datalog.Check
	scopes       []datalog.Scope
	context      string
}

type builderOption interface {
	applyToBuilder(b *builderOptions)
}

type symbolsOption struct {
	*datalog.SymbolTable
}

func (o symbolsOption) applyToBuilder(b *builderOptions) {
	b.symbolsStart = o.Len()
	b.symbols = o.Clone()
}

// WithSymbols supplies a symbol table to use when composing biscuits.
func WithSymbols(symbols *datalog.SymbolTable) builderOption {
	return symbolsOption{symbols}
}

// NewBuilder creates a [Builder] that signs the authority block with an Ed25519
// root private key. For ECDSA secp256r1 keys or opaque [crypto.Signer]
// implementations (such as KMS or HSM signers), use [NewBuilderWithSigner].
func NewBuilder(root ed25519.PrivateKey, opts ...builderOption) Builder {
	return NewBuilderWithSigner(root, opts...)
}

// NewBuilderWithSigner creates a [Builder] that signs the authority block with
// root. Supported signers are ed25519.PrivateKey, *ecdsa.PrivateKey on
// elliptic.P256(), and any opaque [crypto.Signer] or [crypto.MessageSigner]
// whose Public() key is Ed25519 or P-256.
func NewBuilderWithSigner(root crypto.Signer, opts ...builderOption) Builder {
	b := &builderOptions{
		rootKey:      root,
		symbols:      defaultSymbolTable.Clone(),
		symbolsStart: defaultSymbolTable.Len(),
		facts:        new(datalog.FactSet),
	}

	for _, o := range opts {
		o.applyToBuilder(b)
	}

	return b
}

func (b *builderOptions) AddBlock(block ParsedBlock) error {
	for _, f := range block.Facts {
		if err := b.AddAuthorityFact(f); err != nil {
			return err
		}
	}
	for _, r := range block.Rules {
		err := b.AddAuthorityRule(r)
		if err != nil {
			return err
		}
	}
	for _, c := range block.Checks {
		err := b.AddAuthorityCheck(c)
		if err != nil {
			return err
		}
	}
	for _, s := range block.Scopes {
		b.AddAuthorityScope(s)
	}

	return nil
}

func (b *builderOptions) AddAuthorityFact(fact Fact) error {
	dlFact := fact.convert(b.symbols)
	*b.facts = append(*b.facts, dlFact)

	return nil
}

func (b *builderOptions) AddAuthorityRule(rule Rule) error {
	if err := rule.validate(); err != nil {
		return err
	}
	dlRule := rule.convert(b.symbols)
	b.rules = append(b.rules, dlRule)
	return nil
}

func (b *builderOptions) AddAuthorityCheck(check Check) error {
	b.checks = append(b.checks, check.convert(b.symbols))
	return nil
}

func (b *builderOptions) AddAuthorityScope(scope Scope) {
	b.scopes = append(b.scopes, scope)
}

func (b *builderOptions) SetContext(context string) {
	b.context = context
}

func (b *builderOptions) Build() (*Biscuit, error) {
	opts := make([]biscuitOption, 0, 2)
	if v := b.rng; v != nil {
		opts = append(opts, WithRNG(b.rng))
	}
	if v := b.rootKeyID; v != nil {
		opts = append(opts, WithRootKeyID(*v))
	}
	// Build does not change the builder, and the token does not share its
	// content: Build can be called again, also after an error or after
	// more content is added.
	symbols := b.symbols.Clone()
	facts := slices.Clone(*b.facts)
	rules := slices.Clone(b.rules)
	checks := slices.Clone(b.checks)
	scopes := slices.Clone(b.scopes)
	return newBiscuit(
		b.rootKey,
		symbols,
		&Block{
			symbols: symbols.SplitOff(b.symbolsStart),
			facts:   &facts,
			rules:   rules,
			checks:  checks,
			context: b.context,
			version: schemaVersion(facts, scopes, rules, checks),

			scopes:     scopes,
			publicKeys: scopeKeys(scopes, rules, checks),
		},
		opts...)
}

type Unmarshaler struct {
	Symbols *datalog.SymbolTable
}

func Unmarshal(serialized []byte) (*Biscuit, error) {
	return (&Unmarshaler{Symbols: defaultSymbolTable.Clone()}).Unmarshal(serialized)
}

func (u *Unmarshaler) Unmarshal(serialized []byte) (*Biscuit, error) {
	if u.Symbols == nil {
		return nil, errors.New("biscuit: unmarshaler requires a symbol table")
	}

	symbols := u.Symbols.Clone()

	container := new(pb.Biscuit)
	if err := proto.Unmarshal(serialized, container); err != nil {
		return nil, err
	}

	if err := checkSignedBlockFormat(container.Authority, nil); err != nil {
		return nil, err
	}

	pbAuthority := new(pb.Block)
	if err := proto.Unmarshal(container.Authority.Block, pbAuthority); err != nil {
		return nil, err
	}

	var publicKeys publicKeyTable
	authority, err := protoBlockToTokenBlock(pbAuthority, publicKeys)
	if err != nil {
		return nil, err
	}

	if err := authority.checkNewSymbols(symbols); err != nil {
		return nil, err
	}
	appendSymbols(symbols, authority.symbols)
	if err := authority.checkSymbols(symbols); err != nil {
		return nil, err
	}
	publicKeys, err = publicKeys.extend(authority.publicKeys...)
	if err != nil {
		return nil, err
	}

	signedBy := container.Authority.GetNextKey()
	blocks := make([]*Block, len(container.Blocks))
	for i, sb := range container.Blocks {
		if err := checkSignedBlockFormat(sb, signedBy); err != nil {
			return nil, err
		}

		pbBlock := new(pb.Block)
		if err := proto.Unmarshal(sb.Block, pbBlock); err != nil {
			return nil, err
		}

		if sb.ExternalSignature != nil {
			// A third-party block has its own tables and leaves the token's alone.
			block, err := thirdPartyBlock(pbBlock, sb.ExternalSignature)
			if err != nil {
				return nil, err
			}
			blocks[i] = block
			signedBy = sb.GetNextKey()
			continue
		}
		block, err := protoBlockToTokenBlock(pbBlock, publicKeys)
		if err != nil {
			return nil, err
		}
		blocks[i] = block
		publicKeys, err = publicKeys.extend(block.publicKeys...)
		if err != nil {
			return nil, err
		}
		if err := block.checkNewSymbols(symbols); err != nil {
			return nil, err
		}
		appendSymbols(symbols, block.symbols)
		if err := block.checkSymbols(symbols); err != nil {
			return nil, err
		}
		signedBy = sb.GetNextKey()
	}

	if err := checkProofFormat(container.Proof, signedBy); err != nil {
		return nil, err
	}

	return &Biscuit{
		authority: authority,
		symbols:   symbols,
		blocks:    blocks,
		container: container,

		publicKeys: publicKeys,
	}, nil
}

// checkProofFormat validates container.Proof against the algorithm of the last
// block's NextKey during Unmarshal.
func checkProofFormat(proof *pb.Proof, lastNextKey *pb.PublicKey) error {
	alg := lastNextKey.GetAlgorithm()
	switch p := proof.GetContent().(type) {
	case *pb.Proof_NextSecret:
		if _, err := parsePrivateKey(alg, p.NextSecret); err != nil {
			return err
		}
		return nil
	case *pb.Proof_FinalSignature:
		if alg == pb.PublicKey_Ed25519 && len(p.FinalSignature) != ed25519.SignatureSize {
			return ErrInvalidSignatureSize
		}
		if len(p.FinalSignature) == 0 {
			return ErrInvalidSignatureSize
		}
		return nil
	default:
		return errors.New("biscuit: cannot find proof")
	}
}

type BlockBuilder interface {
	AddBlock(block ParsedBlock) error
	AddFact(fact Fact) error
	AddRule(rule Rule) error
	AddCheck(check Check) error
	// AddScope sets the default scope of the block's rules and checks; see
	// Scope.
	AddScope(scope Scope)
	SetContext(string)
	Build() *Block
}

type blockBuilder struct {
	symbolsStart int
	symbols      *datalog.SymbolTable
	facts        *datalog.FactSet
	rules        []datalog.Rule
	checks       []datalog.Check
	scopes       []datalog.Scope
	context      string
	// publicKeys is the key table of the token the block is appended to.
	publicKeys publicKeyTable
}

var _ BlockBuilder = (*blockBuilder)(nil)

func NewBlockBuilder(baseSymbols *datalog.SymbolTable) BlockBuilder {
	return newBlockBuilder(baseSymbols, nil)
}

func newBlockBuilder(baseSymbols *datalog.SymbolTable, publicKeys publicKeyTable) BlockBuilder {
	return &blockBuilder{
		symbolsStart: baseSymbols.Len(),
		symbols:      baseSymbols.Clone(),
		publicKeys:   publicKeys,
		facts:        new(datalog.FactSet),
	}
}

func (b *blockBuilder) AddBlock(block ParsedBlock) error {
	for _, f := range block.Facts {
		err := b.AddFact(f)
		if err != nil {
			return err
		}
	}
	for _, r := range block.Rules {
		err := b.AddRule(r)
		if err != nil {
			return err
		}
	}
	for _, c := range block.Checks {
		err := b.AddCheck(c)
		if err != nil {
			return err
		}
	}
	for _, s := range block.Scopes {
		b.AddScope(s)
	}

	return nil
}

func (b *blockBuilder) AddFact(fact Fact) error {
	dlFact := fact.convert(b.symbols)
	*b.facts = append(*b.facts, dlFact)

	return nil
}

func (b *blockBuilder) AddRule(rule Rule) error {
	if err := rule.validate(); err != nil {
		return err
	}
	dlRule := rule.convert(b.symbols)
	b.rules = append(b.rules, dlRule)

	return nil
}

func (b *blockBuilder) AddCheck(check Check) error {
	dlCheck := check.convert(b.symbols)
	b.checks = append(b.checks, dlCheck)

	return nil
}

func (b *blockBuilder) AddScope(scope Scope) {
	b.scopes = append(b.scopes, scope)
}

func (b *blockBuilder) SetContext(context string) {
	b.context = context
}

func (b *blockBuilder) Build() *Block {
	// Build does not change the builder: it can be called again, also
	// after Append returned an error.
	symbols := b.symbols.Clone().SplitOff(b.symbolsStart)

	facts := make(datalog.FactSet, len(*b.facts))
	copy(facts, *b.facts)

	rules := make([]datalog.Rule, len(b.rules))
	copy(rules, b.rules)

	checks := make([]datalog.Check, len(b.checks))
	copy(checks, b.checks)

	// Only the keys the token does not have yet are carried by the block.
	var publicKeys []datalog.PublicKey
	for _, k := range scopeKeys(b.scopes, rules, checks) {
		if _, known := b.publicKeys.index(k); !known {
			publicKeys = append(publicKeys, k)
		}
	}

	return &Block{
		symbols: symbols,
		facts:   &facts,
		rules:   rules,
		checks:  checks,
		context: b.context,
		version: schemaVersion(facts, b.scopes, rules, checks),

		scopes:     slices.Clone(b.scopes),
		publicKeys: publicKeys,
	}
}

// thirdPartyBlock converts a block signed by a third party: its scopes refer
// to its own key table, and its version must be at least datalog v3.2.
func thirdPartyBlock(pbBlock *pb.Block, ext *pb.ExternalSignature) (*Block, error) {
	if pbBlock.GetVersion() < blockVersion3_2 {
		return nil, fmt.Errorf("biscuit: failed to convert proto block to token block: third-party blocks require block version %d, got %d", blockVersion3_2, pbBlock.GetVersion())
	}
	block, err := protoBlockToTokenBlock(pbBlock, nil)
	if err != nil {
		return nil, err
	}
	externalKey, err := protoPublicKeyToTokenPublicKey(ext.GetPublicKey())
	if err != nil {
		return nil, err
	}
	block.externalKey = &externalKey
	if err := block.checkNewSymbols(defaultSymbolTable); err != nil {
		return nil, err
	}
	if err := block.checkSymbols(block.symbolTable(nil)); err != nil {
		return nil, err
	}
	return block, nil
}
