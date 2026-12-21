// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

// Biscuit represents a valid Biscuit token
// It contains multiple `Block` elements, the associated symbol table,
// and a serialized version of this data
type Biscuit struct {
	authority *Block
	blocks    []*Block
	symbols   *datalog.SymbolTable
	container *pb.Biscuit
	// publicKeys is the key table of the token: the keys the scopes of its
	// blocks refer to, in order of introduction.
	publicKeys publicKeyTable
}

var (
	// ErrSymbolTableOverlap is returned when multiple blocks declare the same symbols
	ErrSymbolTableOverlap = errors.New("biscuit: symbol table overlap")
	// ErrPublicKeyTableOverlap is returned when a block declares a scope public
	// key that the token already has in its key table.
	ErrPublicKeyTableOverlap = errors.New("biscuit: public key table overlap")
	// ErrInvalidAuthorityIndex occurs when an authority block index is not 0
	ErrInvalidAuthorityIndex = errors.New("biscuit: invalid authority index")
	// ErrInvalidAuthorityFact occurs when an authority fact is an ambient fact
	ErrInvalidAuthorityFact = errors.New("biscuit: invalid authority fact")
	// ErrInvalidBlockFact occurs when a block fact provides an authority or ambient fact
	ErrInvalidBlockFact = errors.New("biscuit: invalid block fact")
	// ErrInvalidBlockRule occurs when the head of a rule, of a block or of
	// the authorizer, has a variable that no predicate of its body binds.
	ErrInvalidBlockRule = errors.New("biscuit: invalid block rule")
	// ErrEmptyKeys is returned when verifying a biscuit having no keys
	ErrEmptyKeys = errors.New("biscuit: empty keys")
	// ErrNoPublicKeyAvailable is returned when no public root key is available to verify the
	// signatures on a biscuit's blocks.
	ErrNoPublicKeyAvailable = errors.New("biscuit: no public key available")
	// ErrUnknownPublicKey is returned when verifying a biscuit with the wrong public key
	ErrUnknownPublicKey = errors.New("biscuit: unknown public key")

	ErrInvalidSignature = errors.New("biscuit: invalid signature")

	ErrInvalidSignatureSize = errors.New("biscuit: invalid signature size")

	ErrInvalidKeySize = errors.New("biscuit: invalid key size")

	ErrUnsupportedAlgorithm = errors.New("biscuit: unsupported signature algorithm")

	// Deprecated: use ErrUnsupportedAlgorithm.
	UnsupportedAlgorithm = ErrUnsupportedAlgorithm
)

type biscuitOptions struct {
	rng       io.Reader
	rootKeyID *uint32
}

type biscuitOption interface {
	applyToBiscuit(*biscuitOptions) error
}

// signBlock signs marshalledBlock with signer, generating a fresh ephemeral
// next-block key pair of algorithm nextAlg. previous contains all preceding
// signed blocks in token order (empty when signing the authority block).
// extSig is set for a third-party block and becomes part of the signed payload.
func signBlock(signer crypto.Signer, nextAlg pb.PublicKey_Algorithm, marshalledBlock []byte, blockVersion uint32, extSig *pb.ExternalSignature, rng io.Reader, previous ...*pb.SignedBlock) (*pb.SignedBlock, []byte, error) {
	signerAlg, err := validateSigner(signer)
	if err != nil {
		return nil, nil, err
	}
	nextSigner, err := generateNextKey(nextAlg, rng)
	if err != nil {
		return nil, nil, err
	}
	nextKeyAlg, nextPubBytes, err := publicKeyInfo(nextSigner.Public())
	if err != nil {
		return nil, nil, err
	}
	nextSecret, err := encodePrivateKey(nextSigner)
	if err != nil {
		return nil, nil, err
	}

	version := signatureVersion(signerAlg, nextKeyAlg, blockVersion, extSig != nil, previous...)
	signedBlock := &pb.SignedBlock{
		Block: marshalledBlock,
		NextKey: &pb.PublicKey{
			Algorithm: &nextKeyAlg,
			Key:       nextPubBytes,
		},
		ExternalSignature: extSig,
	}
	if version > signatureVersionV0 {
		signedBlock.Version = &version
	}

	var prev *pb.SignedBlock
	if len(previous) > 0 {
		prev = previous[len(previous)-1]
	}
	payload, err := blockSignaturePayload(signedBlock, prev)
	if err != nil {
		return nil, nil, err
	}
	signature, err := signPayload(signer, rng, payload)
	if err != nil {
		return nil, nil, err
	}
	signedBlock.Signature = signature

	return signedBlock, nextSecret, nil
}

func (b *Biscuit) lastSignedBlock() *pb.SignedBlock {
	if len(b.container.Blocks) == 0 {
		return b.container.Authority
	}
	return b.container.Blocks[len(b.container.Blocks)-1]
}

// nextSigner decodes the ephemeral next-block private key stored in
// container.Proof.NextSecret using the algorithm declared on the last block's
// NextKey.
func (b *Biscuit) nextSigner(sealedErr string) (crypto.Signer, pb.PublicKey_Algorithm, error) {
	if b.container == nil || b.container.Authority == nil {
		return nil, 0, errors.New(sealedErr)
	}
	nextSecret := b.container.Proof.GetNextSecret()
	if nextSecret == nil {
		return nil, 0, errors.New(sealedErr)
	}
	alg := b.lastSignedBlock().GetNextKey().GetAlgorithm()
	signer, err := parsePrivateKey(alg, nextSecret)
	if err != nil {
		return nil, 0, err
	}
	return signer, alg, nil
}

func newBiscuit(root crypto.Signer, baseSymbols *datalog.SymbolTable, authority *Block, opts ...biscuitOption) (*Biscuit, error) {
	options := biscuitOptions{
		rng: rand.Reader,
	}
	for _, opt := range opts {
		if err := opt.applyToBiscuit(&options); err != nil {
			return nil, err
		}
	}

	rootAlg, err := validateSigner(root)
	if err != nil {
		return nil, err
	}

	symbols := baseSymbols.Clone()

	if !symbols.IsDisjoint(authority.symbols) {
		return nil, ErrSymbolTableOverlap
	}

	symbols.Extend(authority.symbols)
	publicKeys, err := publicKeyTable(nil).extend(authority.publicKeys...)
	if err != nil {
		return nil, err
	}

	protoAuthority, err := tokenBlockToProtoBlock(authority, nil)
	if err != nil {
		return nil, err
	}
	marshalledAuthority, err := proto.Marshal(protoAuthority)
	if err != nil {
		return nil, err
	}

	signedBlock, nextSecret, err := signBlock(root, rootAlg, marshalledAuthority, authority.version, nil, options.rng)
	if err != nil {
		return nil, err
	}

	proof := &pb.Proof{
		Content: &pb.Proof_NextSecret{
			NextSecret: nextSecret,
		},
	}

	container := &pb.Biscuit{
		RootKeyId: options.rootKeyID,
		Authority: signedBlock,
		Proof:     proof,
	}

	return &Biscuit{
		authority: authority,
		symbols:   symbols,
		container: container,

		publicKeys: publicKeys,
	}, nil
}

func New(rng io.Reader, root ed25519.PrivateKey, baseSymbols *datalog.SymbolTable, authority *Block) (*Biscuit, error) {
	var opts []biscuitOption
	if rng != nil {
		opts = []biscuitOption{WithRNG(rng)}
	}
	return newBiscuit(root, baseSymbols, authority, opts...)
}

func (b *Biscuit) CreateBlock() BlockBuilder {
	return newBlockBuilder(b.symbols.Clone(), b.publicKeys)
}

func (b *Biscuit) Append(rng io.Reader, block *Block) (*Biscuit, error) {
	signer, alg, err := b.nextSigner("biscuit: append failed, token is sealed")
	if err != nil {
		return nil, err
	}

	if !b.symbols.IsDisjoint(block.symbols) {
		return nil, ErrSymbolTableOverlap
	}

	// clone biscuit fields and append new block
	authority := new(Block)
	*authority = *b.authority

	blocks := make([]*Block, len(b.blocks)+1)
	for i, oldBlock := range b.blocks {
		blocks[i] = new(Block)
		*blocks[i] = *oldBlock
	}
	blocks[len(b.blocks)] = block

	symbols := b.symbols.Clone()
	symbols.Extend(block.symbols)
	publicKeys, err := b.publicKeys.extend(block.publicKeys...)
	if err != nil {
		return nil, err
	}

	// serialize and sign the new block
	protoBlock, err := tokenBlockToProtoBlock(block, b.publicKeys)
	if err != nil {
		return nil, err
	}
	marshalledBlock, err := proto.Marshal(protoBlock)
	if err != nil {
		return nil, err
	}

	previous := make([]*pb.SignedBlock, 0, 1+len(b.container.Blocks))
	previous = append(previous, b.container.Authority)
	previous = append(previous, b.container.Blocks...)

	signedBlock, nextSecret, err := signBlock(signer, alg, marshalledBlock, block.version, nil, rng, previous...)
	if err != nil {
		return nil, err
	}

	proof := &pb.Proof{
		Content: &pb.Proof_NextSecret{
			NextSecret: nextSecret,
		},
	}

	// clone container and append new marshalled block and public key
	container := &pb.Biscuit{
		RootKeyId: b.container.RootKeyId,
		Authority: b.container.Authority,
		Blocks:    append([]*pb.SignedBlock{}, b.container.Blocks...),
		Proof:     proof,
	}

	container.Blocks = append(container.Blocks, signedBlock)

	return &Biscuit{
		authority: authority,
		blocks:    blocks,
		symbols:   symbols,
		container: container,

		publicKeys: publicKeys,
	}, nil
}

func (b *Biscuit) Seal(rng io.Reader) (*Biscuit, error) {
	signer, _, err := b.nextSigner("biscuit: token is already sealed")
	if err != nil {
		return nil, err
	}

	// clone biscuit fields
	authority := new(Block)
	*authority = *b.authority

	blocks := make([]*Block, len(b.blocks))
	for i, oldBlock := range b.blocks {
		blocks[i] = new(Block)
		*blocks[i] = *oldBlock
	}

	lastBlock := b.lastSignedBlock()
	signature, err := signPayload(signer, rng, sealSignaturePayload(lastBlock))
	if err != nil {
		return nil, err
	}

	proof := &pb.Proof{
		Content: &pb.Proof_FinalSignature{
			FinalSignature: signature,
		},
	}

	// clone container and replace proof with the final seal signature
	container := &pb.Biscuit{
		RootKeyId: b.container.RootKeyId,
		Authority: b.container.Authority,
		Blocks:    append([]*pb.SignedBlock{}, b.container.Blocks...),
		Proof:     proof,
	}

	symbols := b.symbols.Clone()

	return &Biscuit{
		authority: authority,
		blocks:    blocks,
		symbols:   symbols,
		container: container,

		publicKeys: b.publicKeys,
	}, nil
}

type (
	// A PublickKeyByIDProjection inspects an optional ID for a public key and returns the
	// corresponding public key, if any. If it doesn't recognize the ID or can't find the public
	// key, or no ID is supplied and there is no default public key available, it should return an
	// error satisfying errors.Is(err, ErrNoPublicKeyAvailable).
	//
	// For tokens signed with non-Ed25519 keys such as ECDSA secp256r1, use [RootKeyProvider]
	// with [Biscuit.AuthorizerFrom].
	PublickKeyByIDProjection func(*uint32) (ed25519.PublicKey, error)

	// RootKeyProvider selects the root public key used to verify a Biscuit token from its
	// optional root key ID.
	//
	// Supported public key types are ed25519.PublicKey and *ecdsa.PublicKey on elliptic.P256().
	// If no matching key is found, the provider should return an error satisfying
	// errors.Is(err, ErrNoPublicKeyAvailable).
	RootKeyProvider func(*uint32) (crypto.PublicKey, error)
)

// RootKey returns a [RootKeyProvider] that always yields key, ignoring the token's root key ID.
func RootKey(key crypto.PublicKey) RootKeyProvider {
	return func(*uint32) (crypto.PublicKey, error) {
		return key, nil
	}
}

// RootKeysByID returns a [RootKeyProvider] that selects a root public key from keysByID using
// the token's root key ID, falling back to defaultKey when the token carries no root key ID.
// If no matching key is available, it returns [ErrNoPublicKeyAvailable].
func RootKeysByID(keysByID map[uint32]crypto.PublicKey, defaultKey crypto.PublicKey) RootKeyProvider {
	return func(id *uint32) (crypto.PublicKey, error) {
		if id == nil {
			if !isMissingPublicKey(defaultKey) {
				return defaultKey, nil
			}
		} else if key, ok := keysByID[*id]; ok {
			return key, nil
		}
		return nil, ErrNoPublicKeyAvailable
	}
}

// WithSingularRootPublicKey supplies one public key to use as the root key with which to verify the
// signatures on a biscuit's blocks.
func WithSingularRootPublicKey(key ed25519.PublicKey) PublickKeyByIDProjection {
	return func(*uint32) (ed25519.PublicKey, error) {
		return key, nil
	}
}

// WithRootPublicKeys supplies a mapping to public keys from their corresponding IDs, used to select
// which public key to use to verify the signatures on a biscuit's blocks based on the key ID
// embedded within the biscuit when it was created. If the biscuit has no key ID available, this
// function selects the optional default key instead. If no public key is available—whether for the
// biscuit's embedded key ID or a default key when no such ID is present—it returns
// [ErrNoPublicKeyAvailable].
func WithRootPublicKeys(keysByID map[uint32]ed25519.PublicKey, defaultKey *ed25519.PublicKey) PublickKeyByIDProjection {
	return func(id *uint32) (ed25519.PublicKey, error) {
		if id == nil {
			if defaultKey != nil {
				return *defaultKey, nil
			}
		} else if key, ok := keysByID[*id]; ok {
			return key, nil
		}
		return nil, ErrNoPublicKeyAvailable
	}
}

// verifySignatures checks the complete signature chain and final proof of the
// token against root, following SPECIFICATIONS.md ("Verifying").
func (b *Biscuit) verifySignatures(root crypto.PublicKey) error {
	if b == nil || b.container == nil || b.container.Authority == nil {
		return errors.New("biscuit: empty container")
	}

	currentAlg, _, err := publicKeyInfo(root)
	if err != nil {
		return err
	}
	currentKey := root

	authority := b.container.Authority
	if authority.GetExternalSignature() != nil {
		return errors.New("biscuit: the authority block cannot carry an external signature")
	}
	if currentAlg == pb.PublicKey_Ed25519 && len(authority.GetSignature()) != ed25519.SignatureSize {
		return ErrInvalidSignatureSize
	}
	authorityPayload, err := blockSignaturePayload(authority, nil)
	if err != nil {
		return err
	}
	if err := verifyPayload(currentKey, authorityPayload, authority.GetSignature()); err != nil {
		return err
	}

	currentAlg = authority.GetNextKey().GetAlgorithm()
	currentKey, err = parsePublicKey(currentAlg, authority.GetNextKey().GetKey())
	if err != nil {
		return err
	}
	prev := authority

	for _, block := range b.container.Blocks {
		if currentAlg == pb.PublicKey_Ed25519 && len(block.GetSignature()) != ed25519.SignatureSize {
			return ErrInvalidSignatureSize
		}
		payload, err := blockSignaturePayload(block, prev)
		if err != nil {
			return err
		}
		if err := verifyPayload(currentKey, payload, block.GetSignature()); err != nil {
			return err
		}
		if block.GetExternalSignature() != nil {
			if err := verifyExternalSignature(block, prev.GetSignature()); err != nil {
				return err
			}
		}

		currentAlg = block.GetNextKey().GetAlgorithm()
		currentKey, err = parsePublicKey(currentAlg, block.GetNextKey().GetKey())
		if err != nil {
			return err
		}
		prev = block
	}

	switch p := b.container.Proof.GetContent().(type) {
	case *pb.Proof_NextSecret:
		nextSigner, err := parsePrivateKey(currentAlg, p.NextSecret)
		if err != nil {
			return err
		}
		_, expectedPub, err := publicKeyInfo(currentKey)
		if err != nil {
			return err
		}
		_, derivedPub, err := publicKeyInfo(nextSigner.Public())
		if err != nil {
			return err
		}
		if !bytes.Equal(expectedPub, derivedPub) {
			return errors.New("biscuit: invalid last signature")
		}
	case *pb.Proof_FinalSignature:
		if currentAlg == pb.PublicKey_Ed25519 && len(p.FinalSignature) != ed25519.SignatureSize {
			return ErrInvalidSignatureSize
		}
		if err := verifyPayload(currentKey, sealSignaturePayload(prev), p.FinalSignature); err != nil {
			return errors.New("biscuit: invalid last signature")
		}
	default:
		return errors.New("biscuit: cannot find proof")
	}

	return nil
}

func (b *Biscuit) authorizerFor(root crypto.PublicKey, opts ...AuthorizerOption) (Authorizer, error) {
	if err := b.verifySignatures(root); err != nil {
		return nil, err
	}
	return NewVerifier(b, opts...)
}

// verifyEd25519 rejects what crypto/ed25519 rejects and also a public key or a
// signature point R of small order, as biscuit-rust does (verify_strict of
// ed25519-dalek). A point of small order needs no secret: every message has
// a signature that verifies under a public key of small order.
func verifyEd25519(publicKey ed25519.PublicKey, payload, signature []byte) bool {
	if len(publicKey) != ed25519.PublicKeySize || len(signature) != ed25519.SignatureSize {
		return false
	}
	if ed25519SmallOrder(publicKey) || ed25519SmallOrder(signature[:32]) {
		return false
	}
	return ed25519.Verify(publicKey, payload, signature)
}

// ed25519SmallOrderY are the encodings of the y coordinate of the eight
// points of the curve whose order is 1, 2, 4 or 8, the last two being the
// encodings of 0 and 1 that are not reduced: crypto/ed25519 and
// ed25519-dalek both accept them.
var ed25519SmallOrderY = [...][32]byte{
	{},     // 0, order 4
	{0x01}, // 1, order 1
	{ // order 8
		0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
		0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05,
	},
	{ // order 8
		0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
		0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a,
	},
	{ // p-1, order 2
		0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{ // p, which is 0
		0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
	{ // p+1, which is 1
		0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
	},
}

// ed25519SmallOrder reports whether the 32 bytes encode a point of small
// order. The top bit is the sign of x and does not change the order.
func ed25519SmallOrder(point []byte) bool {
	if len(point) != 32 {
		return false
	}
	var y [32]byte
	copy(y[:], point)
	y[31] &= 0x7f
	for i := range ed25519SmallOrderY {
		if y == ed25519SmallOrderY[i] {
			return true
		}
	}
	return false
}

// AuthorizerFor selects from the supplied source a root public key to use to verify the signatures
// on the biscuit's blocks, returning an error satisfying errors.Is(err, ErrNoPublicKeyAvailable) if
// no such public key is available. If the signatures are valid, it creates an [Authorizer], which
// can then test the authorization policies and accept or refuse the request.
func (b *Biscuit) AuthorizerFor(keySource PublickKeyByIDProjection, opts ...AuthorizerOption) (Authorizer, error) {
	if keySource == nil {
		return nil, errors.New("root public key source must not be nil")
	}
	return b.AuthorizerFrom(func(id *uint32) (crypto.PublicKey, error) {
		return keySource(id)
	}, opts...)
}

// AuthorizerFrom selects a root public key from keySource, verifies every block
// signature and the token proof, and creates an [Authorizer] ready to test
// authorization policies.
//
// Supported root public keys are ed25519.PublicKey and *ecdsa.PublicKey on
// elliptic.P256(). If keySource returns no key, AuthorizerFrom returns
// [ErrNoPublicKeyAvailable].
func (b *Biscuit) AuthorizerFrom(keySource RootKeyProvider, opts ...AuthorizerOption) (Authorizer, error) {
	if keySource == nil {
		return nil, errors.New("root public key source must not be nil")
	}
	rootPublicKey, err := keySource(b.RootKeyID())
	if err != nil {
		return nil, fmt.Errorf("choosing root public key: %w", err)
	}
	if isMissingPublicKey(rootPublicKey) {
		return nil, ErrNoPublicKeyAvailable
	}
	return b.authorizerFor(rootPublicKey, opts...)
}

// TODO: Add "Deprecated" note to the "(*Biscuit).Authorizer" method, recommending use of
// "(*Biscuit).AuthorizerFor" instead. Wait until after we release the module with the latter
// available, per https://go.dev/wiki/Deprecated.

// Authorizer checks the signature and creates an [Authorizer]. The Authorizer can then test the
// authorizaion policies and accept or refuse the request.
func (b *Biscuit) Authorizer(root ed25519.PublicKey, opts ...AuthorizerOption) (Authorizer, error) {
	return b.authorizerFor(root, opts...)
}

func (b *Biscuit) Checks() [][]datalog.Check {
	result := make([][]datalog.Check, 0, len(b.blocks)+1)
	result = append(result, b.authority.checks)
	for _, block := range b.blocks {
		result = append(result, block.checks)
	}
	return result
}

func (b *Biscuit) GetContext() string {
	if b == nil || b.authority == nil {
		return ""
	}

	return b.authority.context
}

func (b *Biscuit) Serialize() ([]byte, error) {
	return proto.Marshal(b.container)
}

var ErrFactNotFound = errors.New("biscuit: fact not found")

// GetBlockID returns the first block index containing a fact
// starting from the authority block and then each block in the order they were added.
// ErrFactNotFound is returned when no block contains the fact.
func (b *Biscuit) GetBlockID(fact Fact) (int, error) {
	// don't store symbols from searched fact in the verifier table
	symbols := b.symbols.Clone()
	datalogFact := fact.Predicate.convert(symbols)

	for _, f := range *b.authority.facts {
		if f.Equal(datalogFact) {
			return 0, nil
		}
	}

	for i, block := range b.blocks {
		want := datalogFact
		if block.externalKey != nil {
			// A third-party block has its own symbol table: the searched
			// fact is converted with a copy of it.
			want = fact.Predicate.convert(block.symbolTable(b.symbols))
		}
		for _, f := range *block.facts {
			if f.Equal(want) {
				return i + 1, nil
			}
		}
	}

	return 0, ErrFactNotFound
}

/*
// SHA256Sum returns a hash of `count` biscuit blocks + the authority block
// along with their respective keys.
func (b *Biscuit) SHA256Sum(count int) ([]byte, error) {
	if count < 0 {
		return nil, fmt.Errorf("biscuit: invalid count,  %d < 0 ", count)
	}
	if g, w := count, len(b.container.Blocks); g > w {
		return nil, fmt.Errorf("biscuit: invalid count,  %d > %d", g, w)
	}

	h := sha256.New()
	// write the authority block and the root key
	if _, err := h.Write(b.container.Authority); err != nil {
		return nil, err
	}
	if _, err := h.Write(b.container.Keys[0]); err != nil {
		return nil, err
	}

	for _, block := range b.container.Blocks[:count] {
		if _, err := h.Write(block); err != nil {
			return nil, err
		}
	}
	for _, key := range b.container.Keys[:count+1] { // +1 to skip the root key
		if _, err := h.Write(key); err != nil {
			return nil, err
		}
	}

	return h.Sum(nil), nil
}*/

func (b *Biscuit) BlockCount() int {
	return len(b.container.Blocks)
}

func (b *Biscuit) RootKeyID() *uint32 {
	if b == nil || b.container == nil {
		return nil
	}
	return b.container.RootKeyId
}

func (b *Biscuit) String() string {
	blocks := make([]string, len(b.blocks))
	for i, block := range b.blocks {
		blocks[i] = block.String(block.symbolTable(b.symbols))
	}

	return fmt.Sprintf(`
Biscuit {
	symbols: %+q
	authority: %s
	blocks: %v
}`,
		*b.symbols,
		b.authority.String(b.symbols),
		blocks,
	)
}

func (b *Biscuit) Code() []string {
	blocks := make([]string, len(b.blocks))
	for i, block := range b.blocks {
		blocks[i] = block.Code(block.symbolTable(b.symbols))
	}
	return blocks
}

/*
func (b *Biscuit) checkRootKey(root ed25519.PublicKey) error {
	if len(b.container.Keys) == 0 {
		return ErrEmptyKeys
	}
	if !bytes.Equal(b.container.Keys[0], root.Bytes()) {
		return ErrUnknownPublicKey
	}

	return nil
}*/

func (b *Biscuit) RevocationIds() [][]byte {
	result := make([][]byte, 0, len(b.blocks)+1)
	result = append(result, b.container.Authority.Signature)
	for _, block := range b.container.Blocks {
		result = append(result, block.Signature)
	}
	return result
}
