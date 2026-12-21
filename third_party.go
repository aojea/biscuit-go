// Copyright (c) 2019 Titanous, daeMOn63 and Contributors to the Eclipse Foundation.
// SPDX-License-Identifier: Apache-2.0

package biscuit

import (
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/eclipse-biscuit/biscuit-go/v2/pb"
	"google.golang.org/protobuf/proto"
)

// A third-party block is a block signed by a party that does not hold the
// token. The holder sends a ThirdPartyBlockRequest, the third party answers
// with a ThirdPartyBlockContents built from its own key, and the holder
// appends it with Biscuit.AppendThirdPartyBlock. Facts of such a block are
// visible to rules that trust the third party's key (`trusting <key>`).

// ThirdPartyBlockRequest is what a third party needs to sign a block for a
// token: the signature of the token's last block, which binds the new block
// to that token.
type ThirdPartyBlockRequest struct {
	previousSignature []byte
}

// ThirdPartyRequest creates the request for a third-party block to append to
// this token.
func (b *Biscuit) ThirdPartyRequest() (*ThirdPartyBlockRequest, error) {
	if b.container.GetProof().GetNextSecret() == nil {
		return nil, errors.New("biscuit: token is sealed")
	}
	return &ThirdPartyBlockRequest{previousSignature: b.lastSignedBlock().GetSignature()}, nil
}

func (r *ThirdPartyBlockRequest) Serialize() ([]byte, error) {
	return proto.Marshal(&pb.ThirdPartyBlockRequest{PreviousSignature: r.previousSignature})
}

func UnmarshalThirdPartyBlockRequest(serialized []byte) (*ThirdPartyBlockRequest, error) {
	req := new(pb.ThirdPartyBlockRequest)
	if err := proto.Unmarshal(serialized, req); err != nil {
		return nil, err
	}
	// Set only by implementations of the deprecated v0 flow.
	if req.LegacyPreviousKey != nil || len(req.LegacyPublicKeys) > 0 {
		return nil, errors.New("biscuit: third-party block request uses the legacy format")
	}
	if len(req.PreviousSignature) == 0 {
		return nil, errors.New("biscuit: third-party block request without previous signature")
	}
	return &ThirdPartyBlockRequest{previousSignature: req.PreviousSignature}, nil
}

// NewThirdPartyBlockBuilder creates the builder for a third-party block,
// which has its own symbol table and does not know the token's.
func NewThirdPartyBlockBuilder() BlockBuilder {
	return NewBlockBuilder(defaultSymbolTable.Clone())
}

// CreateBlock builds and signs the block with the third party's key: an
// ed25519.PrivateKey, an *ecdsa.PrivateKey on elliptic.P256(), or any opaque
// [crypto.Signer] / [crypto.MessageSigner] for those algorithms. The builder
// must come from [NewThirdPartyBlockBuilder].
func (r *ThirdPartyBlockRequest) CreateBlock(key crypto.Signer, builder BlockBuilder) (*ThirdPartyBlockContents, error) {
	if _, err := validateSigner(key); err != nil {
		return nil, err
	}
	alg, pubBytes, err := publicKeyInfo(key.Public())
	if err != nil {
		return nil, err
	}
	if bb, ok := builder.(*blockBuilder); !ok || bb.symbolsStart != defaultSymbolTable.Len() || len(bb.publicKeys) > 0 {
		return nil, errors.New("biscuit: a third-party block must be built with NewThirdPartyBlockBuilder")
	}

	block := builder.Build()
	block.version = max(block.version, blockVersion3_2)
	protoBlock, err := tokenBlockToProtoBlock(block, nil)
	if err != nil {
		return nil, err
	}
	payload, err := proto.Marshal(protoBlock)
	if err != nil {
		return nil, err
	}

	signature, err := signPayload(key, rand.Reader, externalSignaturePayload(payload, r.previousSignature, signatureVersionV1))
	if err != nil {
		return nil, err
	}

	return &ThirdPartyBlockContents{
		payload: payload,
		externalSignature: &pb.ExternalSignature{
			Signature: signature,
			PublicKey: &pb.PublicKey{
				Algorithm: alg.Enum(),
				Key:       pubBytes,
			},
		},
	}, nil
}

// ThirdPartyBlockContents is a block serialized and signed by a third party,
// to append to the token the request came from.
type ThirdPartyBlockContents struct {
	payload           []byte
	externalSignature *pb.ExternalSignature
}

func (c *ThirdPartyBlockContents) Serialize() ([]byte, error) {
	return proto.Marshal(&pb.ThirdPartyBlockContents{Payload: c.payload, ExternalSignature: c.externalSignature})
}

func UnmarshalThirdPartyBlockContents(serialized []byte) (*ThirdPartyBlockContents, error) {
	contents := new(pb.ThirdPartyBlockContents)
	if err := proto.Unmarshal(serialized, contents); err != nil {
		return nil, err
	}
	if contents.ExternalSignature == nil || len(contents.Payload) == 0 {
		return nil, errors.New("biscuit: incomplete third-party block contents")
	}
	return &ThirdPartyBlockContents{payload: contents.Payload, externalSignature: contents.ExternalSignature}, nil
}

// PublicKey is the key the third party signed with.
func (c *ThirdPartyBlockContents) PublicKey() (PublicKey, error) {
	return protoPublicKeyToTokenPublicKey(c.externalSignature.GetPublicKey())
}

// AppendThirdPartyBlock appends a block signed by a third party. The block
// must have been made for this token (from its ThirdPartyRequest) and signed
// by expectedKey, an ed25519.PublicKey or an *ecdsa.PublicKey on P-256. A nil
// rng uses crypto/rand.
func (b *Biscuit) AppendThirdPartyBlock(rng io.Reader, expectedKey crypto.PublicKey, contents *ThirdPartyBlockContents) (*Biscuit, error) {
	signer, alg, err := b.nextSigner("biscuit: append failed, token is sealed")
	if err != nil {
		return nil, fmt.Errorf("biscuit: append failed: %w", err)
	}

	expected, err := PublicKeyFrom(expectedKey)
	if err != nil {
		return nil, err
	}
	provided, err := contents.PublicKey()
	if err != nil {
		return nil, err
	}
	if !expected.Equal(provided) {
		return nil, fmt.Errorf("biscuit: third-party block signed by %s, expected %s", provided, expected)
	}

	previous := make([]*pb.SignedBlock, 0, 1+len(b.container.Blocks))
	previous = append(previous, b.container.Authority)
	previous = append(previous, b.container.Blocks...)
	previousSignature := previous[len(previous)-1].GetSignature()
	candidate := &pb.SignedBlock{
		Block:             contents.payload,
		ExternalSignature: contents.externalSignature,
		Version:           proto.Uint32(signatureVersionV1),
	}
	if err := verifyExternalSignature(candidate, previousSignature); err != nil {
		return nil, err
	}

	pbBlock := new(pb.Block)
	if err := proto.Unmarshal(contents.payload, pbBlock); err != nil {
		return nil, err
	}
	block, err := thirdPartyBlock(pbBlock, contents.externalSignature)
	if err != nil {
		return nil, err
	}

	signedBlock, nextSecret, err := signBlock(signer, alg, contents.payload, block.version, contents.externalSignature, rng, previous...)
	if err != nil {
		return nil, err
	}

	authority := new(Block)
	*authority = *b.authority
	blocks := make([]*Block, len(b.blocks)+1)
	for i, oldBlock := range b.blocks {
		blocks[i] = new(Block)
		*blocks[i] = *oldBlock
	}
	blocks[len(b.blocks)] = block

	container := &pb.Biscuit{
		RootKeyId: b.container.RootKeyId,
		Authority: b.container.Authority,
		Blocks:    append(append([]*pb.SignedBlock{}, b.container.Blocks...), signedBlock),
		Proof:     &pb.Proof{Content: &pb.Proof_NextSecret{NextSecret: nextSecret}},
	}

	// The token's symbol and key tables are not extended by a third-party block.
	return &Biscuit{
		authority:  authority,
		blocks:     blocks,
		symbols:    b.symbols.Clone(),
		publicKeys: b.publicKeys,
		container:  container,
	}, nil
}
