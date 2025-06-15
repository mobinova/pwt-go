package pwt

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/protobuf/proto"
)

type KeyFunc func(*Token) (interface{}, error)

type Token struct {
	Header *TokenHeader
	Body   *TokenBody
	Method jwt.SigningMethod
}

func New(method jwt.SigningMethod, body *TokenBody) *Token {
	return &Token{
		Header: &TokenHeader{
			Version: "1.0",
			Alg:     method.Alg(),
		},
		Body:   body,
		Method: method,
	}
}

func NewVersioned(method jwt.SigningMethod, body *TokenBody, version string) *Token {
	return &Token{
		Header: &TokenHeader{
			Version: version,
			Alg:     method.Alg(),
		},
		Body:   body,
		Method: method,
	}
}

// NewWithClaims is just for jargon
func NewWithClaims(method jwt.SigningMethod, body *TokenBody) *Token {
	return &Token{
		Header: &TokenHeader{
			Alg: method.Alg(),
		},
		Body:   body,
		Method: method,
	}
}

func (t *Token) SignedString(key interface{}) (string, error) {
	headerBytes, err := proto.Marshal(t.Header)
	if err != nil {
		return "", fmt.Errorf("failed to marshal header: %w", err)
	}
	payloadBytes, err := proto.Marshal(t.Body)
	if err != nil {
		return "", fmt.Errorf("failed to marshal payload: %w", err)
	}

	data := string(append(headerBytes, payloadBytes...))
	sig, err := t.Method.Sign(data, key)
	if err != nil {
		return "", fmt.Errorf("signing failed: %w", err)
	}

	finalToken := strings.Join([]string{
		base64.RawURLEncoding.EncodeToString(headerBytes),
		base64.RawURLEncoding.EncodeToString(payloadBytes),
		base64.RawURLEncoding.EncodeToString(sig),
	}, ".")

	return finalToken, nil
}
func Parse(tokenString string, keyFunc KeyFunc) (*Token, error) {
	tokenSegments := strings.Split(tokenString, ".")
	if len(tokenSegments) != 3 {
		return nil, fmt.Errorf("invalid token segment count: %s", tokenString)
	}

	tok := &Token{
		Header: &TokenHeader{},
		Body:   &TokenBody{},
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(tokenSegments[0])
	if err != nil {
		return nil, fmt.Errorf("failed to decode header: %w", err)
	}
	if err := proto.Unmarshal(headerBytes, tok.Header); err != nil {
		return nil, fmt.Errorf("failed to unmarshal header: %w", err)
	}

	signingMethod := jwt.GetSigningMethod(tok.Header.Alg)
	if signingMethod == nil {
		return nil, fmt.Errorf("unsupported signing method: %s", tok.Header.Alg)
	}
	tok.Method = signingMethod

	payloadBytes, err := base64.RawURLEncoding.DecodeString(tokenSegments[1])
	if err != nil {
		return nil, fmt.Errorf("failed to decode payload: %w", err)
	}
	if err := proto.Unmarshal(payloadBytes, tok.Body); err != nil {
		return nil, fmt.Errorf("failed to unmarshal payload: %w", err)
	}

	if keyFunc == nil {
		return nil, errors.New("keyFunc is nil")
	}
	gotKey, err := keyFunc(tok)
	if err != nil {
		return nil, fmt.Errorf("keyFunc returned error: %w", err)
	}

	sig, err := base64.RawURLEncoding.DecodeString(tokenSegments[2])
	if err != nil {
		return nil, fmt.Errorf("failed to decode signature: %w", err)
	}

	signingString := string(append(headerBytes, payloadBytes...))
	err = signingMethod.Verify(signingString, sig, gotKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign for verification: %w", err)
	}

	return tok, nil
}
