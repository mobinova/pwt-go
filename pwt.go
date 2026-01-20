package pwt

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/protobuf/proto"
)

// KeyFunc returns the signing key used to verify a token.
// The function receives the parsed Token and may return
// an error if the key cannot be determined.
type KeyFunc func(*Token) (interface{}, error)

// Token is a Protobuf Web Token consisting of a header,
// body and the signing method used to create it.
type Token struct {
	Header *TokenHeader
	Body   *TokenBody
	Method jwt.SigningMethod
}

// New creates a Token with header version "1.0" using the provided
// signing method.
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

// NewVersioned creates a Token with the supplied version string and
// signing method.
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

// NewWithClaims mirrors jwt.NewWithClaims for compatibility.
func NewWithClaims(method jwt.SigningMethod, body *TokenBody) *Token {
	return &Token{
		Header: &TokenHeader{
			Alg: method.Alg(),
		},
		Body:   body,
		Method: method,
	}
}

// SignedString marshals the token and returns a signed compact string.
// The provided key is passed to the signing method.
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

// Parse decodes tokenString and verifies the signature using keyFunc.
// It returns the parsed Token if verification succeeds.
func Parse(tokenString string, keyFunc KeyFunc) (*Token, error) {
	tokenSegments := strings.Split(tokenString, ".")
	if len(tokenSegments) != 3 {
		return nil, fmt.Errorf("invalid token segment count: %d", len(tokenSegments))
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
		return nil, fmt.Errorf("failed to verify signature: %w", err)
	}

	if err := tok.Body.Valid(); err != nil {
		return nil, fmt.Errorf("token validation failed: %w", err)
	}

	return tok, nil
}
