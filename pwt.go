package pwt

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/pkg/errors"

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
		return "", errors.Wrap(err, "failed to marshal header")
	}
	payloadBytes, err := proto.Marshal(t.Body)
	if err != nil {
		return "", errors.Wrap(err, "failed to marshal payload")
	}

	data := string(append(headerBytes, payloadBytes...))
	sig, err := t.Method.Sign(data, key)
	if err != nil {
		return "", errors.Wrap(err, "signing failed")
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
		return nil, fmt.Errorf("invalid token segment count: %s", tokenString)
	}

	tok := &Token{
		Header: &TokenHeader{},
		Body:   &TokenBody{},
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(tokenSegments[0])
	if err != nil {
		return nil, errors.Wrap(err, "failed to decode header")
	}
	if err := proto.Unmarshal(headerBytes, tok.Header); err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal header")
	}

	signingMethod := jwt.GetSigningMethod(tok.Header.Alg)
	if signingMethod == nil {
		return nil, errors.Errorf("unsupported signing method: %s", tok.Header.Alg)
	}
	tok.Method = signingMethod

	payloadBytes, err := base64.RawURLEncoding.DecodeString(tokenSegments[1])
	if err != nil {
		return nil, errors.Wrap(err, "failed to decode payload")
	}
	if err := proto.Unmarshal(payloadBytes, tok.Body); err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal payload")
	}

	if keyFunc == nil {
		return nil, errors.New("keyFunc is nil")
	}
	gotKey, err := keyFunc(tok)
	if err != nil {
		return nil, errors.Wrap(err, "keyFunc returned error")
	}

	sig, err := base64.RawURLEncoding.DecodeString(tokenSegments[2])
	if err != nil {
		return nil, errors.Wrap(err, "failed to decode signature")
	}

	signingString := string(append(headerBytes, payloadBytes...))
	err = signingMethod.Verify(signingString, sig, gotKey)
	if err != nil {
		return nil, errors.Wrap(err, "failed to sign for verification")
	}

	return tok, nil
}
