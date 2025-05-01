package pwt

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/pkg/errors"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/protobuf/proto"
)

var (
	ErrInvalidToken = errors.New("invalid PWT token")
	ErrExpiredToken = errors.New("token is expired")
)

type Keyfunc func(*Token) (interface{}, error)

type Token struct {
	Header  *TokenHeader
	Payload *TokenPayload
	Method  jwt.SigningMethod
	Valid   bool
}

func NewWithClaims(method jwt.SigningMethod, payload *TokenPayload) *Token {
	return &Token{
		Header: &TokenHeader{
			Alg: method.Alg(),
			Typ: "PWT",
		},
		Payload: payload,
		Method:  method,
		Valid:   false,
	}
}

func (t *Token) SignedString(key interface{}) (string, error) {
	headerBytes, err := proto.Marshal(t.Header)
	if err != nil {
		return "", errors.Wrap(err, "failed to marshal header")
	}
	payloadBytes, err := proto.Marshal(t.Payload)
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
func Parse(tokenString string, keyFunc Keyfunc) (*Token, error) {
	tokenSegments := strings.Split(tokenString, ".")
	if len(tokenSegments) != 3 {
		return nil, fmt.Errorf("invalid token segment count: %s", tokenString)
	}

	tok := &Token{
		Header:  &TokenHeader{},
		Payload: &TokenPayload{},
		Valid:   false,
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
	if err := proto.Unmarshal(payloadBytes, tok.Payload); err != nil {
		return nil, errors.Wrap(err, "failed to unmarshal payload")
	}

	if jwt.SigningMethodNone.Alg() == tok.Method.Alg() {
		tok.Valid = true
		return tok, nil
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

	tok.Valid = true
	return tok, nil
}
