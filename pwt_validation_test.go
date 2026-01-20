package pwt

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestTokenValidation(t *testing.T) {
	payload := &TokenBody{
		Iss: "test",
		Sub: "sub",
		Exp: time.Now().Add(-time.Minute).Unix(), // expired
		Iat: time.Now().Unix(),
	}

	if err := payload.Valid(); err == nil {
		t.Fatal("expected expired error")
	} else if !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expected ErrTokenExpired, got %v", err)
	} else {
		t.Logf("wrapped error (expired): %+v", err)
	}

	payload.Exp = time.Now().Add(time.Minute).Unix()
	if err := payload.Valid(); err != nil {
		t.Fatalf("unexpected error: %+v", err)
	}
}

func TestParseFailsWithInvalidSignature(t *testing.T) {
	tokenStr, err := createTestToken()
	if err != nil {
		t.Fatalf("setup failed: %v", err)
	}
	_, err = Parse(tokenStr, func(tok *Token) (interface{}, error) {
		return []byte("wrong_secret"), nil
	})
	if err == nil {
		t.Fatal("expected invalid signature error")
	} else if !errors.Is(err, jwt.ErrSignatureInvalid) {
		t.Fatalf("expected signature invalid error, got %v", err)
	} else {
		t.Logf("wrapped error (invalid sig): %+v", err)
	}
}

func TestParseFailsWithBadToken(t *testing.T) {
	badToken := "this.is.not.valid"
	_, err := Parse(badToken, nil)
	if err == nil {
		t.Fatal("expected error from malformed token")
	}
	t.Logf("wrapped error (malformed): %+v", err)
}
