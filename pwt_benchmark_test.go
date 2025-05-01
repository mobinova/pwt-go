package pwt

import (
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"google.golang.org/protobuf/types/known/structpb"
)

func createTestToken() string {
	payload := &TokenPayload{
		Iss: "test_issuer",
		Sub: "test_subject",
		Exp: time.Now().Add(10 * time.Minute).Unix(),
		Iat: time.Now().Unix(),
		CustomFields: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"role": structpb.NewStringValue("admin"),
			},
		},
	}

	token := NewWithClaims(jwt.SigningMethodHS256, payload)
	signed, _ := token.SignedString([]byte("secret"))
	return signed
}

func BenchmarkParse(b *testing.B) {
	tokenStr := createTestToken()
	keyFunc := func(tok *Token) (interface{}, error) {
		return []byte("secret"), nil
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Parse(tokenStr, keyFunc)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func createStandardJWT() string {
	claims := jwt.MapClaims{
		"iss":  "test_issuer",
		"sub":  "test_subject",
		"exp":  time.Now().Add(10 * time.Minute).Unix(),
		"iat":  time.Now().Unix(),
		"role": "admin",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, _ := token.SignedString([]byte("secret"))
	return signed
}

func BenchmarkStandardJWTParse(b *testing.B) {
	tokenStr := createStandardJWT()
	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return []byte("secret"), nil
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := jwt.Parse(tokenStr, keyFunc)
		if err != nil {
			b.Fatal(err)
		}
	}
}
