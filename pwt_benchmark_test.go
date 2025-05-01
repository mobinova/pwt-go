package pwt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"log"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"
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

func createTestTokenEd25519() (string, ed25519.PublicKey, ed25519.PrivateKey) {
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

	key, p, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, nil
	}
	token := NewWithClaims(jwt.SigningMethodEdDSA, payload)
	signed, _ := token.SignedString(p)
	return signed, key, p
}

var rsaBitSize = 4096

// generatePublicKey take a rsa.PublicKey and return bytes suitable for writing to .pub file
// returns in the format "ssh-rsa ..."
func generatePublicKey(privatekey *rsa.PublicKey) ([]byte, error) {
	publicRsaKey, err := ssh.NewPublicKey(privatekey)
	if err != nil {
		return nil, err
	}

	pubKeyBytes := ssh.MarshalAuthorizedKey(publicRsaKey)

	log.Println("Public key generated")
	return pubKeyBytes, nil
}

// generatePrivateKey creates a RSA Private Key of specified byte size
func generatePrivateKey(bitSize int) (*rsa.PrivateKey, error) {
	// Private Key generation
	privateKey, err := rsa.GenerateKey(rand.Reader, bitSize)
	if err != nil {
		return nil, err
	}

	// Validate Private Key
	err = privateKey.Validate()
	if err != nil {
		return nil, err
	}

	return privateKey, nil
}

func createTestTokenRS256() (string, *rsa.PrivateKey) {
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

	privateKey, err := generatePrivateKey(rsaBitSize)
	if err != nil {
		log.Fatal(err.Error())
	}

	token := NewWithClaims(jwt.SigningMethodRS256, payload)
	signed, _ := token.SignedString(privateKey)
	return signed, privateKey
}

func BenchmarkParseRS256(b *testing.B) {
	tokenStr, privkey := createTestTokenRS256()
	keyFunc := func(tok *Token) (interface{}, error) {
		return &privkey.PublicKey, nil
	}

	fmt.Printf("RS256 : %s : %d\n", tokenStr, len(tokenStr))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Parse(tokenStr, keyFunc)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseHS256(b *testing.B) {
	tokenStr := createTestToken()
	keyFunc := func(tok *Token) (interface{}, error) {
		return []byte("secret"), nil
	}

	fmt.Printf("HS256 : %s : %d\n", tokenStr, len(tokenStr))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Parse(tokenStr, keyFunc)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseEd25519(b *testing.B) {
	tokenStr, pubKey, _ := createTestTokenEd25519()
	keyFunc := func(tok *Token) (interface{}, error) {
		return pubKey, nil
	}

	fmt.Printf("Ed25519 : %s : %d\n", tokenStr, len(tokenStr))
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

	fmt.Printf("JWTParse HS256 : %s : %d\n", tokenStr, len(tokenStr))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := jwt.Parse(tokenStr, keyFunc)
		if err != nil {
			b.Fatal(err)
		}
	}
}
