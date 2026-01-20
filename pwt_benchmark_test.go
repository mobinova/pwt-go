package pwt

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/structpb"
)

func createTestToken() (string, error) {
	body := &TokenBody{
		Iss: "test_issuer",
		Sub: "test_subject",
		Exp: time.Now().Add(10 * time.Minute).Unix(),
		Iat: time.Now().Unix(),
		Payload: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"role": structpb.NewStringValue("admin"),
			},
		},
	}

	token := NewWithClaims(jwt.SigningMethodHS256, body)
	return token.SignedString([]byte("secret"))
}

func createTestTokenEd25519() (string, ed25519.PublicKey, ed25519.PrivateKey, error) {
	body := &TokenBody{
		Iss: "test_issuer",
		Sub: "test_subject",
		Exp: time.Now().Add(10 * time.Minute).Unix(),
		Iat: time.Now().Unix(),
		Payload: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"role": structpb.NewStringValue("admin"),
			},
		},
	}

	key, p, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", nil, nil, err
	}
	token := NewWithClaims(jwt.SigningMethodEdDSA, body)
	signed, err := token.SignedString(p)
	if err != nil {
		return "", nil, nil, err
	}
	return signed, key, p, nil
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

func createTestTokenRS256() (string, *rsa.PrivateKey, error) {
	body := &TokenBody{
		Iss: "test_issuer",
		Sub: "test_subject",
		Exp: time.Now().Add(10 * time.Minute).Unix(),
		Iat: time.Now().Unix(),
		Payload: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"role": structpb.NewStringValue("admin"),
			},
		},
	}

	privateKey, err := generatePrivateKey(rsaBitSize)
	if err != nil {
		return "", nil, err
	}

	token := NewWithClaims(jwt.SigningMethodRS256, body)
	signed, err := token.SignedString(privateKey)
	if err != nil {
		return "", nil, err
	}
	return signed, privateKey, nil
}

func BenchmarkParseRS256(b *testing.B) {
	tokenStr, privkey, err := createTestTokenRS256()
	if err != nil {
		b.Fatalf("setup failed: %v", err)
	}
	keyFunc := func(tok *Token) (interface{}, error) {
		return &privkey.PublicKey, nil
	}

	//fmt.Printf("RS256 : %s : %d\n", tokenStr, len(tokenStr))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Parse(tokenStr, keyFunc)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseHS256(b *testing.B) {
	tokenStr, err := createTestToken()
	if err != nil {
		b.Fatalf("setup failed: %v", err)
	}
	keyFunc := func(tok *Token) (interface{}, error) {
		return []byte("secret"), nil
	}

	//fmt.Printf("HS256 : %s : %d\n", tokenStr, len(tokenStr))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Parse(tokenStr, keyFunc)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseEd25519(b *testing.B) {
	tokenStr, pubKey, _, err := createTestTokenEd25519()
	if err != nil {
		b.Fatalf("setup failed: %v", err)
	}
	keyFunc := func(tok *Token) (interface{}, error) {
		return pubKey, nil
	}

	//fmt.Printf("Ed25519 : %s : %d\n", tokenStr, len(tokenStr))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := Parse(tokenStr, keyFunc)
		if err != nil {
			b.Fatal(err)
		}
	}
}

func createStandardJWT() (string, error) {
	claims := jwt.MapClaims{
		"iss":  "test_issuer",
		"sub":  "test_subject",
		"exp":  time.Now().Add(10 * time.Minute).Unix(),
		"iat":  time.Now().Unix(),
		"role": "admin",
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte("secret"))
}

func BenchmarkStandardJWTParse(b *testing.B) {
	tokenStr, err := createStandardJWT()
	if err != nil {
		b.Fatalf("setup failed: %v", err)
	}
	keyFunc := func(token *jwt.Token) (interface{}, error) {
		return []byte("secret"), nil
	}

	//fmt.Printf("JWTParse HS256 : %s : %d\n", tokenStr, len(tokenStr))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := jwt.Parse(tokenStr, keyFunc)
		if err != nil {
			b.Fatal(err)
		}
	}
}
