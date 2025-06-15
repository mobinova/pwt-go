package pwt

import (
	"errors"
	"time"
)

// Sentinel errors for token validation results.
var (
	ErrTokenExpired     = errors.New("token is expired")
	ErrTokenNotValidYet = errors.New("token is not yet valid (nbf)")
)

// Valid Implements jwt.Claims
func (c *TokenBody) Valid() error {
	now := time.Now().Unix()

	if c.Exp != 0 && now >= c.Exp {
		return ErrTokenExpired
	}

	if c.Nbf != 0 && now < c.Nbf {
		return ErrTokenNotValidYet
	}

	return nil
}
