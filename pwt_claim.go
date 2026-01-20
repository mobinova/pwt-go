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

// Valid implements jwt.Claims.
func (c *TokenBody) Valid() error {
	return c.ValidWithLeeway(0)
}

// ValidWithLeeway validates time-based claims with an allowed clock skew.
func (c *TokenBody) ValidWithLeeway(leeway time.Duration) error {
	if leeway < 0 {
		leeway = -leeway
	}

	now := time.Now().Unix()
	leewaySeconds := int64(leeway.Seconds())

	if c.Exp != 0 && now >= c.Exp+leewaySeconds {
		return ErrTokenExpired
	}

	if c.Nbf != 0 && now < c.Nbf-leewaySeconds {
		return ErrTokenNotValidYet
	}

	return nil
}
