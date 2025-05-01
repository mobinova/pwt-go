package pwt

import (
	"errors"
	"time"
)

// Valid Implements jwt.Claims
func (c *TokenPayload) Valid() error {
	now := time.Now().Unix()

	if c.Exp != 0 && now >= c.Exp {
		return errors.New("token is expired")
	}

	if c.Nbf != 0 && now < c.Nbf {
		return errors.New("token is not yet valid (nbf)")
	}

	return nil
}
