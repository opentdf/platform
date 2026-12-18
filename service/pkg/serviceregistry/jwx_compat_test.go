package serviceregistry_test

import (
	"context"

	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
)

// Service extensions compiled against v2 retain their verification contract.
var _ interface {
	VerifyAccessToken(context.Context, string) (jwt.Token, error)
} = serviceregistry.RegistrationParams{}.AccessTokenVerifier
