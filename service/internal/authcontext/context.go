// Package authcontext adapts the released v2 context API to internal JWT types.
package authcontext

import (
	"context"
	"encoding/json"

	legacykey "github.com/lestrrat-go/jwx/v2/jwk"
	legacyjwt "github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
	public "github.com/opentdf/platform/service/pkg/auth"
)

type (
	stateKey struct{}
	state    struct {
		token       jwt.Token
		key         jwk.Key
		legacyToken legacyjwt.Token
		legacyKey   legacykey.Key
	}
)

type errorLogger interface {
	ErrorContext(context.Context, string, ...any)
}

func LegacyToken(token jwt.Token) legacyjwt.Token {
	if token == nil {
		return nil
	}
	legacy := legacyjwt.New()
	for _, name := range token.Keys() {
		var value any
		if err := token.Get(name, &value); err != nil {
			return nil
		}
		if err := legacy.Set(name, value); err != nil {
			return nil
		}
	}
	return legacy
}

func ContextWithAuthNInfo(ctx context.Context, key jwk.Key, token jwt.Token, raw string) context.Context {
	var oldKey legacykey.Key
	if key != nil {
		data, err := json.Marshal(key)
		if err == nil {
			oldKey, _ = legacykey.ParseKey(data)
		}
	}
	oldToken := LegacyToken(token)
	ctx = public.ContextWithAuthNInfo(ctx, oldKey, oldToken, raw)
	return context.WithValue(ctx, stateKey{}, state{token: token, key: key, legacyToken: oldToken, legacyKey: oldKey})
}

func GetAccessTokenFromContext(ctx context.Context, log errorLogger) jwt.Token {
	old := public.GetAccessTokenFromContext(ctx, log)
	if cached, ok := ctx.Value(stateKey{}).(state); ok && cached.legacyToken == old {
		return cached.token
	}
	if old == nil {
		return nil
	}
	values, err := old.AsMap(ctx)
	if err != nil {
		return nil
	}
	token := jwt.New()
	for name, value := range values {
		if err := token.Set(name, value); err != nil {
			return nil
		}
	}
	return token
}

func GetJWKFromContext(ctx context.Context, log errorLogger) jwk.Key {
	key := public.GetJWKFromContext(ctx, log)
	if cached, ok := ctx.Value(stateKey{}).(state); ok && cached.legacyKey == key {
		return cached.key
	}
	if key == nil {
		return nil
	}
	data, err := json.Marshal(key)
	if err != nil {
		return nil
	}
	parsed, err := jwk.ParseKey(data)
	if err != nil {
		return nil
	}
	return parsed
}
