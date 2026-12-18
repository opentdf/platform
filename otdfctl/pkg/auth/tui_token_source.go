package auth

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"time"

	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"golang.org/x/oauth2"
)

var ErrTUIProfileChanged = errors.New("profile credentials or endpoint changed")

// Serializes the read/compare/write critical section among TUI sessions in
// this process. The profile store does not offer cross-process compare-and-swap.
var tuiProfileWriteMu sync.Mutex

// TUITokenSource owns one session's credentials and respects its cancellation.
type TUITokenSource struct {
	mu                          sync.Mutex
	ctx                         context.Context //nolint:containedctx // oauth2.TokenSource has no context parameter; session owns the lifetime.
	profile                     *profiles.OtdfctlProfileStore
	endpoint                    string
	insecure, ephemeral, staged bool
	expected, current           profiles.AuthCredentials
	tokenEndpoint               string
	force                       bool
}

// NewTUITokenSource creates a console-only source. A non-nil staged credential
// is not persisted until CommitLogin, after the handler has been constructed.
func NewTUITokenSource(ctx context.Context, profile *profiles.OtdfctlProfileStore, ephemeral bool, staged *profiles.AuthCredentials) *TUITokenSource {
	expected := cloneTUICredentials(profile.GetAuthCredentials())
	current := cloneTUICredentials(expected)
	if staged != nil {
		current = cloneTUICredentials(*staged)
	}
	return &TUITokenSource{ctx: ctx, profile: profile, endpoint: profile.GetEndpoint(), insecure: profile.GetTLSNoVerify(), ephemeral: ephemeral, staged: staged != nil, expected: expected, current: current, tokenEndpoint: current.AccessToken.TokenEndpoint}
}

func cloneTUICredentials(c profiles.AuthCredentials) profiles.AuthCredentials {
	c.Scopes = append([]string(nil), c.Scopes...)
	return c
}

// Prepare validates the pinned or discovered token endpoint before SDK setup.
func (s *TUITokenSource) Prepare() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prepare()
}

//nolint:funcorder // Kept adjacent to its locking public wrapper.
func (s *TUITokenSource) prepare() (string, error) {
	if err := s.ctx.Err(); err != nil {
		return "", err
	}
	if s.current.AuthType != profiles.AuthTypeAccessToken {
		return "", ErrInvalidAuthType
	}
	if s.tokenEndpoint == "" {
		cfg, err := tuiPlatformConfiguration(s.ctx, s.endpoint, s.insecure)
		if err != nil {
			if s.ctx.Err() != nil {
				return "", s.ctx.Err()
			}
			return "", errors.New("could not discover token endpoint")
		}
		s.tokenEndpoint = cfg.tokenEndpoint
	}
	if !safeOIDCEndpoint(s.tokenEndpoint, s.insecure || isLoopbackEndpoint(s.endpoint)) {
		return "", errors.New("unsafe token endpoint")
	}
	return s.tokenEndpoint, nil
}

// Token validates or refreshes with a bounded, non-redirecting HTTP client.
//
//nolint:nestif // Cancellation, invalid grants, and staged persistence need separate handling.
func (s *TUITokenSource) Token() (*oauth2.Token, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	endpoint, err := s.prepare()
	if err != nil {
		return nil, err
	}
	old := s.current
	token := buildToken(&old)
	if token.Valid() && !s.force {
		return token, nil
	}
	if old.AccessToken.RefreshToken == "" {
		return nil, ErrAccessTokenExpired
	}
	clientID := old.AccessToken.ClientID
	if clientID == "" {
		clientID = DefaultPublicClientID
	}
	ctx, cancel := context.WithTimeout(s.ctx, tuiRequestTimeout)
	defer cancel()
	ctx = context.WithValue(ctx, oauth2.HTTPClient, tuiHTTPClient(s.insecure))
	cfg := oauth2.Config{ClientID: clientID, Endpoint: oauth2.Endpoint{TokenURL: endpoint}}
	token, err = cfg.TokenSource(ctx, &oauth2.Token{RefreshToken: old.AccessToken.RefreshToken}).Token()
	if err != nil {
		if s.ctx.Err() != nil {
			return nil, s.ctx.Err()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if isInvalidGrant(err) {
			if !s.staged {
				if err := s.replace(ctx, profiles.AuthCredentials{}); err != nil {
					return nil, err
				}
			}
			return nil, ErrRefreshTokenInvalid
		}
		return nil, ErrRefreshFailed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	expiry := token.Expiry.Unix()
	if token.Expiry.IsZero() {
		token.Expiry = time.Now().Add(time.Hour)
		expiry = token.Expiry.Unix()
	}
	refresh := token.RefreshToken
	if refresh == "" {
		refresh = old.AccessToken.RefreshToken
	}
	updated := profiles.AuthCredentials{AuthType: profiles.AuthTypeAccessToken, AccessToken: profiles.AuthCredentialsAccessToken{ClientID: clientID, AccessToken: token.AccessToken, RefreshToken: refresh, Expiration: expiry, TokenEndpoint: endpoint}}
	if s.staged {
		s.current = updated
	} else if err := s.replace(ctx, updated); err != nil {
		return nil, err
	}
	s.force = false
	return token, nil
}

// Invalidate forces the next request to refresh after a server rejection.
func (s *TUITokenSource) Invalidate() { s.mu.Lock(); defer s.mu.Unlock(); s.force = true }

// CommitLogin saves a staged browser login only if the original profile has not
// changed and the session is still active.
func (s *TUITokenSource) CommitLogin() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.staged {
		return errors.New("login is not staged")
	}
	if err := s.replace(s.ctx, s.current); err != nil {
		return err
	}
	s.staged = false
	return nil
}

// Caller holds s.mu; all TUI profile writes use the same process-wide lock.
func (s *TUITokenSource) replace(ctx context.Context, next profiles.AuthCredentials) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if s.ephemeral {
		s.current = cloneTUICredentials(next)
		s.expected = cloneTUICredentials(next)
		return nil
	}
	tuiProfileWriteMu.Lock()
	defer tuiProfileWriteMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	fresh, err := profiles.LoadOtdfctlProfileStore(profiles.ProfileDriverFileSystem, s.profile.Name())
	if err != nil {
		return errors.New("could not load profile for credential update")
	}
	if fresh.GetEndpoint() != s.endpoint || fresh.GetTLSNoVerify() != s.insecure || !reflect.DeepEqual(cloneTUICredentials(fresh.GetAuthCredentials()), s.expected) {
		return ErrTUIProfileChanged
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.ctx.Err(); err != nil {
		return err
	}
	if err := fresh.SetAuthCredentials(next); err != nil {
		return errors.New("could not save profile credentials")
	}
	s.current = cloneTUICredentials(next)
	s.expected = cloneTUICredentials(next)
	return nil
}
