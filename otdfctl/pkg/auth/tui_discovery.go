package auth

import (
	"context"
	"errors"
	"net/http"
	"time"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/otdfctl/pkg/utils"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration/wellknownconfigurationconnect"
	"github.com/opentdf/platform/sdk"
)

const tuiRequestTimeout = 15 * time.Second

// The console uses a context-aware, bounded discovery call rather than sdk.New,
// whose discovery uses background contexts and changes the SDK package logger.
func tuiPlatformConfiguration(ctx context.Context, endpoint string, insecure bool) (platformConfiguration, error) {
	normalized, err := utils.NormalizeEndpoint(endpoint)
	if err != nil || normalized.Hostname() == "" || normalized.User != nil {
		return platformConfiguration{}, errors.New("invalid platform endpoint")
	}
	client := tuiHTTPClient(insecure)
	ctx, cancel := context.WithTimeout(ctx, tuiRequestTimeout)
	defer cancel()
	service := wellknownconfigurationconnect.NewWellKnownServiceClient(client, normalized.String())
	response, err := service.GetWellKnownConfiguration(ctx, connect.NewRequest(&wellknownconfiguration.GetWellKnownConfigurationRequest{}))
	if err != nil {
		if ctx.Err() != nil {
			return platformConfiguration{}, ctx.Err()
		}
		return platformConfiguration{}, errors.New("platform configuration unavailable")
	}
	if response.Msg.GetConfiguration() == nil {
		return platformConfiguration{}, errors.New("platform configuration unavailable")
	}
	config := sdk.PlatformConfiguration(response.Msg.GetConfiguration().AsMap())
	authURL, authErr := config.AuthzEndpoint()
	tokenURL, tokenErr := config.TokenEndpoint()
	if authErr != nil || tokenErr != nil {
		return platformConfiguration{}, errors.New("platform authentication configuration unavailable")
	}
	return platformConfiguration{authzEndpoint: authURL, tokenEndpoint: tokenURL}, nil
}

func tuiHTTPClient(insecure bool) *http.Client {
	c := *http.DefaultClient
	if insecure {
		c = *utils.NewHTTPClient(true)
	}
	c.Timeout = tuiRequestTimeout
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}
