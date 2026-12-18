package cukes

import (
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v2"
)

func TestPlatformHTTPWriteTimeoutIsOptIn(t *testing.T) {
	for _, timeout := range []time.Duration{0, 35 * time.Second} {
		t.Run(timeout.String(), func(t *testing.T) {
			configPath, err := createPlatformConfiguration(
				&LocalDevOptions{CukesDir: t.TempDir()}, &LocalDevScenarioOptions{}, true, nil, nil, timeout,
			)
			require.NoError(t, err)
			data, err := os.ReadFile(configPath)
			require.NoError(t, err)
			var config struct {
				Server struct {
					HTTP *struct {
						WriteTimeout string `yaml:"writeTimeout"`
					} `yaml:"http"`
				} `yaml:"server"`
			}
			require.NoError(t, yaml.Unmarshal(data, &config))
			if timeout == 0 {
				require.Nil(t, config.Server.HTTP, "ordinary scenarios must retain the production default")
			} else {
				require.NotNil(t, config.Server.HTTP)
				require.Equal(t, timeout.String(), config.Server.HTTP.WriteTimeout)
			}
		})
	}
}

func TestPlatformERSChainTransformersKeepTemplateSection(t *testing.T) {
	transformers := []interface{}{
		map[interface{}]interface{}{"name": "delegation", "config": map[interface{}]interface{}{"max_depth": 2}},
	}
	configPath, err := createPlatformConfiguration(
		&LocalDevOptions{CukesDir: t.TempDir()}, &LocalDevScenarioOptions{}, true, nil,
		&ERSInlineConfig{ChainTransformers: transformers}, 0,
	)
	require.NoError(t, err)
	data, err := os.ReadFile(configPath)
	require.NoError(t, err)
	var config struct {
		Services struct {
			EntityResolution struct {
				Mode              string `yaml:"mode"`
				ClientID          string `yaml:"clientid"`
				ChainTransformers []struct {
					Name   string         `yaml:"name"`
					Config map[string]int `yaml:"config"`
				} `yaml:"chain_transformers"`
			} `yaml:"entityresolution"`
		} `yaml:"services"`
	}
	require.NoError(t, yaml.Unmarshal(data, &config))
	ers := config.Services.EntityResolution
	require.Empty(t, ers.Mode, "template keycloak section must be kept")
	require.Equal(t, "tdf-entity-resolution", ers.ClientID)
	require.Len(t, ers.ChainTransformers, 1)
	require.Equal(t, "delegation", ers.ChainTransformers[0].Name)
	require.Equal(t, 2, ers.ChainTransformers[0].Config["max_depth"])
}
