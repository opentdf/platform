package policy

import (
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestGenerateKeyPair_Hybrid(t *testing.T) {
	tests := []struct {
		name    string
		alg     policy.Algorithm
		keyType ocrypto.KeyType
	}{
		{"X-Wing", policy.Algorithm_ALGORITHM_HPQT_XWING, ocrypto.HybridXWingKey},
		{"P256-MLKEM768", policy.Algorithm_ALGORITHM_HPQT_SECP256R1_MLKEM768, ocrypto.HybridSecp256r1MLKEM768Key},
		{"P384-MLKEM1024", policy.Algorithm_ALGORITHM_HPQT_SECP384R1_MLKEM1024, ocrypto.HybridSecp384r1MLKEM1024Key},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			kp, err := generateKeyPair(tt.alg)
			require.NoError(t, err)
			require.Equal(t, tt.keyType, kp.GetKeyType())

			pubPem, err := kp.PublicKeyInPemFormat()
			require.NoError(t, err)
			require.NotEmpty(t, pubPem)

			privPem, err := kp.PrivateKeyInPemFormat()
			require.NoError(t, err)
			require.NotEmpty(t, privPem)
		})
	}
}

func TestGenerateKeyPair_Unsupported(t *testing.T) {
	_, err := generateKeyPair(policy.Algorithm_ALGORITHM_UNSPECIFIED)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported algorithm")
}

func newKeyParamsTestCLI(t *testing.T, flags map[string]string) *cli.Cli {
	t.Helper()
	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().String("algorithm", "", "")
	cmd.Flags().String("mode", "", "")
	cmd.Flags().String("wrapping-key-id", "", "")
	for k, v := range flags {
		require.NoError(t, cmd.Flags().Set(k, v))
	}
	return cli.New(cmd, nil)
}

func TestPrepareKeyParams(t *testing.T) {
	tests := []struct {
		name              string
		flags             map[string]string
		wantAlg           policy.Algorithm
		wantMode          policy.KeyMode
		wantWrappingKeyID string
		wantErrContains   string
	}{
		{
			name: "local mode requires algorithm",
			flags: map[string]string{
				"mode":            "local",
				"wrapping-key-id": "wk-1",
			},
			wantErrContains: "algorithm is required for mode local",
		},
		{
			name: "local mode with algorithm succeeds",
			flags: map[string]string{
				"mode":            "local",
				"algorithm":       "mlkem:768",
				"wrapping-key-id": "wk-1",
			},
			wantAlg:           policy.Algorithm_ALGORITHM_MLKEM_768,
			wantMode:          policy.KeyMode_KEY_MODE_CONFIG_ROOT_KEY,
			wantWrappingKeyID: "wk-1",
		},
		{
			name: "public_key mode allows omitting algorithm",
			flags: map[string]string{
				"mode": "public_key",
			},
			wantAlg:  policy.Algorithm_ALGORITHM_UNSPECIFIED,
			wantMode: policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
		},
		{
			name: "remote mode allows omitting algorithm",
			flags: map[string]string{
				"mode":            "remote",
				"wrapping-key-id": "wk-remote",
			},
			wantAlg:           policy.Algorithm_ALGORITHM_UNSPECIFIED,
			wantMode:          policy.KeyMode_KEY_MODE_REMOTE,
			wantWrappingKeyID: "wk-remote",
		},
		{
			name: "provider mode allows omitting algorithm",
			flags: map[string]string{
				"mode":            "provider",
				"wrapping-key-id": "wk-provider",
			},
			wantAlg:           policy.Algorithm_ALGORITHM_UNSPECIFIED,
			wantMode:          policy.KeyMode_KEY_MODE_PROVIDER_ROOT_KEY,
			wantWrappingKeyID: "wk-provider",
		},
		{
			name: "explicit invalid algorithm still errors",
			flags: map[string]string{
				"mode":      "public_key",
				"algorithm": "not-an-alg",
			},
			wantErrContains: "invalid algorithm",
		},
		{
			name: "invalid mode errors",
			flags: map[string]string{
				"mode": "not-a-mode",
			},
			wantErrContains: "invalid mode",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			alg, mode, wkID, err := prepareKeyParams(newKeyParamsTestCLI(t, tt.flags))
			if tt.wantErrContains != "" {
				require.Error(t, err)
				require.Contains(t, err.Error(), tt.wantErrContains)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.wantAlg, alg)
			require.Equal(t, tt.wantMode, mode)
			require.Equal(t, tt.wantWrappingKeyID, wkID)
		})
	}
}

func TestValidatePublicKey_UnspecifiedDefersToPlatform(t *testing.T) {
	require.NoError(t, validatePublicKey([]byte("arbitrary-pem"), policy.Algorithm_ALGORITHM_UNSPECIFIED))

	err := validatePublicKey([]byte("not a pem"), policy.Algorithm_ALGORITHM_RSA_2048)
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid public key pem")
}
