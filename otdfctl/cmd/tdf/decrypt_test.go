package tdf

import (
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestDecryptFlagCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "decrypt"}
	cmd.Flags().String(sessionEncryptionMechanismFlag, "", "")
	cmd.Flags().String(sessionKeyAlgorithmFlag, "", "")
	return cmd
}

func TestInitDecryptCommand_SessionEncryptionMechanismFlags(t *testing.T) {
	InitDecryptCommand()

	mechFlag := DecryptCmd.Flags().Lookup(sessionEncryptionMechanismFlag)
	require.NotNil(t, mechFlag)
	assert.Empty(t, mechFlag.DefValue, "canonical flag must not hardcode a default")
	assert.Empty(t, mechFlag.Deprecated)

	legacyFlag := DecryptCmd.Flags().Lookup(sessionKeyAlgorithmFlag)
	require.NotNil(t, legacyFlag)
	assert.Empty(t, legacyFlag.DefValue, "deprecated alias must not hardcode a default")
	assert.Contains(t, legacyFlag.Deprecated, "--session-encryption-mechanism")
}

func TestResolveSessionEncryptionMechanism_DefaultOmitted(t *testing.T) {
	cmd := newTestDecryptFlagCmd()
	require.NoError(t, cmd.ParseFlags([]string{}))

	got, err := resolveSessionEncryptionMechanism(cmd)
	require.NoError(t, err)
	assert.Empty(t, got, "omitted flag must delegate to SDK default")
}

func TestResolveSessionEncryptionMechanism_CanonicalSupported(t *testing.T) {
	supported := []ocrypto.KeyType{
		ocrypto.RSA2048Key,
		ocrypto.RSA3072Key,
		ocrypto.RSA4096Key,
		ocrypto.EC256Key,
		ocrypto.EC384Key,
		ocrypto.EC521Key,
		ocrypto.MLKEM768Key,
		ocrypto.MLKEM1024Key,
	}

	for _, want := range supported {
		t.Run(string(want), func(t *testing.T) {
			cmd := newTestDecryptFlagCmd()
			require.NoError(t, cmd.ParseFlags([]string{"--" + sessionEncryptionMechanismFlag, string(want)}))

			got, err := resolveSessionEncryptionMechanism(cmd)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func TestResolveSessionEncryptionMechanism_DeprecatedAlias(t *testing.T) {
	for _, want := range []ocrypto.KeyType{ocrypto.RSA2048Key, ocrypto.RSA3072Key, ocrypto.RSA4096Key, ocrypto.MLKEM768Key} {
		t.Run(string(want), func(t *testing.T) {
			cmd := newTestDecryptFlagCmd()
			require.NoError(t, cmd.ParseFlags([]string{"--" + sessionKeyAlgorithmFlag, string(want)}))

			got, err := resolveSessionEncryptionMechanism(cmd)
			require.NoError(t, err)
			assert.Equal(t, want, got)
		})
	}
}

func TestResolveSessionEncryptionMechanism_ConflictingFlagsRejected(t *testing.T) {
	tests := []struct {
		name string
		args []string
	}{
		{
			name: "different values",
			args: []string{
				"--" + sessionEncryptionMechanismFlag, "mlkem:1024",
				"--" + sessionKeyAlgorithmFlag, "rsa:2048",
			},
		},
		{
			name: "same values",
			args: []string{
				"--" + sessionEncryptionMechanismFlag, "rsa:4096",
				"--" + sessionKeyAlgorithmFlag, "rsa:4096",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cmd := newTestDecryptFlagCmd()
			require.NoError(t, cmd.ParseFlags(tc.args))

			got, err := resolveSessionEncryptionMechanism(cmd)
			require.ErrorContains(t, err, "--session-encryption-mechanism")
			require.ErrorContains(t, err, "--session-key-algorithm")
			assert.Empty(t, got)
		})
	}
}

func TestResolveSessionEncryptionMechanism_InvalidValuesRejected(t *testing.T) {
	invalid := []string{
		"",
		"not-an-alg",
		"rsa:1024",
		string(ocrypto.HybridXWingKey),
		string(ocrypto.HybridSecp256r1MLKEM768Key),
		string(ocrypto.HybridSecp384r1MLKEM1024Key),
	}

	for _, flag := range []string{sessionEncryptionMechanismFlag, sessionKeyAlgorithmFlag} {
		for _, val := range invalid {
			t.Run(flag+"="+val, func(t *testing.T) {
				cmd := newTestDecryptFlagCmd()
				require.NoError(t, cmd.ParseFlags([]string{"--" + flag, val}))

				got, err := resolveSessionEncryptionMechanism(cmd)
				require.ErrorContains(t, err, "unsupported session encryption mechanism")
				assert.Empty(t, got)
			})
		}
	}
}
