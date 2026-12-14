package db

import (
	"encoding/base64"
	"testing"

	"github.com/jackc/pgx/v5/pgtype"
	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/unsafe"
	servicedb "github.com/opentdf/platform/service/pkg/db"
	"github.com/stretchr/testify/require"
)

const unsafeUpdateKeyTestUUID = "00000000-0000-0000-0000-000000000000"

func TestValidateUnsafeUpdateKey(t *testing.T) {
	tests := []struct {
		name           string
		existingMode   policy.KeyMode
		requestMode    policy.KeyMode
		providerConfig string
		wantMode       pgtype.Int4
		wantProvider   pgtype.UUID
		wantErr        error
	}{
		{
			name:           "remote from public key only",
			existingMode:   policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
			requestMode:    policy.KeyMode_KEY_MODE_REMOTE,
			providerConfig: unsafeUpdateKeyTestUUID,
			wantMode:       pgtypeInt4(int32(policy.KeyMode_KEY_MODE_REMOTE), true),
			wantProvider:   pgtypeUUID(unsafeUpdateKeyTestUUID),
		},
		{
			name:           "remote from remote",
			existingMode:   policy.KeyMode_KEY_MODE_REMOTE,
			requestMode:    policy.KeyMode_KEY_MODE_REMOTE,
			providerConfig: unsafeUpdateKeyTestUUID,
			wantMode:       pgtypeInt4(int32(policy.KeyMode_KEY_MODE_REMOTE), true),
			wantProvider:   pgtypeUUID(unsafeUpdateKeyTestUUID),
		},
		{
			name:         "public key only from remote",
			existingMode: policy.KeyMode_KEY_MODE_REMOTE,
			requestMode:  policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
			wantMode:     pgtypeInt4(int32(policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY), true),
		},
		{
			name:           "provider config only from remote",
			existingMode:   policy.KeyMode_KEY_MODE_REMOTE,
			requestMode:    policy.KeyMode_KEY_MODE_UNSPECIFIED,
			providerConfig: unsafeUpdateKeyTestUUID,
			wantProvider:   pgtypeUUID(unsafeUpdateKeyTestUUID),
		},
		{
			name:         "public key only from public key only",
			existingMode: policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
			requestMode:  policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
			wantMode:     pgtypeInt4(int32(policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY), true),
		},
		{
			name:           "provider config only from public key only rejected",
			existingMode:   policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
			requestMode:    policy.KeyMode_KEY_MODE_UNSPECIFIED,
			providerConfig: unsafeUpdateKeyTestUUID,
			wantErr:        servicedb.ErrUnsafeUpdateKeyProviderConfigExistingMode,
		},
		{
			name:           "provider config update - invalid provider config",
			existingMode:   policy.KeyMode_KEY_MODE_REMOTE,
			requestMode:    policy.KeyMode_KEY_MODE_UNSPECIFIED,
			providerConfig: "",
			wantErr:        servicedb.ErrUnsafeUpdateKeyProviderConfigRequired,
		},
		{
			name:         "remote requires provider config",
			existingMode: policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
			requestMode:  policy.KeyMode_KEY_MODE_REMOTE,
			wantErr:      servicedb.ErrUnsafeUpdateKeyProviderConfigRequired,
		},
		{
			name:         "provider config only update requires provider config",
			existingMode: policy.KeyMode_KEY_MODE_REMOTE,
			requestMode:  policy.KeyMode_KEY_MODE_UNSPECIFIED,
			wantErr:      servicedb.ErrUnsafeUpdateKeyProviderConfigRequired,
		},
		{
			name:           "public key only rejects provider config",
			existingMode:   policy.KeyMode_KEY_MODE_REMOTE,
			requestMode:    policy.KeyMode_KEY_MODE_PUBLIC_KEY_ONLY,
			providerConfig: unsafeUpdateKeyTestUUID,
			wantErr:        servicedb.ErrUnsafeUpdateKeyProviderConfigNotAllowed,
		},
		{
			name:           "existing config root key rejected before request validation",
			existingMode:   policy.KeyMode_KEY_MODE_CONFIG_ROOT_KEY,
			requestMode:    policy.KeyMode_KEY_MODE_REMOTE,
			providerConfig: unsafeUpdateKeyTestUUID,
			wantErr:        servicedb.ErrUnsafeUpdateKeyExistingModeUnsupported,
		},
		{
			name:         "unsupported target mode rejected",
			existingMode: policy.KeyMode_KEY_MODE_REMOTE,
			requestMode:  policy.KeyMode_KEY_MODE_CONFIG_ROOT_KEY,
			wantErr:      servicedb.ErrUnsafeUpdateKeyTargetModeUnsupported,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotParams, err := validateUnsafeUpdateKey(&policy.KasKey{
				Key: &policy.AsymmetricKey{
					KeyMode: tt.existingMode,
				},
			}, &unsafe.UnsafeUpdateKeyRequest{
				Id:               unsafeUpdateKeyTestUUID,
				TargetKeyMode:    tt.requestMode,
				ProviderConfigId: tt.providerConfig,
			})

			if tt.wantErr != nil {
				require.Error(t, err)
				require.ErrorIs(t, err, tt.wantErr)
				return
			}

			require.NoError(t, err)
			require.Equal(t, unsafeUpdateKeyTestUUID, gotParams.ID)
			require.Equal(t, tt.wantMode, gotParams.KeyMode)
			require.Equal(t, tt.wantProvider, gotParams.ProviderConfigID)
		})
	}
}

func TestResolveKeyAlgorithm(t *testing.T) {
	b64PEM := func(t *testing.T, kt ocrypto.KeyType) string {
		t.Helper()
		kp, err := ocrypto.NewKeyPair(kt)
		require.NoError(t, err)
		pubPEM, err := kp.PublicKeyInPemFormat()
		require.NoError(t, err)
		return base64.StdEncoding.EncodeToString([]byte(pubPEM))
	}

	ecP256PEM := b64PEM(t, ocrypto.EC256Key)
	rsa2048PEM := b64PEM(t, ocrypto.RSA2048Key)
	rsa3072PEM := b64PEM(t, ocrypto.RSA3072Key)
	mlkem768PEM := b64PEM(t, ocrypto.MLKEM768Key)
	mlkem1024PEM := b64PEM(t, ocrypto.MLKEM1024Key)

	tests := []struct {
		name      string
		requested policy.Algorithm
		pemB64    string
		want      policy.Algorithm
		wantErr   error
	}{
		{
			name:      "auto-detect RSA-2048",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    rsa2048PEM,
			want:      policy.Algorithm_ALGORITHM_RSA_2048,
		},
		{
			name:      "auto-detect RSA-4096",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    b64PEM(t, ocrypto.RSA4096Key),
			want:      policy.Algorithm_ALGORITHM_RSA_4096,
		},
		{
			name:      "auto-detect EC P-256",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    ecP256PEM,
			want:      policy.Algorithm_ALGORITHM_EC_P256,
		},
		{
			name:      "auto-detect EC P-384",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    b64PEM(t, ocrypto.EC384Key),
			want:      policy.Algorithm_ALGORITHM_EC_P384,
		},
		{
			name:      "auto-detect EC P-521",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    b64PEM(t, ocrypto.EC521Key),
			want:      policy.Algorithm_ALGORITHM_EC_P521,
		},
		{
			name:      "auto-detect ML-KEM-768",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    mlkem768PEM,
			want:      policy.Algorithm_ALGORITHM_MLKEM_768,
		},
		{
			name:      "auto-detect ML-KEM-1024",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    mlkem1024PEM,
			want:      policy.Algorithm_ALGORITHM_MLKEM_1024,
		},
		{
			name:      "auto-detect Hybrid X-Wing",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    b64PEM(t, ocrypto.HybridXWingKey),
			want:      policy.Algorithm_ALGORITHM_HPQT_XWING,
		},
		{
			name:      "auto-detect Hybrid P-256 + ML-KEM-768",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    b64PEM(t, ocrypto.HybridSecp256r1MLKEM768Key),
			want:      policy.Algorithm_ALGORITHM_HPQT_SECP256R1_MLKEM768,
		},
		{
			name:      "auto-detect Hybrid P-384 + ML-KEM-1024",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    b64PEM(t, ocrypto.HybridSecp384r1MLKEM1024Key),
			want:      policy.Algorithm_ALGORITHM_HPQT_SECP384R1_MLKEM1024,
		},
		{
			name:      "explicit algorithm matching PEM succeeds",
			requested: policy.Algorithm_ALGORITHM_MLKEM_768,
			pemB64:    mlkem768PEM,
			want:      policy.Algorithm_ALGORITHM_MLKEM_768,
		},
		{
			name:      "explicit algorithm mismatching PEM fails",
			requested: policy.Algorithm_ALGORITHM_EC_P256,
			pemB64:    rsa2048PEM,
			wantErr:   servicedb.ErrKeyAlgorithmMismatch,
		},
		{
			name:      "explicit ML-KEM size mismatch fails",
			requested: policy.Algorithm_ALGORITHM_MLKEM_768,
			pemB64:    mlkem1024PEM,
			wantErr:   servicedb.ErrKeyAlgorithmMismatch,
		},
		{
			name:      "auto-detect unsupported RSA-3072 fails",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    rsa3072PEM,
			wantErr:   servicedb.ErrInvalidPublicKeyPEM,
		},
		{
			name:      "explicit algorithm with unsupported RSA-3072 PEM fails",
			requested: policy.Algorithm_ALGORITHM_RSA_2048,
			pemB64:    rsa3072PEM,
			wantErr:   servicedb.ErrKeyAlgorithmMismatch,
		},
		{
			name:      "auto-detect non-PEM base64 fails",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    base64.StdEncoding.EncodeToString([]byte("not-a-pem")),
			wantErr:   servicedb.ErrInvalidPublicKeyPEM,
		},
		{
			name:      "explicit algorithm with legacy non-PEM base64 placeholder stays backwards-compatible",
			requested: policy.Algorithm_ALGORITHM_EC_P256,
			pemB64:    base64.StdEncoding.EncodeToString([]byte("a-pem\n")),
			want:      policy.Algorithm_ALGORITHM_EC_P256,
		},
		{
			name:      "invalid base64 fails",
			requested: policy.Algorithm_ALGORITHM_UNSPECIFIED,
			pemB64:    "not-valid-base64!!!",
			wantErr:   servicedb.ErrExpectedBase64EncodedValue,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveKeyAlgorithm(tt.requested, tt.pemB64)
			if tt.wantErr != nil {
				require.Error(t, err)
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}
