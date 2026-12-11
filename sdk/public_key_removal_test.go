package sdk

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/protocol/go/policy"
)

func (s *TDFSuite) Test_EncryptionRequiresConfiguredKeys() {
	var kasCalls atomic.Int32
	kas := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		kasCalls.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer kas.Close()

	for _, algorithm := range []ocrypto.KeyType{ocrypto.RSA2048Key, ocrypto.RSA4096Key, ocrypto.EC384Key, ocrypto.EC521Key} {
		for _, autoconfigure := range []bool{true, false} {
			s.Run(string(algorithm)+"/autoconfigure="+strconv.FormatBool(autoconfigure), func() {
				s.fakeWellKnown = createWellKnown(nil)
				var output bytes.Buffer
				_, err := s.sdk.CreateTDF(&output, bytes.NewReader([]byte("payload")),
					WithAutoconfigure(autoconfigure),
					WithWrappingKeyAlg(algorithm),
					WithKasInformation(KASInfo{URL: kas.URL, Default: true}),
				)
				s.Require().ErrorIs(err, ErrBaseKeyNotFound)
				s.Require().ErrorContains(err, "configure a platform Base Key")
				s.Empty(output.Bytes())
			})
		}
	}
	s.Zero(kasCalls.Load(), "encryption must not contact PublicKey")
}

func (s *TDFSuite) Test_URLOnlyAttributeGrantUsesBaseKey() {
	value := mockValueFor(rel2aus)
	value.KasKeys = nil
	value.Grants = []*policy.KeyAccessServer{{Uri: "https://legacy.kas/"}}
	for _, hasBaseKey := range []bool{false, true} {
		s.Run("base-key="+strconv.FormatBool(hasBaseKey), func() {
			s.fakeWellKnown = createWellKnown(nil)
			if hasBaseKey {
				s.fakeWellKnown = createWellKnown(createTestBaseKeyMap(&s.Suite,
					policy.Algorithm_ALGORITHM_RSA_2048, baseKeyKID, mockRSAPublicKey1, s.kasTestURLLookup[baseKeyURL]))
			}
			cfg, err := newTDFConfig(WithDataAttributeValues(value))
			s.Require().NoError(err)
			err = cfg.initKAOTemplate(s.T().Context(), *s.sdk)
			if !hasBaseKey {
				s.Require().ErrorIs(err, ErrBaseKeyNotFound)
				return
			}
			s.Require().NoError(err)
			s.Require().Len(cfg.kaoTemplate, 1)
			s.Equal(baseKeyKID, cfg.kaoTemplate[0].kid)
		})
	}
}

func (s *TDFSuite) Test_AttributeKeysDoNotRequireBaseKey() {
	s.fakeWellKnown = createWellKnown(nil)
	value := mockValueFor(mpa)
	cfg, err := newTDFConfig(WithDataAttributeValues(value))
	s.Require().NoError(err)
	s.Require().NoError(cfg.initKAOTemplate(s.T().Context(), *s.sdk))
	s.Require().NotEmpty(cfg.kaoTemplate)
	s.Equal("r2", cfg.kaoTemplate[0].kid)
}

func (s *TDFSuite) Test_ExplicitKeyCacheMissFailsWithoutPublicKey() {
	for _, splitPlan := range []bool{false, true} {
		s.Run("split-plan="+strconv.FormatBool(splitPlan), func() {
			cfg, err := newTDFConfig(WithAutoconfigure(false))
			s.Require().NoError(err)
			if splitPlan {
				cfg.splitPlan = []keySplitStep{{KAS: "https://legacy.kas/"}}
				err = cfg.initKAOTemplate(s.T().Context(), *s.sdk)
			} else {
				cfg.kaoTemplate = []kaoTpl{{KAS: "https://legacy.kas/", kid: "missing"}}
				_, err = s.sdk.templateSplitShares(s.T().Context(), cfg, make([]byte, 32))
			}
			s.Require().ErrorIs(err, errKasPubKeyMissing)
		})
	}
}

func (s *TDFSuite) Test_ExplicitCachedKeysDoNotRequireBaseKey() {
	s.fakeWellKnown = createWellKnown(nil)
	const kasURL = "https://explicit-cache.kas/"
	s.Require().NoError(s.sdk.StoreKASKeys(kasURL, &policy.KasPublicKeySet{
		Keys: []*policy.KasPublicKey{{
			Kid: "explicit", Pem: mockRSAPublicKey1,
			Alg: policy.KasPublicKeyAlgEnum_KAS_PUBLIC_KEY_ALG_ENUM_RSA_2048,
		}},
	}))
	cfg, err := newTDFConfig(WithKasInformation(KASInfo{URL: kasURL}))
	s.Require().NoError(err)
	s.Require().NoError(cfg.initKAOTemplate(s.T().Context(), *s.sdk))
	s.Require().Len(cfg.kaoTemplate, 1)
	s.Equal("explicit", cfg.kaoTemplate[0].kid)
	s.Equal(mockRSAPublicKey1, cfg.kaoTemplate[0].pem)
}

func (s *TDFSuite) Test_BaseKeyAlgorithmsWithoutPublicKeyFallback() {
	for _, tc := range []struct {
		algorithm policy.Algorithm
		keyType   ocrypto.KeyType
		pem       string
	}{
		{policy.Algorithm_ALGORITHM_RSA_2048, ocrypto.RSA2048Key, mockRSAPublicKey1},
		{policy.Algorithm_ALGORITHM_EC_P256, ocrypto.EC256Key, mockECPublicKey1},
	} {
		s.Run(string(tc.keyType), func() {
			s.fakeWellKnown = createWellKnown(createTestBaseKeyMap(&s.Suite, tc.algorithm,
				baseKeyKID, tc.pem, s.kases[0].URL))
			cfg, err := newTDFConfig()
			s.Require().NoError(err)
			s.Require().NoError(cfg.initKAOTemplate(s.T().Context(), *s.sdk))
			s.Require().Len(cfg.kaoTemplate, 1)
			s.Equal(tc.keyType, cfg.kaoTemplate[0].algorithm)
			s.Equal(tc.pem, cfg.kaoTemplate[0].pem)
		})
	}
}

func (s *TDFSuite) Test_ExplicitDefaultKeySelection() {
	s.fakeWellKnown = createWellKnown(nil)
	key := s.kases[0].KASInfo
	key.Default = true
	cfg, err := newTDFConfig(WithKasInformation(KASInfo{URL: "https://unused.kas/"}, key))
	s.Require().NoError(err)
	s.Require().NoError(cfg.initKAOTemplate(s.T().Context(), *s.sdk))
	s.Require().Len(cfg.kaoTemplate, 1)
	s.Equal(key.URL, cfg.kaoTemplate[0].KAS)
}
