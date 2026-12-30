package access

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"log/slog"

	"connectrpc.com/connect/v2"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/trust"
	wrapperspb "google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	ErrCertificateEncode = Error("certificate encode error")
	ErrPublicKeyMarshal  = Error("public key marshal error")
)

func (p *Provider) lookupKid(ctx context.Context, algorithm string) (string, error) {
	if p.KeyDelegator != nil {
		k, err := p.KeyDelegator.FindKeyByAlgorithm(ctx, algorithm, false)
		if err == nil {
			return string(k.ID()), nil
		}
		p.Logger.WarnContext(ctx, "checkpoint KeyIndex.FindKeyByAlgorithm failed", slog.Any("error", err))
	}

	if len(p.Keyring) == 0 {
		p.Logger.WarnContext(ctx, "no default keys found", slog.String("algorithm", algorithm))
		cause := errors.Join(ErrConfig, errors.New("no default keys configured"))
		return "", connect.NewError(connect.CodeNotFound, cause.Error()).WithCause(cause)
	}

	for _, k := range p.Keyring {
		if k.Algorithm == algorithm && !k.Legacy {
			return k.KID, nil
		}
	}
	p.Logger.WarnContext(ctx, "no (non-legacy) key for requested algorithm", slog.String("algorithm", algorithm))
	cause := errors.Join(ErrConfig, errors.New("no default key for algorithm"))
	return "", connect.NewError(connect.CodeNotFound, cause.Error()).WithCause(cause)
}

func (p *Provider) LegacyPublicKey(ctx context.Context, req *kaspb.LegacyPublicKeyRequest) (*wrapperspb.StringValue, error) {
	algorithm := req.GetAlgorithm()
	if algorithm == "" {
		algorithm = security.AlgorithmRSA2048
	}
	var pem string
	var err error

	// Find the key ID
	kid, err := p.lookupKid(ctx, algorithm)
	if err != nil {
		return nil, err
	}

	// Convert string KID to KeyIdentifier type
	keyID := trust.KeyIdentifier(kid)

	// Find the key by ID
	keyDetails, err := p.KeyDelegator.FindKeyByID(ctx, keyID)
	if err != nil {
		p.Logger.ErrorContext(ctx, "checkpoint SecurityProvider.FindKeyByID failed", slog.Any("error", err))
		cause := errors.Join(ErrConfig, errors.New("configuration error"))
		return nil, connect.NewError(connect.CodeInternal, cause.Error()).WithCause(cause)
	}

	switch algorithm {
	case security.AlgorithmECP256R1:
		// For EC keys, return the certificate
		pem, err = keyDetails.ExportCertificate(ctx)
		if err != nil {
			p.Logger.ErrorContext(ctx, "keyDetails.ExportCertificate failed", slog.Any("error", err))
			cause := errors.Join(ErrConfig, errors.New("configuration error"))
			return nil, connect.NewError(connect.CodeInternal, cause.Error()).WithCause(cause)
		}
	case security.AlgorithmRSA2048, security.AlgorithmRSA3072, security.AlgorithmHPQTXWing,
		security.AlgorithmHPQTSecp256r1MLKEM768, security.AlgorithmHPQTSecp384r1MLKEM1024,
		security.AlgorithmMLKEM768, security.AlgorithmMLKEM1024, "":
		// For RSA keys, return the public key in PKCS8 format
		pem, err = keyDetails.ExportPublicKey(ctx, trust.KeyTypePKCS8)
		if err != nil {
			p.Logger.ErrorContext(ctx, "keyDetails.ExportPublicKey failed", slog.Any("error", err))
			cause := errors.Join(ErrConfig, errors.New("configuration error"))
			return nil, connect.NewError(connect.CodeInternal, cause.Error()).WithCause(cause)
		}
	default:
		cause := errors.Join(ErrConfig, errors.New("invalid algorithm"))
		return nil, connect.NewError(connect.CodeNotFound, cause.Error()).WithCause(cause)
	}

	return &wrapperspb.StringValue{Value: pem}, nil
}

func (p *Provider) PublicKey(ctx context.Context, req *kaspb.PublicKeyRequest) (*kaspb.PublicKeyResponse, error) {
	ctx, span := p.Start(ctx, "PublicKey")
	defer span.End()

	algorithm := req.GetAlgorithm()
	if algorithm == "" {
		algorithm = security.AlgorithmRSA2048
	}
	fmt := req.GetFmt()

	// Find the key ID
	kid, err := p.lookupKid(ctx, algorithm)
	if err != nil {
		return nil, err
	}

	// Convert string KID to KeyIdentifier type
	keyID := trust.KeyIdentifier(kid)

	r := func(value, kid string, err error) (*kaspb.PublicKeyResponse, error) {
		if errors.Is(err, security.ErrCertNotFound) {
			p.Logger.ErrorContext(ctx,
				"no key found for",
				slog.String("kid", kid),
				slog.String("algorithm", algorithm),
				slog.String("fmt", fmt),
				slog.Any("err", err),
			)
			return nil, connect.NewError(connect.CodeNotFound, security.ErrCertNotFound.Error()).WithCause(security.ErrCertNotFound)
		} else if err != nil {
			p.Logger.ErrorContext(ctx,
				"configuration error for key lookup",
				slog.String("kid", kid),
				slog.String("algorithm", algorithm),
				slog.String("fmt", fmt),
				slog.Any("err", err),
			)
			return nil, connect.NewError(connect.CodeInternal, ErrInternal.Error()).WithCause(ErrInternal)
		}
		if req.GetV() == "1" {
			p.Logger.WarnContext(ctx,
				"hiding kid in public key response for legacy client",
				slog.String("kid", kid),
				slog.String("v", req.GetV()),
			)
			return &kaspb.PublicKeyResponse{PublicKey: value}, nil
		}
		return &kaspb.PublicKeyResponse{PublicKey: value, Kid: kid}, nil
	}

	// Find the key by ID
	keyDetails, err := p.KeyDelegator.FindKeyByID(ctx, keyID)
	if err != nil {
		return r("", kid, err)
	}

	switch algorithm {
	case security.AlgorithmECP256R1:
		// For EC keys, export the public key
		ecPublicKeyPem, err := keyDetails.ExportPublicKey(ctx, trust.KeyTypePKCS8)
		return r(ecPublicKeyPem, kid, err)
	case security.AlgorithmHPQTXWing,
		security.AlgorithmHPQTSecp256r1MLKEM768,
		security.AlgorithmHPQTSecp384r1MLKEM1024,
		security.AlgorithmMLKEM768,
		security.AlgorithmMLKEM1024:
		switch fmt {
		case "pkcs8", "":
			publicKeyPEM, err := keyDetails.ExportPublicKey(ctx, trust.KeyTypePKCS8)
			return r(publicKeyPEM, kid, err)
		}
	case security.AlgorithmRSA2048, security.AlgorithmRSA3072:
		fallthrough
	case "":
		switch fmt {
		case "jwk":
			// For JWK format, export the public key as JWK
			rsaPublicKeyPem, err := keyDetails.ExportPublicKey(ctx, trust.KeyTypeJWK)
			return r(rsaPublicKeyPem, kid, err)
		case "pkcs8":
			fallthrough
		case "":
			// For PKCS8 format, export the public key as PKCS8
			rsaPublicKeyPem, err := keyDetails.ExportPublicKey(ctx, trust.KeyTypePKCS8)
			return r(rsaPublicKeyPem, kid, err)
		}
	}
	return nil, connect.NewError(connect.CodeNotFound, "invalid algorithm or format")
}

func exportRsaPublicKeyAsPemStr(pubkey *rsa.PublicKey) (string, error) {
	pubkeyBytes, err := x509.MarshalPKIXPublicKey(pubkey)
	if err != nil {
		return "", errors.Join(ErrPublicKeyMarshal, err)
	}
	pubkeyPem := pem.EncodeToMemory(
		&pem.Block{
			Type:    "PUBLIC KEY",
			Headers: nil,
			Bytes:   pubkeyBytes,
		},
	)

	return string(pubkeyPem), nil
}

func exportEcPublicKeyAsPemStr(pubkey *ecdsa.PublicKey) (string, error) {
	pubkeyBytes, err := x509.MarshalPKIXPublicKey(pubkey)
	if err != nil {
		return "", errors.Join(ErrPublicKeyMarshal, err)
	}
	pubkeyPem := pem.EncodeToMemory(
		&pem.Block{
			Type:    "PUBLIC KEY",
			Headers: nil,
			Bytes:   pubkeyBytes,
		},
	)

	return string(pubkeyPem), nil
}

func exportCertificateAsPemStr(cert *x509.Certificate) (string, error) {
	certBytes := cert.Raw
	certPem := pem.EncodeToMemory(
		&pem.Block{
			Type:    "CERTIFICATE",
			Headers: nil,
			Bytes:   certBytes,
		},
	)
	if certPem == nil {
		return "", ErrCertificateEncode
	}
	return string(certPem) + "\n", nil
}

type Error string

func (e Error) Error() string {
	return string(e)
}
