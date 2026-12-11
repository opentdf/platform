package wellknownconfiguration

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"sync"

	"connectrpc.com/connect/v2"
	wellknown "github.com/opentdf/platform/protocol/go/wellknownconfiguration"
	"github.com/opentdf/platform/protocol/go/wellknownconfiguration/wellknownconfigurationconnectv2"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"google.golang.org/protobuf/types/known/structpb"
)

type WellKnownService struct {
	logger *logger.Logger
}

var (
	wellKnownConfiguration = make(map[string]any)
	rwMutex                sync.RWMutex
	baseKeyWellKnown       = "base_key"
)

// RegisterConfiguration adds a top-level entry to the well-known configuration.
// New capability advertisements should be grouped under a domain namespace
// (for example, "auth" -> {"dpop": ...}) rather than adding flat
// underscore-prefixed top-level keys.
func RegisterConfiguration(namespace string, config any) error {
	rwMutex.Lock()
	defer rwMutex.Unlock()
	if _, ok := wellKnownConfiguration[namespace]; ok {
		return fmt.Errorf("namespace %s configuration already registered", namespace)
	}
	wellKnownConfiguration[namespace] = config
	return nil
}

func UpdateConfigurationBaseKey(config any) {
	rwMutex.Lock()
	defer rwMutex.Unlock()
	wellKnownConfiguration[baseKeyWellKnown] = config
}

func NewRegistration() *serviceregistry.Service[wellknownconfigurationconnectv2.WellKnownServiceHandler] {
	return &serviceregistry.Service[wellknownconfigurationconnectv2.WellKnownServiceHandler]{
		ServiceOptions: serviceregistry.ServiceOptions[wellknownconfigurationconnectv2.WellKnownServiceHandler]{
			Namespace:              "wellknown",
			ServiceDesc:            &wellknown.WellKnownService_ServiceDesc,
			ConnectRPCRegisterFunc: wellknownconfigurationconnectv2.RegisterWellKnownServiceHandler,
			RegisterFunc: func(srp serviceregistry.RegistrationParams) (wellknownconfigurationconnectv2.WellKnownServiceHandler, serviceregistry.HandlerServer) {
				wk := &WellKnownService{logger: srp.Logger}
				return wk, func(_ context.Context, mux *http.ServeMux) error {
					mux.HandleFunc("GET /.well-known/opentdf-configuration", func(w http.ResponseWriter, _ *http.Request) {
						rwMutex.RLock()
						cfg, err := structpb.NewStruct(wellKnownConfiguration)
						rwMutex.RUnlock()
						if err != nil {
							srp.Logger.Error("failed to create struct for wellknown configuration", slog.String("error", err.Error()))
							http.Error(w, "internal error", http.StatusInternalServerError)
							return
						}
						w.Header().Set("Content-Type", "application/json")
						if err := json.NewEncoder(w).Encode(cfg.AsMap()); err != nil {
							srp.Logger.Error("failed to encode wellknown configuration", slog.String("error", err.Error()))
						}
					})
					return nil
				}
			},
		},
	}
}

func (s WellKnownService) GetWellKnownConfiguration(ctx context.Context, _ *wellknown.GetWellKnownConfigurationRequest) (*wellknown.GetWellKnownConfigurationResponse, error) {
	rwMutex.RLock()
	s.logger.TraceContext(ctx, "wellknown configuration contents", slog.Any("config", wellKnownConfiguration))
	cfg, err := structpb.NewStruct(wellKnownConfiguration)
	rwMutex.RUnlock()
	if err != nil {
		s.logger.Error("failed to create struct for wellknown configuration", slog.String("error", err.Error()))
		return nil, connect.NewError(connect.CodeInternal, "failed to create struct for wellknown configuration")
	}

	rsp := &wellknown.GetWellKnownConfigurationResponse{
		Configuration: cfg,
	}
	return rsp, nil
}
