package authorization

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"connectrpc.com/connect/v2"
	"github.com/creasty/defaults"
	"github.com/go-playground/validator/v10"
	"github.com/go-viper/mapstructure/v2"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/opentdf/platform/lib/flattening"
	"github.com/opentdf/platform/protocol/go/authorization"
	"github.com/opentdf/platform/protocol/go/authorization/authorizationconnectv2"
	"github.com/opentdf/platform/protocol/go/common"
	"github.com/opentdf/platform/protocol/go/entity"
	entityresolution "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	attr "github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	otdf "github.com/opentdf/platform/sdk"
	policies "github.com/opentdf/platform/service/authorization/policies"
	ent "github.com/opentdf/platform/service/entity"
	"github.com/opentdf/platform/service/internal/access"
	"github.com/opentdf/platform/service/internal/connectcompat"
	"github.com/opentdf/platform/service/internal/entitlements"
	"github.com/opentdf/platform/service/internal/subjectmappingbuiltin"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/opentdf/platform/service/pkg/db"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var ErrEmptyStringAttribute = errors.New("resource attributes must have at least one attribute value fqn")

// maxEntitleableFQNsPerRequest mirrors the proto max_items limit on
// GetEntitleableAttributesByFqnsRequest.fqns, so batches never exceed what the
// server-side request validation accepts.
const maxEntitleableFQNsPerRequest = 250

type AuthorizationService struct { //nolint:revive // AuthorizationService is a valid name for this struct
	sdk    *otdf.SDK
	config *Config
	logger *logger.Logger
	eval   rego.PreparedEvalQuery
	trace.Tracer
}

type Config struct {
	// Custom Rego Policy To Load
	Rego CustomRego `mapstructure:"rego"`
}

type CustomRego struct {
	// Path to Rego file
	Path string `mapstructure:"path" json:"path"`
	// Rego Query
	Query string `mapstructure:"query" json:"query" default:"data.opentdf.entitlements.attributes"`
}

func OnConfigUpdate(as *AuthorizationService) serviceregistry.OnConfigUpdateHook {
	return func(_ context.Context, cfg config.ServiceConfig) error {
		err := mapstructure.Decode(cfg, as.config)
		if err != nil {
			return fmt.Errorf("invalid auth svc cfg [%v] %w", cfg, err)
		}

		//nolint:contextcheck // context is not needed here
		if err = as.loadRegoAndBuiltins(as.config); err != nil {
			return fmt.Errorf("failed to load rego and builtins: %w", err)
		}

		as.logger.Info("authorization service config reloaded")

		return nil
	}
}

func NewRegistration() *serviceregistry.Service[authorizationconnectv2.AuthorizationServiceHandler] {
	as := new(AuthorizationService)
	onUpdateConfig := OnConfigUpdate(as)

	return &serviceregistry.Service[authorizationconnectv2.AuthorizationServiceHandler]{
		ServiceOptions: serviceregistry.ServiceOptions[authorizationconnectv2.AuthorizationServiceHandler]{
			Namespace:              "authorization",
			ServiceDesc:            &authorization.AuthorizationService_ServiceDesc,
			ConnectRPCRegisterFunc: authorizationconnectv2.RegisterAuthorizationServiceHandler,
			OnConfigUpdate:         onUpdateConfig,
			RegisterFunc: func(srp serviceregistry.RegistrationParams) (authorizationconnectv2.AuthorizationServiceHandler, serviceregistry.HandlerServer) {
				authZCfg := new(Config)

				logger := srp.Logger

				// default ERS endpoint
				as.sdk = srp.SDK
				as.logger = logger
				if err := srp.RegisterReadinessCheck("authorization", as.IsReady); err != nil {
					logger.Error("failed to register authorization readiness check", slog.String("error", err.Error()))
				}

				// Read in config defaults only on first register
				if err := defaults.Set(authZCfg); err != nil {
					panic(fmt.Errorf("failed to set defaults for authorization service config: %w", err))
				}

				// Only decode config if it exists
				if srp.Config != nil {
					if err := mapstructure.Decode(srp.Config, &authZCfg); err != nil {
						panic(fmt.Errorf("invalid auth svc cfg [%v] %w", srp.Config, err))
					}
				}

				// Validate Config
				validate := validator.New(validator.WithRequiredStructEnabled())
				if err := validate.Struct(authZCfg); err != nil {
					var invalidValidationError *validator.InvalidValidationError
					if errors.As(err, &invalidValidationError) {
						logger.Error("error validating authorization service config", slog.String("error", err.Error()))
						panic(fmt.Errorf("error validating authorization service config: %w", err))
					}

					var validationErrors validator.ValidationErrors
					if errors.As(err, &validationErrors) {
						for _, err := range validationErrors {
							logger.Error("error validating authorization service config", slog.String("error", err.Error()))
							panic(fmt.Errorf("error validating authorization service config: %w", err))
						}
					}
				}

				if err := as.loadRegoAndBuiltins(authZCfg); err != nil {
					logger.Error("failed to load rego and builtins", slog.String("error", err.Error()))
					panic(fmt.Errorf("failed to load rego and builtins: %w", err))
				}
				as.config = authZCfg
				as.Tracer = srp.Tracer
				logger.Debug("authorization service config")

				return as, nil
			},
		},
	}
}

// TODO: Not sure what we want to check here?
func (as AuthorizationService) IsReady(ctx context.Context) error {
	as.logger.TraceContext(ctx, "checking readiness of authorization service")
	return nil
}

func (as *AuthorizationService) GetDecisionsByToken(ctx context.Context, req *authorization.GetDecisionsByTokenRequest) (*authorization.GetDecisionsByTokenResponse, error) {
	ctx, span := as.Start(ctx, "GetDecisionsByToken")
	defer span.End()

	decisionsRequests := []*authorization.DecisionRequest{}

	// for each token decision request
	for _, tdr := range req.GetDecisionRequests() {
		chains, err := as.resolveTokenChains(ctx, tdr.GetTokens())
		if err != nil {
			return nil, err
		}

		// form a decision request for the token decision request
		decisionsRequests = append(decisionsRequests, &authorization.DecisionRequest{
			Actions:            tdr.GetActions(),
			EntityChains:       chains,
			ResourceAttributes: tdr.GetResourceAttributes(),
		})
	}

	resp, err := as.GetDecisions(ctx, &authorization.GetDecisionsRequest{
		DecisionRequests: decisionsRequests,
	})
	if err != nil {
		return nil, err
	}
	return &authorization.GetDecisionsByTokenResponse{
		DecisionResponses: resp.GetDecisionResponses(),
	}, err
}

func (as *AuthorizationService) GetDecisions(ctx context.Context, req *authorization.GetDecisionsRequest) (*authorization.GetDecisionsResponse, error) {
	as.logger.DebugContext(ctx, "getting decisions")

	ctx, span := as.Start(ctx, "GetDecisions")
	defer span.End()

	// Temporary canned echo response with permit decision for all requested decision/entity/ra combos
	rsp := &authorization.GetDecisionsResponse{
		DecisionResponses: make([]*authorization.DecisionResponse, 0),
	}
	for _, dr := range req.GetDecisionRequests() {
		resp, err := as.getDecisions(ctx, dr)
		if err != nil {
			return nil, err
		}
		rsp.DecisionResponses = append(rsp.DecisionResponses, resp...)
	}

	return rsp, nil
}

// makeSubMapsByValLookup creates a lookup map of subject mappings by attribute value ID.
func makeSubMapsByValLookup(subjectMappings []*policy.SubjectMapping) map[string][]*policy.SubjectMapping {
	// map keys will be attribute value IDs
	lookup := make(map[string][]*policy.SubjectMapping)
	for _, sm := range subjectMappings {
		val := sm.GetAttributeValue()
		id := val.GetId()
		// if attribute value ID exists
		if id != "" {
			// append the subject mapping to the slice of subject mappings for the attribute value ID
			lookup[id] = append(lookup[id], sm)
		}
	}
	return lookup
}

// updateValsWithSubMaps updates the subject mappings of values using the lookup map.
func updateValsWithSubMaps(values []*policy.Value, subMapsByVal map[string][]*policy.SubjectMapping) []*policy.Value {
	for i, v := range values {
		// if subject mappings exist for the value
		if subjectMappings, ok := subMapsByVal[v.GetId()]; ok {
			// update the subject mappings of the value
			values[i].SubjectMappings = subjectMappings
		}
	}
	return values
}

// updateValsByFqnLookup updates the lookup map with attribute values by FQN.
func updateValsByFqnLookup(attribute *policy.Attribute, scopeMap map[string]bool, fqnAttrVals map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue) map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue {
	rule := attribute.GetRule()
	for _, v := range attribute.GetValues() {
		// if scope exists and current attribute value FQN is not in scope
		if scopeMap != nil && !scopeMap[v.GetFqn()] {
			// skip
			continue
		}
		// trim attribute values (by default only keep single value relevant to FQN)
		// This is key to minimizing the rego query size.
		values := []*policy.Value{v}
		if rule == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
			// restore ALL attribute values if attribute rule is hierarchical
			// This is key to honoring comprehensive hierarchy.
			values = attribute.GetValues()
		}
		// only clone relevant fields for attribute
		a := &policy.Attribute{Rule: rule, Values: values}
		fqnAttrVals[v.GetFqn()] = &attr.GetAttributeValuesByFqnsResponse_AttributeAndValue{Attribute: a, Value: v}
	}
	return fqnAttrVals
}

// makeValsByFqnsLookup creates a lookup map of attribute values by FQN.
func makeValsByFqnsLookup(attrs []*policy.Attribute, subMapsByVal map[string][]*policy.SubjectMapping, scopeMap map[string]bool) map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue {
	fqnAttrVals := make(map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue)
	for i := range attrs {
		// add subject mappings to attribute values
		attrs[i].Values = updateValsWithSubMaps(attrs[i].GetValues(), subMapsByVal)
		// update the lookup map with attribute values by FQN
		fqnAttrVals = updateValsByFqnLookup(attrs[i], scopeMap, fqnAttrVals)
	}
	return fqnAttrVals
}

// makeScopeMap creates a map of attribute value FQNs.
func makeScopeMap(scope *authorization.ResourceAttribute) map[string]bool {
	// if scope not defined, return nil pointer
	if scope == nil {
		return nil
	}
	scopeMap := make(map[string]bool)
	// add attribute value FQNs from scope to the map
	for _, fqn := range scope.GetAttributeValueFqns() {
		scopeMap[strings.ToLower(fqn)] = true
	}
	return scopeMap
}

func retrieveFullAttributeMappings(ctx context.Context, scope *authorization.ResourceAttribute, sdk *otdf.SDK) (map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue, error) {
	var nextOffset int32
	attrsList := make([]*policy.Attribute, 0)
	subjectMappingsList := make([]*policy.SubjectMapping, 0)

	for {
		listed, err := sdk.Attributes.ListAttributes(ctx, &attr.ListAttributesRequest{
			State: common.ActiveStateEnum_ACTIVE_STATE_ENUM_ACTIVE,
			Pagination: &policy.PageRequest{
				Offset: nextOffset,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("failed to list attributes: %w", err)
		}

		nextOffset = listed.GetPagination().GetNextOffset()
		attrsList = append(attrsList, listed.GetAttributes()...)
		if nextOffset <= 0 {
			break
		}
	}

	nextOffset = 0
	for {
		listed, err := sdk.SubjectMapping.ListSubjectMappings(ctx, &subjectmapping.ListSubjectMappingsRequest{
			Pagination: &policy.PageRequest{
				Offset: nextOffset,
			},
		})
		if err != nil {
			return nil, fmt.Errorf("failed to list subject mappings: %w", err)
		}

		nextOffset = listed.GetPagination().GetNextOffset()
		subjectMappingsList = append(subjectMappingsList, listed.GetSubjectMappings()...)
		if nextOffset <= 0 {
			break
		}
	}

	scopeMap := makeScopeMap(scope)
	subMapsByVal := makeSubMapsByValLookup(subjectMappingsList)
	return makeValsByFqnsLookup(attrsList, subMapsByVal, scopeMap), nil
}

func subjectPropertiesFromEntityRepresentations(ersResp *entityresolution.ResolveEntitiesResponse) ([]*policy.SubjectProperty, error) {
	properties := make([]*policy.SubjectProperty, 0)
	seen := make(map[string]struct{})
	for _, entityRepresentation := range ersResp.GetEntityRepresentations() {
		for _, additionalProps := range entityRepresentation.GetAdditionalProps() {
			flattened, err := flattening.Flatten(additionalProps.AsMap())
			if err != nil {
				return nil, fmt.Errorf("failed to flatten entity representation: %w", err)
			}
			for _, item := range flattened.Items {
				if _, ok := seen[item.Key]; ok {
					continue
				}
				seen[item.Key] = struct{}{}
				properties = append(properties, &policy.SubjectProperty{ExternalSelectorValue: item.Key})
			}
		}
	}
	return properties, nil
}

func matchedAttributeFQNs(mappings []*policy.SubjectMapping, scope *authorization.ResourceAttribute) []string {
	scopeMap := makeScopeMap(scope)
	seen := make(map[string]struct{})
	fqns := make([]string, 0, len(mappings))
	for _, mapping := range mappings {
		fqn := strings.ToLower(mapping.GetAttributeValue().GetFqn())
		if fqn == "" {
			continue
		}
		if scopeMap != nil && !scopeMap[fqn] {
			continue
		}
		if _, ok := seen[fqn]; ok {
			continue
		}
		seen[fqn] = struct{}{}
		fqns = append(fqns, fqn)
	}
	return fqns
}

func (as *AuthorizationService) GetEntitlements(ctx context.Context, req *authorization.GetEntitlementsRequest) (*authorization.GetEntitlementsResponse, error) {
	as.logger.DebugContext(ctx, "getting entitlements")

	ctx, span := as.Start(ctx, "GetEntitlements")
	defer span.End()

	// TODO: this could probably be moved to proto validation https://github.com/opentdf/platform/issues/1057
	if req.Entities == nil {
		as.logger.ErrorContext(ctx, "requires entities")
		return nil, connect.NewError(connect.CodeInvalidArgument, "requires entities")
	}
	rsp := &authorization.GetEntitlementsResponse{
		Entitlements: make([]*authorization.EntityEntitlements, len(req.GetEntities())),
	}
	// V1 accepts a non-nil empty list; v2 requires at least one entity.
	if len(req.GetEntities()) == 0 {
		return rsp, nil
	}
	entities := make([]*entity.Entity, 0, len(req.GetEntities()))
	for _, input := range req.GetEntities() {
		converted, err := entityFromAuthorization(input)
		if err != nil {
			return nil, connect.NewError(connect.CodeInvalidArgument, err.Error()).WithCause(err)
		}
		entities = append(entities, converted)
	}

	// call ERS on all entities
	ersResp, err := as.sdk.EntityResolutionV2.ResolveEntities(ctx, &entityresolution.ResolveEntitiesRequest{Entities: entities})
	if err != nil {
		as.logger.ErrorContext(ctx, "error calling ERS to resolve entities", slog.Any("entities", req.GetEntities()))
		return nil, err
	}
	if ersResp == nil {
		return nil, connect.NewError(connect.CodeInternal, "empty ERS response")
	}
	ersResp, err = legacyEntityProperties(ersResp, req.GetEntities(), entities)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, "failed to adapt ERS response").WithCause(err)
	}

	var subjectMappings map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue
	if as.usesCustomRego() {
		subjectMappings, err = retrieveFullAttributeMappings(ctx, req.GetScope(), as.sdk)
	} else {
		subjectMappings, err = as.retrieveMatchedAttributeMappings(ctx, ersResp, req.GetScope())
	}
	if err != nil {
		as.logger.ErrorContext(ctx, "failed to retrieve subject mappings", slog.String("error", err.Error()))
		return nil, connect.NewError(connect.CodeInternal, "failed to retrieve subject mappings")
	}
	as.logger.DebugContext(ctx, "retrieved subject mappings", slog.Int("count", len(subjectMappings)))
	avf := &attr.GetAttributeValuesByFqnsResponse{FqnAttributeValues: subjectMappings}

	// call rego on all entities
	in, err := entitlements.OpaInput(subjectMappings, ersResp)
	if err != nil {
		as.logger.ErrorContext(ctx, "failed to build rego input", slog.String("error", err.Error()))
		return nil, connect.NewError(connect.CodeInternal, "failed to build rego input")
	}

	results, err := as.eval.Eval(ctx,
		rego.EvalInput(in),
	)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, "failed to evaluate entitlements policy")
	}

	resp := rsp

	// If we get no results and no error then we assume that the entity is not entitled to anything
	if len(results) == 0 {
		as.logger.DebugContext(ctx, "no entitlement results")
		return resp, nil
	}

	// I am not sure how we would end up with multiple results but lets return an empty entitlement set for now
	if len(results) > 1 {
		as.logger.WarnContext(ctx, "multiple entitlement results", slog.Any("results", results))
		return resp, nil
	}

	// If we get no expressions then we assume that the entity is not entitled to anything
	if len(results[0].Expressions) == 0 {
		as.logger.WarnContext(ctx, "no entitlement expressions", slog.Any("results", results))
		return resp, nil
	}

	resultsEntitlements, entitlementsMapOk := results[0].Expressions[0].Value.(map[string]interface{})
	if !entitlementsMapOk {
		as.logger.ErrorContext(ctx, "entitlements is not a map[string]interface", slog.Any("value", resultsEntitlements))
		return resp, nil
	}
	as.logger.DebugContext(ctx, "rego results", slog.Any("results", results))
	for idx, entity := range req.GetEntities() {
		// Ensure the entity has an ID
		entityID := entity.GetId()
		if entityID == "" {
			entityID = ent.EntityIDPrefix + strconv.Itoa(idx)
		}
		// Check to maksure if the value is a list. Good validation if someone customizes the rego policy
		entityEntitlements, valueListOk := resultsEntitlements[entityID].([]interface{})
		if !valueListOk {
			as.logger.ErrorContext(ctx, "entitlements is not a map[string]interface", slog.Any("value", resultsEntitlements))
			return resp, nil
		}

		// map for attributes for optional comprehensive
		attributesMap := make(map[string]*policy.Attribute)
		// Build array with length of results
		entitlements := make([]string, len(entityEntitlements))

		// Build entitlements list
		for valueIDX, value := range entityEntitlements {
			entitlement, valueOK := value.(string)
			// If value is not okay skip adding to entitlements
			if !valueOK {
				as.logger.WarnContext(ctx, "issue with adding entitlement",
					slog.String("entity_id", entity.GetId()),
					slog.String("entitlement", entitlement),
				)
				continue
			}
			// if comprehensive and a hierarchy attribute is entitled then add the lower entitlements
			if req.GetWithComprehensiveHierarchy() {
				entitlements = getComprehensiveHierarchy(attributesMap, avf, entitlement, as, entitlements)
			}
			// Add entitlement to entitlements array
			entitlements[valueIDX] = entitlement
		}
		// Update the entity with its entitlements
		resp.Entitlements[idx] = &authorization.EntityEntitlements{
			EntityId:           entity.GetId(),
			AttributeValueFqns: entitlements,
		}
	}

	return resp, nil
}

func (as *AuthorizationService) usesCustomRego() bool {
	return as.config != nil && as.config.Rego.Path != ""
}

func (as *AuthorizationService) retrieveMatchedAttributeMappings(ctx context.Context, ersResp *entityresolution.ResolveEntitiesResponse, scope *authorization.ResourceAttribute) (map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue, error) {
	properties, err := subjectPropertiesFromEntityRepresentations(ersResp)
	if err != nil {
		return nil, err
	}
	if len(properties) == 0 {
		return make(map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue), nil
	}

	matched, err := as.sdk.SubjectMapping.MatchSubjectMappings(ctx, &subjectmapping.MatchSubjectMappingsRequest{
		SubjectProperties: properties,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to match subject mappings: %w", err)
	}

	fqns := matchedAttributeFQNs(matched.GetSubjectMappings(), scope)
	return retrieveAttributeDefinitions(ctx, fqns, as.sdk)
}

func getAttributesFromRas(ras []*authorization.ResourceAttribute) ([]string, error) {
	var attrFqns []string
	repeats := make(map[string]bool)
	moreThanOneAttr := false
	for _, ra := range ras {
		for _, str := range ra.GetAttributeValueFqns() {
			moreThanOneAttr = true
			if str != "" && !repeats[str] {
				attrFqns = append(attrFqns, str)
				repeats[str] = true
			}
		}
	}

	if moreThanOneAttr && len(attrFqns) == 0 {
		return nil, ErrEmptyStringAttribute
	}
	return attrFqns, nil
}

func (as *AuthorizationService) loadRegoAndBuiltins(cfg *Config) error {
	var (
		entitlementRego []byte
		err             error
	)
	// Build Rego PreparedEvalQuery
	// Load rego from embedded file or custom path
	if cfg.Rego.Path != "" {
		entitlementRego, err = os.ReadFile(cfg.Rego.Path)
		if err != nil {
			return fmt.Errorf("failed to read custom entitlements.rego file: %w", err)
		}
	} else {
		entitlementRego, err = policies.EntitlementsRego.ReadFile("entitlements/entitlements.rego")
		if err != nil {
			return fmt.Errorf("failed to read entitlements.rego file: %w", err)
		}
	}

	// Register builtin
	subjectmappingbuiltin.SubjectMappingBuiltin()

	as.eval, err = rego.New(
		rego.Query(cfg.Rego.Query),
		rego.Module("entitlements.rego", string(entitlementRego)),
		rego.SetRegoVersion(ast.RegoV0),
		rego.StrictBuiltinErrors(true),
	).PrepareForEval(context.Background())
	if err != nil {
		return fmt.Errorf("failed to prepare entitlements.rego for eval: %w", err)
	}
	return nil
}

func (as *AuthorizationService) resolveTokenChains(ctx context.Context, input []*authorization.Token) ([]*authorization.EntityChain, error) {
	if len(input) == 0 {
		return nil, nil
	}
	tokens := make([]*entity.Token, 0, len(input))
	for _, token := range input {
		if token == nil || len(token.ProtoReflect().GetUnknown()) != 0 {
			return nil, connect.NewError(connect.CodeInvalidArgument, "invalid token")
		}
		tokens = append(tokens, &entity.Token{EphemeralId: token.GetId(), Jwt: token.GetJwt()})
	}
	response, err := as.sdk.EntityResolutionV2.CreateEntityChainsFromTokens(ctx, &entityresolution.CreateEntityChainsFromTokensRequest{Tokens: tokens})
	if err != nil {
		as.logger.ErrorContext(ctx, "error calling ERS to get entity chains from jwts")
		return nil, err
	}
	if len(response.GetEntityChains()) != len(tokens) {
		return nil, connect.NewError(connect.CodeInternal, "incorrect entity chain count returned by ERS")
	}
	chains := make([]*authorization.EntityChain, 0, len(tokens))
	for i, chain := range response.GetEntityChains() {
		if chain == nil || chain.GetEphemeralId() != tokens[i].GetEphemeralId() {
			return nil, connect.NewError(connect.CodeInternal, "entity chain ID does not match token at the same position")
		}
		converted, err := authorizationChainFromEntity(chain)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, "invalid entity chain returned by ERS").WithCause(err)
		}
		chains = append(chains, converted)
	}
	return chains, nil
}

func hasCompleteEntitlements(response *authorization.GetEntitlementsResponse, count int) bool {
	if len(response.GetEntitlements()) != count {
		return false
	}
	for _, entitlement := range response.GetEntitlements() {
		if entitlement == nil {
			return false
		}
	}
	return true
}

func (as *AuthorizationService) getDecisions(ctx context.Context, dr *authorization.DecisionRequest) ([]*authorization.DecisionResponse, error) {
	allPertinentFQNS := &authorization.ResourceAttribute{AttributeValueFqns: make([]string, 0)}
	response := make([]*authorization.DecisionResponse, len(dr.GetResourceAttributes())*len(dr.GetEntityChains()))

	// TODO: fetching missing FQNs should not lead into a complete failure, rather a list of unknown FQNs would be preferred
	var err error
	var dataAttrDefsAndVals map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue
	allPertinentFQNS.AttributeValueFqns, err = getAttributesFromRas(dr.GetResourceAttributes())
	if err == nil {
		dataAttrDefsAndVals, err = retrieveAttributeDefinitions(ctx, allPertinentFQNS.GetAttributeValueFqns(), as.sdk)
	}
	// A resource_exhausted here means the attribute definitions for the requested FQNs are too large
	// for v1 to page; surface the v2 upgrade hint. All other errors keep the generic fallback. (#3821)
	if err != nil && connectcompat.CodeOf(err) == connect.CodeResourceExhausted {
		return nil, db.StatusifyError(ctx, as.logger, err,
			db.ErrTextGetRetrievalFailed+": attribute definitions for the requested FQNs are too large for the v1 authorization API; upgrade to the v2 authorization API (authorization.v2.AuthorizationService)",
			slog.String("fqns", strings.Join(allPertinentFQNS.GetAttributeValueFqns(), ", ")))
	}
	if err != nil {
		// if attribute an FQN does not exist
		// return deny for all entity chains aginst this RAs
		if errors.Is(err, status.Error(codes.NotFound, db.ErrTextNotFound)) || errors.Is(err, ErrEmptyStringAttribute) {
			for raIdx, ra := range dr.GetResourceAttributes() {
				for ecIdx, ec := range dr.GetEntityChains() {
					decisionResp := &authorization.DecisionResponse{
						Decision:      authorization.DecisionResponse_DECISION_DENY,
						EntityChainId: ec.GetId(),
						Action: &policy.Action{
							//nolint:staticcheck // the v1 authorization API still returns the deprecated Action.Value oneof for clients that have not moved to Action.Name
							Value: &policy.Action_Standard{
								Standard: policy.Action_STANDARD_ACTION_TRANSMIT,
							},
						},
					}
					if ra.GetResourceAttributesId() != "" {
						decisionResp.ResourceAttributesId = ra.GetResourceAttributesId()
					} else if len(ra.GetAttributeValueFqns()) > 0 {
						decisionResp.ResourceAttributesId = ra.GetAttributeValueFqns()[0]
					}
					responseIdx := (raIdx * len(dr.GetEntityChains())) + ecIdx
					response[responseIdx] = decisionResp
				}
			}
			return response, nil
		}
		return nil, db.StatusifyError(ctx, as.logger, err, db.ErrTextGetRetrievalFailed, slog.String("fqns", strings.Join(allPertinentFQNS.GetAttributeValueFqns(), ", ")))
	}

	var allAttrDefs []*policy.Attribute
	for _, v := range dataAttrDefsAndVals {
		allAttrDefs = append(allAttrDefs, v.GetAttribute())
	}
	allAttrDefs, err = populateAttrDefValueFqns(allAttrDefs)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
	}
	// get the relevant resource attribute fqns
	for _, attrDef := range allAttrDefs {
		if attrDef.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
			for _, value := range attrDef.GetValues() {
				allPertinentFQNS.AttributeValueFqns = append(allPertinentFQNS.AttributeValueFqns, value.GetFqn())
			}
		}
	}

	var ecChainEntitlementsResponse []*authorization.GetEntitlementsResponse
	for _, ec := range dr.GetEntityChains() {
		entities := ec.GetEntities()
		if len(entities) == 0 {
			ecChainEntitlementsResponse = append(ecChainEntitlementsResponse, nil)
			continue
		}
		ecEntitlements, err := as.GetEntitlements(ctx, &authorization.GetEntitlementsRequest{
			Entities: entities,
			Scope:    allPertinentFQNS,
		})
		if err != nil {
			// TODO: should all decisions in a request fail if one entity entitlement lookup fails?
			return nil, db.StatusifyError(ctx, as.logger, err, db.ErrTextGetRetrievalFailed, slog.String("extra", "getEntitlements request failed"))
		}
		ecChainEntitlementsResponse = append(ecChainEntitlementsResponse, ecEntitlements)
	}

	for raIdx, ra := range dr.GetResourceAttributes() {
		var attrDefs []*policy.Attribute
		var attrVals []*policy.Value
		var fqns []string

		for _, fqn := range ra.GetAttributeValueFqns() {
			fqn = strings.ToLower(fqn)
			fqns = append(fqns, fqn)
			v := dataAttrDefsAndVals[fqn]
			attrDefs = append(attrDefs, v.GetAttribute())
			attrVal := v.GetValue()
			attrVal.Fqn = fqn
			attrVals = append(attrVals, attrVal)
		}

		attrDefs, err = populateAttrDefValueFqns(attrDefs)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err.Error()).WithCause(err)
		}

		for ecIdx, ec := range dr.GetEntityChains() {
			// check if we already have a decision for this entity chain
			responseIdx := (raIdx * len(dr.GetEntityChains())) + ecIdx
			if response[responseIdx] != nil {
				continue
			}

			//
			// TODO: we should already have the subject mappings here and be able to just use OPA to trim down the known data attr values to the ones matched up with the entities
			//
			entities := ec.GetEntities()
			auditECEntitlements := make([]audit.EntityChainEntitlement, 0)
			auditEntityDecisions := make([]audit.EntityDecision, 0)

			// Entitlements for subject entities in the chain.
			subjectEntityAttrValues := make(map[string][]string)

			// handle empty entity / attr list
			decision := authorization.DecisionResponse_DECISION_DENY
			switch {
			case len(entities) == 0:
				as.logger.WarnContext(ctx, "empty entity list")
			case len(ra.GetAttributeValueFqns()) == 0:
				as.logger.WarnContext(ctx, "empty entity data attribute list")
				decision = authorization.DecisionResponse_DECISION_PERMIT
			default:
				ecEntitlements := ecChainEntitlementsResponse[ecIdx]
				// Incomplete entitlement results must never turn into a vacuous permit.
				if !hasCompleteEntitlements(ecEntitlements, len(entities)) {
					break
				}
				for entIdx, e := range ecEntitlements.GetEntitlements() {
					entityID := e.GetEntityId()
					if entityID == "" {
						entityID = ent.EntityIDPrefix + strconv.Itoa(entIdx)
					}
					entityCategory := entities[entIdx].GetCategory()
					auditECEntitlements = append(auditECEntitlements, audit.EntityChainEntitlement{
						EntityID:                 entityID,
						EntityCatagory:           entityCategory.String(),
						AttributeValueReferences: e.GetAttributeValueFqns(),
					})

					// If entity type unspecified, include in access decision to err on the side of caution
					if entityCategory == authorization.Entity_CATEGORY_SUBJECT || entityCategory == authorization.Entity_CATEGORY_UNSPECIFIED {
						subjectEntityAttrValues[entityID] = e.GetAttributeValueFqns()
					}
				}
				if len(subjectEntityAttrValues) == 0 {
					as.logger.WarnContext(ctx, "no subject entities for protected resource")
					break
				}
				// call access-pdp
				accessPDP := access.NewPdp(as.logger)
				decisions, err := accessPDP.DetermineAccess(
					ctx,
					attrVals,
					subjectEntityAttrValues,
					attrDefs,
				)
				if err != nil {
					// TODO: should all decisions in a request fail if one entity entitlement lookup fails?
					return nil, db.StatusifyError(ctx, as.logger, errors.New("could not determine access"), "could not determine access", slog.String("error", err.Error()))
				}
				// check the decisions
				decision = authorization.DecisionResponse_DECISION_PERMIT
				for entityID, d := range decisions {
					// Set overall decision as well as individual entity decision
					entityDecision := authorization.DecisionResponse_DECISION_PERMIT
					if !d.Access {
						entityDecision = authorization.DecisionResponse_DECISION_DENY
						decision = authorization.DecisionResponse_DECISION_DENY
					}

					// Add entity decision to audit list
					entityEntitlementFqns := subjectEntityAttrValues[entityID]
					if entityEntitlementFqns == nil {
						entityEntitlementFqns = []string{}
					}
					auditEntityDecisions = append(auditEntityDecisions, audit.EntityDecision{
						EntityID:     entityID,
						Decision:     entityDecision.String(),
						Entitlements: entityEntitlementFqns,
					})
				}
			}

			decisionResp := &authorization.DecisionResponse{
				Decision:      decision,
				EntityChainId: ec.GetId(),
				Action: &policy.Action{
					//nolint:staticcheck // the v1 authorization API still returns the deprecated Action.Value oneof for clients that have not moved to Action.Name
					Value: &policy.Action_Standard{
						Standard: policy.Action_STANDARD_ACTION_TRANSMIT,
					},
				},
			}
			if ra.GetResourceAttributesId() != "" {
				decisionResp.ResourceAttributesId = ra.GetResourceAttributesId()
			} else if len(ra.GetAttributeValueFqns()) > 0 {
				decisionResp.ResourceAttributesId = ra.GetAttributeValueFqns()[0]
			}

			auditDecision := audit.GetDecisionResultDeny
			if decision == authorization.DecisionResponse_DECISION_PERMIT {
				auditDecision = audit.GetDecisionResultPermit
			}
			if auditErr := as.logger.Audit.GetDecision(ctx, audit.GetDecisionEventParams{
				Decision:                auditDecision,
				EntityChainEntitlements: auditECEntitlements,
				EntityChainID:           decisionResp.GetEntityChainId(),
				EntityDecisions:         auditEntityDecisions,
				FQNs:                    fqns,
				ResourceAttributeID:     decisionResp.GetResourceAttributesId(),
			}); auditErr != nil {
				as.logger.ErrorContext(context.WithoutCancel(ctx), "failed to record authorization audit event",
					slog.String("entity_chain_id", decisionResp.GetEntityChainId()),
					slog.Any("error", auditErr))
			}
			response[responseIdx] = decisionResp
		}
	}
	return response, nil
}

func retrieveAttributeDefinitions(ctx context.Context, attrFqns []string, sdk *otdf.SDK) (map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue, error) {
	normalizedFQNs := make([]string, 0, len(attrFqns))
	seen := make(map[string]struct{}, len(attrFqns))
	for _, fqn := range attrFqns {
		normalized := strings.ToLower(fqn)
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		normalizedFQNs = append(normalizedFQNs, normalized)
	}

	result := make(map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue, len(normalizedFQNs))
	for start := 0; start < len(normalizedFQNs); start += maxEntitleableFQNsPerRequest {
		end := min(start+maxEntitleableFQNsPerRequest, len(normalizedFQNs))
		batch := normalizedFQNs[start:end]
		resp, err := sdk.Attributes.GetEntitleableAttributesByFqns(ctx, &attr.GetEntitleableAttributesByFqnsRequest{
			Fqns: batch,
		})
		if err != nil {
			return nil, err
		}

		for _, fqn := range batch {
			entitleable, ok := resp.GetFqnEntitleableAttributes()[fqn]
			if !ok || entitleable.GetValue().GetValueId() == "" {
				return nil, status.Error(codes.NotFound, db.ErrTextNotFound)
			}
			if active := entitleable.GetValue().GetActive(); active != nil && !active.GetValue() {
				return nil, connect.NewError(connect.CodeInvalidArgument, db.ErrAttributeValueInactive.Error()).WithCause(db.ErrAttributeValueInactive)
			}

			definitionFQN := entitleable.GetDefinitionFqn()
			definition, ok := resp.GetDefinitions()[definitionFQN]
			if definitionFQN == "" || !ok || definition == nil {
				return nil, connect.Errorf(connect.CodeInternal, "entitleable attribute %q references missing definition %q", fqn, definitionFQN)
			}

			attribute := &policy.Attribute{
				Fqn:       definitionFQN,
				Namespace: definition.GetNamespace(),
				Rule:      definition.GetRule(),
			}
			if definition.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
				attribute.Values = make([]*policy.Value, 0, len(definition.GetValues()))
				for _, value := range definition.GetValues() {
					attribute.Values = append(attribute.Values, &policy.Value{
						Id:              value.GetValueId(),
						Fqn:             value.GetFqn(),
						SubjectMappings: value.GetSubjectMappings(),
					})
				}
			}

			value := entitleable.GetValue()
			result[fqn] = &attr.GetAttributeValuesByFqnsResponse_AttributeAndValue{
				Attribute: attribute,
				Value: &policy.Value{
					Id:              value.GetValueId(),
					Fqn:             value.GetFqn(),
					SubjectMappings: value.GetSubjectMappings(),
				},
			}
		}
	}
	return result, nil
}

func getComprehensiveHierarchy(attributesMap map[string]*policy.Attribute, avf *attr.GetAttributeValuesByFqnsResponse, entitlement string, as *AuthorizationService, entitlements []string) []string {
	// load attributesMap
	if len(attributesMap) == 0 {
		// Go through all attribute definitions
		attrDefs := avf.GetFqnAttributeValues()
		for fqn, attrDef := range attrDefs {
			// map the requested value FQN directly; non-hierarchy definitions
			// carry no sibling values, so without this they would miss the map
			// and log a spurious "no attribute definition found" warning.
			attributesMap[fqn] = attrDef.GetAttribute()
			for _, attrVal := range attrDef.GetAttribute().GetValues() {
				attributesMap[attrVal.GetFqn()] = attrDef.GetAttribute()
			}
		}
	}
	attrDef := attributesMap[entitlement]
	if attrDef == nil {
		as.logger.Warn("no attribute definition found for entity", slog.String("fqn", entitlement))
		return entitlements
	}
	if attrDef.GetRule() == policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY {
		// add the following fqn in the hierarchy
		isFollowing := false
		for _, followingAttrVal := range attrDef.GetValues() {
			if isFollowing {
				entitlements = append(entitlements, followingAttrVal.GetFqn())
			} else {
				// if fqn match, then rest are added
				// order is determined by creation order
				// creation order is guaranteed unless unsafe operations used
				isFollowing = followingAttrVal.GetFqn() == entitlement
			}
		}
	}
	return entitlements
}

// Build an fqn from a namespace, attribute name, and value
func fqnBuilder(n string, a string, v string) (string, error) {
	fqn := "https://"
	switch {
	case n != "" && a != "" && v != "":
		return fqn + n + "/attr/" + a + "/value/" + v, nil
	case n != "" && a != "" && v == "":
		return fqn + n + "/attr/" + a, nil
	case n != "" && a == "":
		return fqn + n, nil
	default:
		return "", errors.New("invalid FQN, unable to build fqn")
	}
}

// If there are missing fqns in the attribute definition fill them in using
// information from the attr definition
func populateAttrDefValueFqns(attrDefs []*policy.Attribute) ([]*policy.Attribute, error) {
	for i, attrDef := range attrDefs {
		ns := attrDef.GetNamespace().GetName()
		attr := attrDef.GetName()
		for j, value := range attrDef.GetValues() {
			if value.GetFqn() == "" {
				fqn, err := fqnBuilder(ns, attr, value.GetValue())
				if err != nil {
					return nil, err
				}
				attrDefs[i].Values[j].Fqn = fqn
			}
		}
	}
	return attrDefs, nil
}
