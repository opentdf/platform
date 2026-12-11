package entityresolution

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"

	"github.com/go-viper/mapstructure/v2"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/protocol/go/entity"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	// DelegationTransformerName is the registry name for the built-in RFC 8693 act delegation transformer.
	DelegationTransformerName = "delegation"

	// ActorCategorySubject emits acting parties as CATEGORY_SUBJECT entities so the v2 PDP
	// evaluates subject AND semantics across human and actor(s).
	ActorCategorySubject = "SUBJECT"
	// ActorCategoryEnvironment emits acting parties as CATEGORY_ENVIRONMENT entities for
	// audit-only posture without restricting decisioning.
	ActorCategoryEnvironment = "ENVIRONMENT"

	// DefaultDelegationMaxDepth is the default maximum permitted RFC 8693 `act` nesting depth.
	DefaultDelegationMaxDepth = 1
	// DefaultDelegationActorCategory is the default entity category for emitted actor entities.
	DefaultDelegationActorCategory = ActorCategorySubject
	// DefaultDelegationActorClaimsFrom is the default JWT claim name carrying the RFC 8693 actor object.
	DefaultDelegationActorClaimsFrom = "act"

	mayActClaimName          = "may_act"
	delegationDepthClaimName = "delegation_depth"
	defaultEphemeralIDBase   = "entity"
)

var (
	// ErrDelegationInvalidConfig is returned when DelegationConfig contains invalid settings.
	ErrDelegationInvalidConfig = errors.New("entityresolution: invalid delegation transformer config")
	// ErrDelegationDepthExceeded is returned when nested RFC 8693 `act` depth exceeds MaxDepth.
	ErrDelegationDepthExceeded = errors.New("entityresolution: delegation act depth exceeded")
	// ErrDelegationMayActRequired is returned when RequireMayAct is true and `may_act` does not authorize the actor.
	ErrDelegationMayActRequired = errors.New("entityresolution: delegation may_act authorization failed")
	// ErrDelegationInvalidActClaim is returned when the token or its RFC 8693 `act` claim is malformed.
	ErrDelegationInvalidActClaim = errors.New("entityresolution: invalid delegation act claim")
)

// DelegationConfig configures the built-in RFC 8693 `act` delegation ChainTransformer.
type DelegationConfig struct {
	// MaxDepth is the maximum permitted nesting depth of RFC 8693 `act` claims.
	// Defaults to 1 when zero. Negative values are rejected.
	MaxDepth int `mapstructure:"max_depth" json:"max_depth"`

	// ActorCategory controls the Entity.Category assigned to emitted actor entities.
	// Must be "SUBJECT" (default) or "ENVIRONMENT".
	ActorCategory string `mapstructure:"actor_category" json:"actor_category"`

	// ActorClaimsFrom names the JWT claim carrying the RFC 8693 actor object
	// (and any nested actor objects). Defaults to "act".
	ActorClaimsFrom string `mapstructure:"actor_claims_from" json:"actor_claims_from"`

	// RequireMayAct enforces RFC 8693 `may_act` authorization for each acting party
	// in the delegation chain. The token's top-level may_act must authorize the
	// least recent (most deeply nested) actor. For chains deeper than one, each
	// further hop must be authorized by a nested may_act; see validateMayActChain.
	RequireMayAct bool `mapstructure:"require_may_act" json:"require_may_act"`
}

// DelegationTransformer is an opt-in ChainTransformer that expands RFC 8693 `act`
// delegation claims into actor Entity entries appended to the token's EntityChain.
//
// Actors are appended outermost first as Entity_Claims entities with ephemeral
// IDs "<chain-id>-act-<depth>". Depth 1 is the outermost act claim, which is the
// current actor; higher depths are earlier actors. Each actor's claims carry an
// added "delegation_depth" claim. Like the built-in ERS providers, the
// transformer parses the token without verifying its signature.
type DelegationTransformer struct {
	maxDepth        int
	actorCategory   entity.Entity_Category
	actorClaimsFrom string
	requireMayAct   bool
}

type actorEntry struct {
	depth  int
	claims map[string]any
}

func init() {
	if err := RegisterChainTransformer(DelegationTransformerName, NewDelegationTransformerFromConfig); err != nil {
		panic(fmt.Sprintf("failed to register built-in chain transformer %q: %v", DelegationTransformerName, err))
	}
}

// NewDelegationTransformer constructs a validated DelegationTransformer from typed config.
func NewDelegationTransformer(cfg DelegationConfig) (*DelegationTransformer, error) {
	if cfg.MaxDepth < 0 {
		return nil, fmt.Errorf("%w: max_depth must be >= 0, got %d", ErrDelegationInvalidConfig, cfg.MaxDepth)
	}
	maxDepth := cfg.MaxDepth
	if maxDepth == 0 {
		maxDepth = DefaultDelegationMaxDepth
	}

	category, err := parseActorCategory(cfg.ActorCategory)
	if err != nil {
		return nil, err
	}

	actorClaimsFrom := strings.TrimSpace(cfg.ActorClaimsFrom)
	if actorClaimsFrom == "" {
		actorClaimsFrom = DefaultDelegationActorClaimsFrom
	}

	return &DelegationTransformer{
		maxDepth:        maxDepth,
		actorCategory:   category,
		actorClaimsFrom: actorClaimsFrom,
		requireMayAct:   cfg.RequireMayAct,
	}, nil
}

// NewDelegationTransformerFromConfig decodes map configuration into a DelegationTransformer.
func NewDelegationTransformerFromConfig(rawCfg map[string]any) (ChainTransformer, error) {
	var cfg DelegationConfig
	if len(rawCfg) > 0 {
		// Weakly typed so values from env vars or flags (for example max_depth: "2") decode.
		decoder, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
			Result:           &cfg,
			WeaklyTypedInput: true,
		})
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrDelegationInvalidConfig, err)
		}
		if err := decoder.Decode(rawCfg); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrDelegationInvalidConfig, err)
		}
	}
	return NewDelegationTransformer(cfg)
}

// Name returns the transformer's registered name ("delegation").
func (t *DelegationTransformer) Name() string {
	return DelegationTransformerName
}

// Transform inspects rawToken for RFC 8693 `act` claims and appends corresponding actor
// entities to chain. Tokens without an `act` claim are returned untouched as a no-op.
func (t *DelegationTransformer) Transform(
	ctx context.Context,
	rawToken string,
	chain *entity.EntityChain,
) (*entity.EntityChain, error) {
	if chain == nil || strings.TrimSpace(rawToken) == "" {
		return chain, nil
	}

	token, err := jwt.ParseString(rawToken, jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("%w: failed to parse JWT: %w", ErrDelegationInvalidActClaim, err)
	}

	claims, err := token.AsMap(ctx)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to extract JWT claims: %w", ErrDelegationInvalidActClaim, err)
	}

	rawAct, exists := claims[t.actorClaimsFrom]
	if !exists || rawAct == nil {
		return chain, nil
	}

	actors, err := extractActorChain(rawAct, t.actorClaimsFrom, t.maxDepth)
	if err != nil {
		return nil, err
	}

	if t.requireMayAct {
		if err := validateMayActChain(claims[mayActClaimName], actors); err != nil {
			return nil, err
		}
	}

	baseID := chainEphemeralBase(chain)
	existing := chain.GetEntities()
	entities := make([]*entity.Entity, 0, len(existing)+len(actors))
	entities = append(entities, existing...)

	for _, actor := range actors {
		actorEntity, buildErr := buildActorEntity(baseID, actor, t.actorCategory)
		if buildErr != nil {
			return nil, buildErr
		}
		entities = append(entities, actorEntity)
	}

	return &entity.EntityChain{
		EphemeralId: chain.GetEphemeralId(),
		Entities:    entities,
	}, nil
}

func parseActorCategory(raw string) (entity.Entity_Category, error) {
	normalized := strings.ToUpper(strings.TrimSpace(raw))
	if normalized == "" {
		normalized = DefaultDelegationActorCategory
	}
	switch normalized {
	case ActorCategorySubject:
		return entity.Entity_CATEGORY_SUBJECT, nil
	case ActorCategoryEnvironment:
		return entity.Entity_CATEGORY_ENVIRONMENT, nil
	default:
		return entity.Entity_CATEGORY_UNSPECIFIED, fmt.Errorf(
			"%w: unsupported actor_category %q (expected %q or %q)",
			ErrDelegationInvalidConfig,
			raw,
			ActorCategorySubject,
			ActorCategoryEnvironment,
		)
	}
}

func extractActorChain(rawAct any, claimKey string, maxDepth int) ([]actorEntry, error) {
	var actors []actorEntry
	current := rawAct
	depth := 0

	for current != nil {
		depth++
		actMap, ok := current.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: %q at depth %d must be a JSON object", ErrDelegationInvalidActClaim, claimKey, depth)
		}
		if depth > maxDepth {
			return nil, fmt.Errorf("%w: delegation depth %d exceeds max_depth %d", ErrDelegationDepthExceeded, depth, maxDepth)
		}

		actorClaims := make(map[string]any, len(actMap))
		for key, val := range actMap {
			if key == claimKey {
				continue
			}
			actorClaims[key] = val
		}
		if len(actorClaims) == 0 {
			return nil, fmt.Errorf("%w: empty %q claim at depth %d", ErrDelegationInvalidActClaim, claimKey, depth)
		}

		actors = append(actors, actorEntry{
			depth:  depth,
			claims: actorClaims,
		})

		next, hasNext := actMap[claimKey]
		if !hasNext || next == nil {
			break
		}
		current = next
	}

	return actors, nil
}

// validateMayActChain checks may_act authorization for every actor in the chain.
//
// actors is ordered outermost first, as extracted from the token. Per RFC 8693
// section 4.1 the outermost act claim is the current actor and the most deeply
// nested act claim is the least recent one. Authorization therefore runs from
// the deepest actor outwards:
//
//   - the token's top-level may_act must authorize the deepest (first) actor;
//   - each later actor must be authorized by a may_act nested in the previous
//     authorizing may_act object or, failing that, by the may_act claim inside
//     the previous actor's act object.
//
// RFC 8693 defines only the top-level may_act claim. The nested forms used for
// multi-hop chains are an OpenTDF convention.
func validateMayActChain(topLevelMayAct any, actors []actorEntry) error {
	currentMayAct := topLevelMayAct
	for pos := len(actors) - 1; pos >= 0; pos-- {
		actor := actors[pos]
		if currentMayAct == nil && pos < len(actors)-1 {
			currentMayAct = actors[pos+1].claims[mayActClaimName]
		}
		mayActMap, ok := currentMayAct.(map[string]any)
		if !ok || mayActMap == nil {
			return fmt.Errorf("%w: missing or invalid %q claim for actor at depth %d", ErrDelegationMayActRequired, mayActClaimName, actor.depth)
		}
		if err := matchMayActClaims(mayActMap, actor.claims, actor.depth); err != nil {
			return err
		}
		currentMayAct = mayActMap[mayActClaimName]
	}
	return nil
}

func matchMayActClaims(mayActMap, actorClaims map[string]any, depth int) error {
	matchedAny := false
	for key, expected := range mayActMap {
		if key == mayActClaimName {
			continue
		}
		matchedAny = true
		actual, exists := actorClaims[key]
		if !exists || !reflect.DeepEqual(expected, actual) {
			return fmt.Errorf(
				"%w: %q claim %q does not match actor at depth %d",
				ErrDelegationMayActRequired,
				mayActClaimName,
				key,
				depth,
			)
		}
	}
	if !matchedAny {
		return fmt.Errorf("%w: %q claim at depth %d contains no authorizing claims", ErrDelegationMayActRequired, mayActClaimName, depth)
	}
	return nil
}

func chainEphemeralBase(chain *entity.EntityChain) string {
	if id := strings.TrimSpace(chain.GetEphemeralId()); id != "" {
		return id
	}
	if entities := chain.GetEntities(); len(entities) > 0 {
		if id := strings.TrimSpace(entities[0].GetEphemeralId()); id != "" {
			return id
		}
	}
	return defaultEphemeralIDBase
}

func buildActorEntity(baseID string, actor actorEntry, category entity.Entity_Category) (*entity.Entity, error) {
	claimsCopy := make(map[string]any, len(actor.claims)+1)
	for key, val := range actor.claims {
		claimsCopy[key] = val
	}
	claimsCopy[delegationDepthClaimName] = actor.depth

	normalized, err := normalizeClaimsForStructPB(claimsCopy)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to normalize actor claims at depth %d: %w", ErrDelegationInvalidActClaim, actor.depth, err)
	}

	claimsStruct, err := structpb.NewStruct(normalized)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to build actor claims struct at depth %d: %w", ErrDelegationInvalidActClaim, actor.depth, err)
	}

	claimsAny, err := anypb.New(claimsStruct)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to wrap actor claims at depth %d: %w", ErrDelegationInvalidActClaim, actor.depth, err)
	}

	return &entity.Entity{
		EphemeralId: fmt.Sprintf("%s-act-%d", baseID, actor.depth),
		EntityType:  &entity.Entity_Claims{Claims: claimsAny},
		Category:    category,
	}, nil
}

func normalizeClaimsForStructPB(claims map[string]any) (map[string]any, error) {
	raw, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	normalized := make(map[string]any, len(claims))
	if err := json.Unmarshal(raw, &normalized); err != nil {
		return nil, err
	}
	return normalized, nil
}
