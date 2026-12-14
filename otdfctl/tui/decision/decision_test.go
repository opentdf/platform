package decision

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/opentdf/platform/otdfctl/pkg/handlers"
	"github.com/opentdf/platform/otdfctl/tui/console"
	authorizationv2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/stretchr/testify/require"
)

type fakeAuthorization struct {
	decision                     *authorizationv2.GetDecisionResponse
	entitlements                 *authorizationv2.GetEntitlementsResponse
	decisionErr, entitlementsErr error
	decisionRequest              *authorizationv2.GetDecisionRequest
	entitlementsRequest          *authorizationv2.GetEntitlementsRequest
}

func (f *fakeAuthorization) AuthorizationGetDecision(_ context.Context, req *authorizationv2.GetDecisionRequest) (*authorizationv2.GetDecisionResponse, error) {
	f.decisionRequest = req
	return f.decision, f.decisionErr
}

func (f *fakeAuthorization) AuthorizationGetEntitlements(_ context.Context, req *authorizationv2.GetEntitlementsRequest) (*authorizationv2.GetEntitlementsResponse, error) {
	f.entitlementsRequest = req
	return f.entitlements, f.entitlementsErr
}

func TestEvaluateServerDecisionsAndContext(t *testing.T) {
	const requested = "https://example.com/attr/class/value/secret"
	const entitled = "https://example.com/attr/class/value/public"
	snapshot := &console.Snapshot{Nodes: map[string]*console.Node{
		"value":            {Kind: "value", FQN: requested, ID: "value-1", Label: "secret", Links: []string{"mapping"}},
		"mapping":          {Kind: "mapping", ID: "m1", Label: "map\x1b[31m\nforged", Links: []string{"condition", "action", "value"}},
		"condition":        {Kind: "condition", ID: "c1", Label: "group", Details: []string{"selector: team\u202e"}},
		"action":           {Kind: "action", ID: "a1", Label: "read"},
		"other-value":      {Kind: "value", FQN: "https://other", Links: []string{"other"}},
		"other":            {Kind: "mapping", ID: "unrelated", Links: []string{"other-value"}},
		"entitled-value":   {Kind: "value", FQN: entitled, Links: []string{"entitled-mapping"}},
		"entitled-mapping": {Kind: "mapping", ID: "m2", Links: []string{"entitled-value"}},
	}, Warnings: []string{"unsafe raw warning"}}
	for _, tc := range []struct {
		name, actor, result string
		decision            authorizationv2.Decision
		email               bool
	}{
		{"permit email", "alice@example.com", "ALLOW", authorizationv2.Decision_DECISION_PERMIT, true},
		{"deny username", "alice", "DENY", authorizationv2.Decision_DECISION_DENY, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeAuthorization{
				decision: &authorizationv2.GetDecisionResponse{Decision: &authorizationv2.ResourceDecision{Decision: tc.decision, RequiredObligations: []string{"https://obligation"}}},
				entitlements: &authorizationv2.GetEntitlementsResponse{Entitlements: []*authorizationv2.EntityEntitlements{{
					EphemeralId: "subject", EntityCategory: entity.Entity_CATEGORY_SUBJECT,
					ActionsPerAttributeValueFqn: map[string]*authorizationv2.EntityEntitlements_ActionsList{
						entitled: {Actions: []*policy.Action{{Name: "read", Namespace: &policy.Namespace{Id: "ns1", Fqn: "https://example.com"}}, {Name: "write"}}},
					},
				}}},
			}
			lines, err := evaluate(t.Context(), fake, tc.actor, "read", []string{requested}, snapshot)
			require.NoError(t, err)
			require.Equal(t, "Decision: "+tc.result, lines[0])
			person := fake.decisionRequest.GetEntityIdentifier().GetEntityChain().GetEntities()[0]
			require.Equal(t, entity.Entity_CATEGORY_SUBJECT, person.GetCategory())
			if tc.email {
				require.Equal(t, tc.actor, person.GetEmailAddress())
			} else {
				require.Equal(t, tc.actor, person.GetUserName())
			}
			require.Equal(t, "read", fake.decisionRequest.GetAction().GetName())
			require.Equal(t, []string{requested}, fake.decisionRequest.GetResource().GetAttributeValues().GetFqns())
			require.Equal(t, fake.decisionRequest.GetEntityIdentifier(), fake.entitlementsRequest.GetEntityIdentifier())
			output := strings.Join(lines, "\n")
			require.Contains(t, output, `entity_id="subject" category="CATEGORY_SUBJECT"`)
			require.Contains(t, output, `value="`+entitled+`" actions=[name="read" namespace_id="ns1" namespace_fqn="https://example.com" namespace_name="", name="write"]`)
			require.Contains(t, output, "Fulfillable obligations: (none supplied)")
			require.Contains(t, output, "https://obligation")
			require.Contains(t, output, "inventory context only; not decision explanations")
			require.Contains(t, output, "inventory incomplete")
			require.Contains(t, output, `mapping id="m1"`)
			require.Contains(t, output, `mapping id="m2"`)
			require.Contains(t, output, `condition id="c1"`)
			require.Contains(t, output, `action id="a1"`)
			require.Contains(t, output, `\x1b`)
			require.Contains(t, output, `\u202e`)
			require.NotContains(t, output, "\x1b")
			require.NotContains(t, output, "unrelated")
			require.NotContains(t, output, "unsafe raw warning")
		})
	}
}

func TestEvaluateErrorsNeverInventDecisionOrExposeServerError(t *testing.T) {
	const secret = "token=secret\x1b"
	tests := []struct {
		name string
		fake *fakeAuthorization
		want string
	}{
		{"decision error", &fakeAuthorization{decisionErr: errors.New(secret)}, "decision request failed"},
		{"nil decision", &fakeAuthorization{}, "no recognized decision"},
		{"unspecified decision", &fakeAuthorization{decision: &authorizationv2.GetDecisionResponse{Decision: &authorizationv2.ResourceDecision{}}}, "no recognized decision"},
		{"unknown decision", &fakeAuthorization{decision: &authorizationv2.GetDecisionResponse{Decision: &authorizationv2.ResourceDecision{Decision: 99}}}, "no recognized decision"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			lines, err := evaluate(t.Context(), tc.fake, "alice", "read", []string{"https://example.com/attr/a/value/b"}, nil)
			require.ErrorContains(t, err, tc.want)
			require.NotContains(t, err.Error(), secret)
			require.Empty(t, lines)
		})
	}
}

func TestEvaluateInputAndEmptyResults(t *testing.T) {
	fake := &fakeAuthorization{decision: &authorizationv2.GetDecisionResponse{Decision: &authorizationv2.ResourceDecision{Decision: authorizationv2.Decision_DECISION_DENY}}, entitlements: &authorizationv2.GetEntitlementsResponse{}}
	for _, args := range []struct {
		actor, action string
		fqns          []string
	}{
		{"", "read", []string{"fqn"}}, {"alice", "", []string{"fqn"}}, {"alice", "read", nil}, {"alice", "read", []string{" "}},
	} {
		lines, err := evaluate(t.Context(), fake, args.actor, args.action, args.fqns, nil)
		require.Error(t, err)
		require.Empty(t, lines)
		require.Nil(t, fake.decisionRequest)
	}
	lines, err := evaluate(t.Context(), fake, "alice", "read", []string{"https://example.com/attr/a/value/b"}, nil)
	require.NoError(t, err)
	require.Contains(t, lines, "Decision: DENY")
	require.Contains(t, lines, "  (inventory unavailable)")
	require.Contains(t, lines, "  (none returned)")
	_, err = Evaluate(t.Context(), nil, "alice", "read", []string{"fqn"}, nil)
	require.Error(t, err)
}

func TestEvaluateSanitizesReturnedData(t *testing.T) {
	fake := &fakeAuthorization{
		decision: &authorizationv2.GetDecisionResponse{Decision: &authorizationv2.ResourceDecision{
			Decision: authorizationv2.Decision_DECISION_PERMIT, RequiredObligations: []string{"obligation\x1b\n"},
		}},
		entitlements: &authorizationv2.GetEntitlementsResponse{Entitlements: []*authorizationv2.EntityEntitlements{{
			EphemeralId: "id\x1b", ActionsPerAttributeValueFqn: map[string]*authorizationv2.EntityEntitlements_ActionsList{
				"https://example.test/\u202e": {Actions: []*policy.Action{{Name: "read\nDENY", Namespace: &policy.Namespace{Fqn: "ns\x1b"}}}},
			},
		}}},
	}
	lines, err := evaluate(t.Context(), fake, "alice", "read", []string{"https://example.test/attr/a/value/b"}, nil)
	require.NoError(t, err)
	output := strings.Join(lines, "\n")
	require.NotContains(t, output, "\x1b")
	require.NotContains(t, output, "\u202e")
	require.NotContains(t, output, "read\nDENY")
	require.Contains(t, output, `\x1b`)
	require.Contains(t, output, `\u202e`)
	require.Contains(t, output, `read\nDENY`)
}

func TestEvaluateDecisionSurvivesUnavailableEntitlements(t *testing.T) {
	const requested = "https://example.com/attr/a/value/b"
	snapshot := &console.Snapshot{Nodes: map[string]*console.Node{
		"value":   {Kind: "value", FQN: requested, Links: []string{"mapping"}},
		"mapping": {Kind: "mapping", ID: "m1", Links: []string{"value"}},
	}}
	for _, outcome := range []struct {
		name     string
		decision authorizationv2.Decision
		label    string
	}{
		{"permit", authorizationv2.Decision_DECISION_PERMIT, "ALLOW"},
		{"deny", authorizationv2.Decision_DECISION_DENY, "DENY"},
	} {
		for _, failure := range []struct {
			name     string
			err      error
			response *authorizationv2.GetEntitlementsResponse
		}{
			{"forbidden", errors.New("permission denied: secret\x1b"), nil},
			{"failed with response", errors.New("request failed: secret\x1b"), &authorizationv2.GetEntitlementsResponse{Entitlements: []*authorizationv2.EntityEntitlements{{EphemeralId: "untrusted partial data"}}}},
			{"nil response", nil, nil},
		} {
			t.Run(outcome.name+"/"+failure.name, func(t *testing.T) {
				fake := &fakeAuthorization{
					decision:        &authorizationv2.GetDecisionResponse{Decision: &authorizationv2.ResourceDecision{Decision: outcome.decision, RequiredObligations: []string{"https://example.com/obl/a/value/b"}}},
					entitlements:    failure.response,
					entitlementsErr: failure.err,
				}
				lines, err := evaluate(t.Context(), fake, "alice", "read", []string{requested}, snapshot)
				require.NoError(t, err)
				require.Equal(t, "Decision: "+outcome.label, lines[0])
				output := strings.Join(lines, "\n")
				require.Contains(t, output, "Required obligations:")
				require.Contains(t, output, "https://example.com/obl/a/value/b")
				require.Contains(t, output, "Entitlements: unavailable")
				require.Contains(t, output, `mapping id="m1"`)
				require.NotContains(t, output, "secret")
				require.NotContains(t, output, "untrusted partial data")
				require.NotContains(t, output, "\x1b")
			})
		}
	}
}

func TestEvaluateRejectsInvalidValueFQNsBeforeAuthorization(t *testing.T) {
	for _, values := range [][]string{
		nil,
		{""},
		{"https://example.com"},
		{"https://example.com/attr/a"},
		{"https://example.com/attr/a/value/"},
		{"https://example.com/attr/a/value/b/extra"},
		{"https://example.com/attr/a/value/b?secret=token"},
		{"http://example.com/attr/a/value/b"},
		{"https://" + strings.Repeat("a.", 126) + "example.com/attr/a/value/b"},
		{"https://example.com/attr/a/value/b", "not an FQN"},
	} {
		fake := &fakeAuthorization{}
		lines, err := evaluate(t.Context(), fake, "alice", "read", values, nil)
		require.ErrorIs(t, err, ErrInvalidFQN, "%q", values)
		require.NotContains(t, err.Error(), "token")
		require.Empty(t, lines)
		require.Nil(t, fake.decisionRequest)
		require.Nil(t, fake.entitlementsRequest)
	}
	_, err := Evaluate(t.Context(), &handlers.Handler{}, "alice", "read", []string{"https://example.com/attr/a"}, nil)
	require.ErrorIs(t, err, ErrInvalidFQN)
}

func TestEvaluateAcceptsValidValueFQNs(t *testing.T) {
	fake := &fakeAuthorization{
		decision:     &authorizationv2.GetDecisionResponse{Decision: &authorizationv2.ResourceDecision{Decision: authorizationv2.Decision_DECISION_PERMIT}},
		entitlements: &authorizationv2.GetEntitlementsResponse{},
	}
	values := []string{" https://sub.example.com/attr/class-1/value/top_secret ", "https://example.com/attr/a/value/B"}
	_, err := evaluate(t.Context(), fake, "alice", "read", values, nil)
	require.NoError(t, err)
	require.Equal(t, []string{"https://sub.example.com/attr/class-1/value/top_secret", "https://example.com/attr/a/value/B"}, fake.decisionRequest.GetResource().GetAttributeValues().GetFqns())
}
