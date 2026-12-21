package common

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/otdfctl/pkg/profiles"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/actions"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHandleListJSONPreservesPolicyResponse(t *testing.T) {
	for _, response := range []*namespaces.ListNamespacesResponse{
		{},
		{Namespaces: []*policy.Namespace{}, Pagination: &policy.PageResponse{}},
		{Namespaces: []*policy.Namespace{{Id: "namespace-id", Name: "example.org"}}, Pagination: &policy.PageResponse{Total: 10, NextOffset: 1}},
	} {
		cmd := &cobra.Command{Use: "list"}
		var out bytes.Buffer
		cmd.SetOut(&out)
		c := cli.New(cmd, nil, cli.WithPrintJSON())
		require.True(t, HandleListJSON(c, "namespaces", response.GetNamespaces(), response.GetPagination(), nil))
		want, err := json.Marshal(response)
		require.NoError(t, err)
		assert.JSONEq(t, string(want), out.String())
	}
}

func TestHandleListJSONPreservesMultipleLists(t *testing.T) {
	for _, response := range []*actions.ListActionsResponse{
		{},
		{ActionsStandard: []*policy.Action{{Name: "read"}}},
		{ActionsStandard: []*policy.Action{{Name: "read"}}, ActionsCustom: []*policy.Action{{Name: "approve"}}, Pagination: &policy.PageResponse{Total: 1}},
	} {
		cmd := &cobra.Command{Use: "list"}
		var out bytes.Buffer
		cmd.SetOut(&out)
		c := cli.New(cmd, nil, cli.WithPrintJSON())
		require.True(t, HandleListJSON(c, "actions_custom", response.GetActionsCustom(), response.GetPagination(), nil, cli.StreamListField{
			Name: "actions_standard", Items: ListItems(response.GetActionsStandard()), EmptyList: cli.EmptyListOmit,
		}))
		want, err := json.Marshal(response)
		require.NoError(t, err)
		assert.JSONEq(t, string(want), out.String())
	}
}

func TestHandleListJSONPreservesBareSlices(t *testing.T) {
	for _, values := range [][]string{nil, {}, {"grant"}} {
		cmd := &cobra.Command{Use: "list"}
		var out bytes.Buffer
		cmd.SetOut(&out)
		c := cli.New(cmd, nil, cli.WithPrintJSON())
		require.True(t, HandleListJSON(c, "", values, nil, nil))
		want, err := json.Marshal(values)
		require.NoError(t, err)
		assert.JSONEq(t, string(want), out.String())
	}
}

func TestHandleListJSONUsesProfilePreference(t *testing.T) {
	previous := profileOutputFormat
	t.Cleanup(func() { profileOutputFormat = previous })
	profileOutputFormat = profiles.OutputJSON
	cmd := &cobra.Command{Use: "list"}
	var out bytes.Buffer
	cmd.SetOut(&out)
	c := cli.New(cmd, nil)
	require.True(t, HandleListJSON(c, "items", []string{"item"}, nil, nil))
	assert.True(t, c.IsJSONOutput())
	assert.JSONEq(t, `{"items":["item"]}`, out.String())

	profileOutputFormat = profiles.OutputStyled
	out.Reset()
	c = cli.New(cmd, nil)
	assert.False(t, HandleListJSON(c, "items", []string{"item"}, nil, nil))
	assert.Empty(t, out.String())
}
