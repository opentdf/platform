package common

import (
	"iter"

	"github.com/opentdf/platform/otdfctl/pkg/cli"
	"github.com/opentdf/platform/protocol/go/policy"
)

// HandleListJSON streams a policy list's JSON response and reports whether it
// handled the output. Callers can return before constructing table rows. Policy
// response list fields use omitempty; bare slices preserve nil as JSON null.
func HandleListJSON[T any](c *cli.Cli, field string, values []T, pagination *policy.PageResponse, metadata map[string]any, additionalLists ...cli.StreamListField) bool {
	if !IsJSONOutput(c) {
		return false
	}
	c.SetJSONOutput(true)
	fields := make(map[string]any, len(metadata)+1)
	for key, value := range metadata {
		fields[key] = value
	}
	if pagination != nil && field != "" {
		fields["pagination"] = pagination
	}
	options := cli.StreamListOptions{JSONField: field, JSONFields: fields, EmptyList: cli.EmptyListOmit, AdditionalLists: additionalLists}
	if field == "" {
		options.EmptyList = cli.EmptyListArray
		if values == nil {
			options.EmptyList = cli.EmptyListNull
		}
	}
	if err := c.StreamListWithOptions(c.Cmd().OutOrStdout(), nil, nil, ListItems(values), options); err != nil {
		c.ExitWithError("Failed to stream list results", err)
	}
	return true
}

// IsJSONOutput includes the selected profile's output preference. Callers that
// create another Cli after profile initialization can use this to select their
// renderer and then enable JSON with SetJSONOutput.
func IsJSONOutput(c *cli.Cli) bool {
	return c.IsJSONOutput() || shouldUseProfileJSONOutput()
}

// ListItems adapts a response page to a stream without copying its records.
func ListItems[T any](values []T) iter.Seq2[any, error] {
	return func(yield func(any, error) bool) {
		for _, value := range values {
			if !yield(value, nil) {
				return
			}
		}
	}
}
