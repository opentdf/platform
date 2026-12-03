package db

import (
	"slices"
	"testing"

	"github.com/opentdf/platform/protocol/go/policy"
	servicedb "github.com/opentdf/platform/service/pkg/db"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestComputeHierarchyValuesOrder(t *testing.T) {
	existing := []string{"id-top", "id-secret", "id-unclass"}

	tests := []struct {
		name     string
		rule     policy.AttributeRuleTypeEnum
		existing []string
		newID    string
		pos      int
		want     []string
		wantErr  error
	}{
		{
			name:     "insert at head (position 0)",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
			existing: existing,
			newID:    "id-new",
			pos:      0,
			want:     []string{"id-new", "id-top", "id-secret", "id-unclass"},
		},
		{
			name:     "insert in middle (position 1)",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
			existing: existing,
			newID:    "id-new",
			pos:      1,
			want:     []string{"id-top", "id-new", "id-secret", "id-unclass"},
		},
		{
			name:     "insert at tail (position len)",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
			existing: existing,
			newID:    "id-new",
			pos:      3,
			want:     []string{"id-top", "id-secret", "id-unclass", "id-new"},
		},
		{
			name:     "insert into empty hierarchy at position 0",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
			existing: nil,
			newID:    "id-first",
			pos:      0,
			want:     []string{"id-first"},
		},
		{
			name:     "negative position rejected fail-closed",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
			existing: existing,
			newID:    "id-new",
			pos:      -1,
			wantErr:  servicedb.ErrHierarchyPositionOutOfRange,
		},
		{
			name:     "position beyond tail rejected fail-closed",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
			existing: existing,
			newID:    "id-new",
			pos:      4,
			wantErr:  servicedb.ErrHierarchyPositionOutOfRange,
		},
		{
			name:     "position 1 on empty hierarchy rejected fail-closed",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY,
			existing: nil,
			newID:    "id-new",
			pos:      1,
			wantErr:  servicedb.ErrHierarchyPositionOutOfRange,
		},
		{
			name:     "ALL_OF attribute rejects explicit position",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
			existing: existing,
			newID:    "id-new",
			pos:      0,
			wantErr:  servicedb.ErrHierarchyPositionNonHierarchy,
		},
		{
			name:     "ANY_OF attribute rejects explicit position",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ANY_OF,
			existing: existing,
			newID:    "id-new",
			pos:      0,
			wantErr:  servicedb.ErrHierarchyPositionNonHierarchy,
		},
		{
			name:     "UNSPECIFIED attribute rejects explicit position",
			rule:     policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_UNSPECIFIED,
			existing: existing,
			newID:    "id-new",
			pos:      0,
			wantErr:  servicedb.ErrHierarchyPositionNonHierarchy,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			snapshot := slices.Clone(tc.existing)

			got, err := computeHierarchyValuesOrder(tc.rule, tc.existing, tc.newID, tc.pos)
			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.Nil(t, got)
			} else {
				require.NoError(t, err)
				assert.Equal(t, tc.want, got)
			}
			// Must never mutate the caller's existing slice.
			assert.Equal(t, snapshot, tc.existing)
		})
	}
}
