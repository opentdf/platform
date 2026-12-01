package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/service/logger"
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

			got, err := ComputeHierarchyValuesOrder(tc.rule, tc.existing, tc.newID, tc.pos)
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

type fakeRow struct {
	scanFn func(dest ...any) error
}

func (r fakeRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type emptyRows struct{}

func (emptyRows) Close()                                       {}
func (emptyRows) Err() error                                   { return nil }
func (emptyRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (emptyRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (emptyRows) Next() bool                                   { return false }
func (emptyRows) Scan(...any) error                            { return nil }
func (emptyRows) Values() ([]any, error)                       { return nil, nil }
func (emptyRows) RawValues() [][]byte                          { return nil }
func (emptyRows) Conn() *pgx.Conn                              { return nil }

type fakeAttributeValueDB struct {
	attrID        string
	namespaceID   string
	rule          AttributeDefinitionRule
	valuesOrder   []string
	nextCreatedID string
	createdValue  string

	getAttrCalls    int
	insertCalls     int
	updateAttrCalls int
	lastValuesOrder []string
}

func (f *fakeAttributeValueDB) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if strings.Contains(sql, "UPDATE attribute_definitions") {
		f.updateAttrCalls++
		if len(args) >= 4 {
			if order, ok := args[3].([]string); ok {
				f.valuesOrder = slices.Clone(order)
				f.lastValuesOrder = slices.Clone(order)
			}
		}
		return pgconn.NewCommandTag("UPDATE 1"), nil
	}
	return pgconn.CommandTag{}, fmt.Errorf("unexpected Exec: %s", sql)
}

func (f *fakeAttributeValueDB) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	if strings.Contains(sql, "upsertAttributeValueFqn") {
		return emptyRows{}, nil
	}
	return nil, fmt.Errorf("unexpected Query: %s", sql)
}

func (f *fakeAttributeValueDB) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	switch {
	case strings.Contains(sql, "name: getAttribute :one"):
		f.getAttrCalls++
		return fakeRow{scanFn: func(dest ...any) error {
			vals := make([]map[string]any, 0, len(f.valuesOrder))
			for i, id := range f.valuesOrder {
				vals = append(vals, map[string]any{
					"id":     id,
					"value":  fmt.Sprintf("v%d", i),
					"active": true,
					"fqn":    fmt.Sprintf("https://example.com/attr/clearance/value/v%d", i),
				})
			}
			valsJSON, err := json.Marshal(vals)
			if err != nil {
				return err
			}
			return errors.Join(
				assignScan(dest[0], f.attrID),
				assignScan(dest[1], "clearance"),
				assignScan(dest[2], f.rule),
				assignScan(dest[3], false),
				assignScan(dest[4], []byte(`{}`)),
				assignScan(dest[5], f.namespaceID),
				assignScan(dest[6], true),
				assignScan(dest[7], pgtypeText("example.com")),
				assignScan(dest[8], valsJSON),
				assignScan(dest[9], []byte(nil)),
				assignScan(dest[10], pgtypeText("https://example.com/attr/clearance")),
				assignScan(dest[11], []byte(nil)),
			)
		}}

	case strings.Contains(sql, "name: createAttributeValue :one"):
		f.insertCalls++
		if len(args) >= 2 {
			if v, ok := args[1].(string); ok {
				f.createdValue = v
			}
		}
		// Simulate the Postgres AFTER INSERT trigger appending NEW.id to values_order.
		f.valuesOrder = append(f.valuesOrder, f.nextCreatedID)
		return fakeRow{scanFn: func(dest ...any) error {
			return assignScan(dest[0], f.nextCreatedID)
		}}

	case strings.Contains(sql, "name: getAttributeValue :one"):
		return fakeRow{scanFn: func(dest ...any) error {
			return errors.Join(
				assignScan(dest[0], f.nextCreatedID),
				assignScan(dest[1], f.createdValue),
				assignScan(dest[2], true),
				assignScan(dest[3], []byte(`{}`)),
				assignScan(dest[4], f.attrID),
				assignScan(dest[5], pgtypeText("https://example.com/attr/clearance/value/"+f.createdValue)),
				assignScan(dest[6], []byte(nil)),
				assignScan(dest[7], []byte(nil)),
				assignScan(dest[8], []byte(nil)),
				assignScan(dest[9], []byte(nil)),
			)
		}}

	default:
		return fakeRow{scanFn: func(...any) error {
			return errors.New("unexpected QueryRow: " + sql)
		}}
	}
}

func (f *fakeAttributeValueDB) CopyFrom(context.Context, pgx.Identifier, []string, pgx.CopyFromSource) (int64, error) {
	return 0, errors.New("unexpected CopyFrom")
}

func TestPolicyDBClient_CreateAttributeValue_HierarchyPosition(t *testing.T) {
	const (
		attrID = "11111111-1111-1111-1111-111111111111"
		nsID   = "22222222-2222-2222-2222-222222222222"
		idTop  = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		idSec  = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
		idNew  = "cccccccc-cccc-cccc-cccc-cccccccccccc"
	)

	newClient := func(fake *fakeAttributeValueDB) PolicyDBClient {
		return PolicyDBClient{
			logger:  logger.CreateTestLogger(),
			queries: New(fake),
		}
	}

	t.Run("default append leaves trigger order untouched with no updateAttribute call", func(t *testing.T) {
		fake := &fakeAttributeValueDB{
			attrID:        attrID,
			namespaceID:   nsID,
			rule:          AttributeDefinitionRuleHIERARCHY,
			valuesOrder:   []string{idTop, idSec},
			nextCreatedID: idNew,
		}
		got, err := newClient(fake).CreateAttributeValue(t.Context(), attrID, &attributes.CreateAttributeValueRequest{
			AttributeId: attrID,
			Value:       "UNCLASS",
		})
		require.NoError(t, err)
		assert.Equal(t, idNew, got.GetId())
		assert.Equal(t, "unclass", got.GetValue())
		assert.Equal(t, 0, fake.getAttrCalls)
		assert.Equal(t, 1, fake.insertCalls)
		assert.Equal(t, 0, fake.updateAttrCalls)
		assert.Equal(t, []string{idTop, idSec, idNew}, fake.valuesOrder)
	})

	for _, tc := range []struct {
		name      string
		pos       int
		wantOrder []string
	}{
		{
			name:      "insert at head (0)",
			pos:       0,
			wantOrder: []string{idNew, idTop, idSec},
		},
		{
			name:      "insert in middle (1)",
			pos:       1,
			wantOrder: []string{idTop, idNew, idSec},
		},
		{
			name:      "insert at tail (2)",
			pos:       2,
			wantOrder: []string{idTop, idSec, idNew},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeAttributeValueDB{
				attrID:        attrID,
				namespaceID:   nsID,
				rule:          AttributeDefinitionRuleHIERARCHY,
				valuesOrder:   []string{idTop, idSec},
				nextCreatedID: idNew,
			}
			got, err := newClient(fake).CreateAttributeValue(
				t.Context(),
				attrID,
				&attributes.CreateAttributeValueRequest{
					AttributeId: attrID,
					Value:       "secret_plus",
				},
				WithHierarchyPosition(tc.pos),
			)
			require.NoError(t, err)
			assert.Equal(t, idNew, got.GetId())
			assert.Equal(t, 1, fake.getAttrCalls)
			assert.Equal(t, 1, fake.insertCalls)
			assert.Equal(t, 1, fake.updateAttrCalls)
			assert.Equal(t, tc.wantOrder, fake.valuesOrder)
			assert.Equal(t, tc.wantOrder, fake.lastValuesOrder)
		})
	}

	for _, badPos := range []int{-1, 3, 99} {
		t.Run(fmt.Sprintf("out-of-range position %d rejected before insert", badPos), func(t *testing.T) {
			fake := &fakeAttributeValueDB{
				attrID:        attrID,
				namespaceID:   nsID,
				rule:          AttributeDefinitionRuleHIERARCHY,
				valuesOrder:   []string{idTop, idSec},
				nextCreatedID: idNew,
			}
			got, err := newClient(fake).CreateAttributeValue(
				t.Context(),
				attrID,
				&attributes.CreateAttributeValueRequest{
					AttributeId: attrID,
					Value:       "oob",
				},
				WithHierarchyPosition(badPos),
			)
			require.ErrorIs(t, err, servicedb.ErrHierarchyPositionOutOfRange)
			assert.Nil(t, got)
			assert.Equal(t, 0, fake.insertCalls, "must fail closed before inserting row")
			assert.Equal(t, 0, fake.updateAttrCalls)
			assert.Equal(t, []string{idTop, idSec}, fake.valuesOrder)
		})
	}

	for _, rule := range []AttributeDefinitionRule{
		AttributeDefinitionRuleALLOF,
		AttributeDefinitionRuleANYOF,
	} {
		t.Run(fmt.Sprintf("non-hierarchy rule %s rejects explicit position before insert", rule), func(t *testing.T) {
			fake := &fakeAttributeValueDB{
				attrID:        attrID,
				namespaceID:   nsID,
				rule:          rule,
				valuesOrder:   []string{idTop, idSec},
				nextCreatedID: idNew,
			}
			got, err := newClient(fake).CreateAttributeValue(
				t.Context(),
				attrID,
				&attributes.CreateAttributeValueRequest{
					AttributeId: attrID,
					Value:       "val",
				},
				WithHierarchyPosition(0),
			)
			require.ErrorIs(t, err, servicedb.ErrHierarchyPositionNonHierarchy)
			assert.Nil(t, got)
			assert.Equal(t, 0, fake.insertCalls, "must fail closed before inserting row")
			assert.Equal(t, 0, fake.updateAttrCalls)
			assert.Equal(t, []string{idTop, idSec}, fake.valuesOrder)
		})
	}
}

func assignScan[T any](dst any, val T) error {
	ptr, ok := dst.(*T)
	if !ok {
		return fmt.Errorf("scan dest: got %T, want %T", dst, (*T)(nil))
	}
	*ptr = val
	return nil
}
