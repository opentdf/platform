package attributes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/service/logger"
	servicedb "github.com/opentdf/platform/service/pkg/db"
	policydb "github.com/opentdf/platform/service/policy/db"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubRow struct {
	scanFn func(dest ...any) error
}

func (r stubRow) Scan(dest ...any) error { return r.scanFn(dest...) }

type stubEmptyRows struct{}

func (stubEmptyRows) Close()                                       {}
func (stubEmptyRows) Err() error                                   { return nil }
func (stubEmptyRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (stubEmptyRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (stubEmptyRows) Next() bool                                   { return false }
func (stubEmptyRows) Scan(...any) error                            { return nil }
func (stubEmptyRows) Values() ([]any, error)                       { return nil, nil }
func (stubEmptyRows) RawValues() [][]byte                          { return nil }
func (stubEmptyRows) Conn() *pgx.Conn                              { return nil }

type stubTx struct {
	pgx.Tx
	pg        *stubPgx
	committed bool
	rolledBk  bool
}

func (tx *stubTx) Commit(context.Context) error {
	tx.committed = true
	return nil
}

func (tx *stubTx) Rollback(context.Context) error {
	tx.rolledBk = true
	return nil
}

func (tx *stubTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	return tx.pg.Exec(ctx, sql, args...)
}

func (tx *stubTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := tx.pg.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	return rows, nil
}

func (tx *stubTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return tx.pg.QueryRow(ctx, sql, args...)
}

type stubPgx struct {
	attrID        string
	namespaceID   string
	rule          policydb.AttributeDefinitionRule
	valuesOrder   []string
	nextCreatedID string
	createdValue  string
	lastTx        *stubTx
	updateCalls   int
}

func (s *stubPgx) Acquire(context.Context) (*pgxpool.Conn, error) {
	return nil, errors.New("not implemented")
}

func (s *stubPgx) Begin(context.Context) (pgx.Tx, error) {
	s.lastTx = &stubTx{pg: s}
	return s.lastTx, nil
}

func (s *stubPgx) Ping(context.Context) error { return nil }
func (s *stubPgx) Close()                     {}
func (s *stubPgx) Config() *pgxpool.Config    { return nil }
func (s *stubPgx) CopyFrom(context.Context, pgx.Identifier, []string, pgx.CopyFromSource) (int64, error) {
	return 0, errors.New("not implemented")
}

func (s *stubPgx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if strings.Contains(sql, "UPDATE attribute_definitions") {
		s.updateCalls++
		if len(args) >= 4 {
			if order, ok := args[3].([]string); ok {
				s.valuesOrder = slices.Clone(order)
			}
		}
		return pgconn.NewCommandTag("UPDATE 1"), nil
	}
	return pgconn.CommandTag{}, fmt.Errorf("unexpected Exec: %s", sql)
}

func (s *stubPgx) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	if strings.Contains(sql, "upsertAttributeValueFqn") {
		return stubEmptyRows{}, nil
	}
	return nil, fmt.Errorf("unexpected Query: %s", sql)
}

func (s *stubPgx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	switch {
	case strings.Contains(sql, "name: getAttribute :one"):
		return stubRow{scanFn: func(dest ...any) error {
			vals := make([]map[string]any, 0, len(s.valuesOrder))
			for i, id := range s.valuesOrder {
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
				assignScan(dest[0], s.attrID),
				assignScan(dest[1], "clearance"),
				assignScan(dest[2], s.rule),
				assignScan(dest[3], false),
				assignScan(dest[4], []byte(`{}`)),
				assignScan(dest[5], s.namespaceID),
				assignScan(dest[6], true),
				assignScan(dest[7], pgtype.Text{String: "example.com", Valid: true}),
				assignScan(dest[8], valsJSON),
				assignScan(dest[9], []byte(nil)),
				assignScan(dest[10], pgtype.Text{String: "https://example.com/attr/clearance", Valid: true}),
				assignScan(dest[11], []byte(nil)),
			)
		}}

	case strings.Contains(sql, "name: createAttributeValue :one"):
		if len(args) >= 2 {
			if v, ok := args[1].(string); ok {
				s.createdValue = v
			}
		}
		s.valuesOrder = append(s.valuesOrder, s.nextCreatedID)
		return stubRow{scanFn: func(dest ...any) error {
			return assignScan(dest[0], s.nextCreatedID)
		}}

	case strings.Contains(sql, "name: getAttributeValue :one"):
		return stubRow{scanFn: func(dest ...any) error {
			return errors.Join(
				assignScan(dest[0], s.nextCreatedID),
				assignScan(dest[1], s.createdValue),
				assignScan(dest[2], true),
				assignScan(dest[3], []byte(`{}`)),
				assignScan(dest[4], s.attrID),
				assignScan(dest[5], pgtype.Text{String: "https://example.com/attr/clearance/value/" + s.createdValue, Valid: true}),
				assignScan(dest[6], []byte(nil)),
				assignScan(dest[7], []byte(nil)),
				assignScan(dest[8], []byte(nil)),
				assignScan(dest[9], []byte(nil)),
			)
		}}

	default:
		return stubRow{scanFn: func(...any) error {
			return errors.New("unexpected QueryRow: " + sql)
		}}
	}
}

func TestAttributesService_CreateAttributeValueWithOptions_HierarchyPosition(t *testing.T) {
	const (
		attrID = "11111111-1111-1111-1111-111111111111"
		nsID   = "22222222-2222-2222-2222-222222222222"
		idTop  = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
		idSec  = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
		idNew  = "cccccccc-cccc-cccc-cccc-cccccccccccc"
	)

	newService := func(pg *stubPgx) *AttributesService {
		log := logger.CreateTestLogger()
		return &AttributesService{
			logger:   log,
			dbClient: policydb.NewClient(&servicedb.Client{Pgx: pg}, log, 100, 100),
		}
	}

	t.Run("default CreateAttributeValue appends without explicit reorder", func(t *testing.T) {
		pg := &stubPgx{
			attrID:        attrID,
			namespaceID:   nsID,
			rule:          policydb.AttributeDefinitionRuleHIERARCHY,
			valuesOrder:   []string{idTop, idSec},
			nextCreatedID: idNew,
		}
		rsp, err := newService(pg).CreateAttributeValue(t.Context(), &attributes.CreateAttributeValueRequest{
			AttributeId: attrID,
			Value:       "unclass",
		})
		require.NoError(t, err)
		assert.Equal(t, idNew, rsp.GetValue().GetId())
		assert.True(t, pg.lastTx.committed)
		assert.Equal(t, 0, pg.updateCalls)
		assert.Equal(t, []string{idTop, idSec, idNew}, pg.valuesOrder)
	})

	for _, tc := range []struct {
		name      string
		pos       int
		wantOrder []string
	}{
		{name: "head (0)", pos: 0, wantOrder: []string{idNew, idTop, idSec}},
		{name: "middle (1)", pos: 1, wantOrder: []string{idTop, idNew, idSec}},
		{name: "tail (2)", pos: 2, wantOrder: []string{idTop, idSec, idNew}},
	} {
		t.Run("insert at "+tc.name, func(t *testing.T) {
			pg := &stubPgx{
				attrID:        attrID,
				namespaceID:   nsID,
				rule:          policydb.AttributeDefinitionRuleHIERARCHY,
				valuesOrder:   []string{idTop, idSec},
				nextCreatedID: idNew,
			}
			rsp, err := newService(pg).CreateAttributeValueWithOptions(
				t.Context(),
				&attributes.CreateAttributeValueRequest{
					AttributeId: attrID,
					Value:       "classified",
				},
				WithHierarchyPosition(tc.pos),
			)
			require.NoError(t, err)
			assert.Equal(t, idNew, rsp.GetValue().GetId())
			assert.True(t, pg.lastTx.committed)
			assert.False(t, pg.lastTx.rolledBk)
			assert.Equal(t, 1, pg.updateCalls)
			assert.Equal(t, tc.wantOrder, pg.valuesOrder)
		})
	}

	t.Run("out-of-range position rolls back and returns InvalidArgument", func(t *testing.T) {
		pg := &stubPgx{
			attrID:        attrID,
			namespaceID:   nsID,
			rule:          policydb.AttributeDefinitionRuleHIERARCHY,
			valuesOrder:   []string{idTop, idSec},
			nextCreatedID: idNew,
		}
		rsp, err := newService(pg).CreateAttributeValueWithOptions(
			t.Context(),
			&attributes.CreateAttributeValueRequest{
				AttributeId: attrID,
				Value:       "oob",
			},
			WithHierarchyPosition(5),
		)
		require.Error(t, err)
		assert.Nil(t, rsp)
		assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
		assert.Contains(t, err.Error(), servicedb.ErrorTextHierarchyPositionOutOfRange)
		assert.True(t, pg.lastTx.rolledBk)
		assert.False(t, pg.lastTx.committed)
		assert.Equal(t, []string{idTop, idSec}, pg.valuesOrder)
	})

	t.Run("non-hierarchy attribute rejects explicit position with InvalidArgument", func(t *testing.T) {
		pg := &stubPgx{
			attrID:        attrID,
			namespaceID:   nsID,
			rule:          policydb.AttributeDefinitionRuleALLOF,
			valuesOrder:   []string{idTop, idSec},
			nextCreatedID: idNew,
		}
		rsp, err := newService(pg).CreateAttributeValueWithOptions(
			t.Context(),
			&attributes.CreateAttributeValueRequest{
				AttributeId: attrID,
				Value:       "rel_usa",
			},
			WithHierarchyPosition(0),
		)
		require.Error(t, err)
		assert.Nil(t, rsp)
		assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
		assert.Contains(t, err.Error(), servicedb.ErrorTextHierarchyPositionNonHierarchy)
		assert.True(t, pg.lastTx.rolledBk)
		assert.False(t, pg.lastTx.committed)
		assert.Equal(t, []string{idTop, idSec}, pg.valuesOrder)
	})
}

func assignScan[T any](dst any, val T) error {
	ptr, ok := dst.(*T)
	if !ok {
		return fmt.Errorf("scan dest: got %T, want %T", dst, (*T)(nil))
	}
	*ptr = val
	return nil
}
