package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"iter"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestStreamListJSONEnvelope(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options StreamListOptions
		items   iter.Seq2[any, error]
		want    string
	}{
		{name: "bare null", options: StreamListOptions{EmptyList: EmptyListNull}, items: seqOf(), want: `null`},
		{name: "empty array", options: StreamListOptions{JSONField: "items"}, items: seqOf(), want: `{"items":[]}`},
		{name: "empty null", options: StreamListOptions{JSONField: "items", EmptyList: EmptyListNull}, items: seqOf(), want: `{"items":null}`},
		{name: "empty omitted", options: StreamListOptions{JSONField: "items", EmptyList: EmptyListOmit}, items: seqOf(), want: `{}`},
		{
			name: "metadata and records", options: StreamListOptions{JSONField: "items", JSONFields: map[string]any{"pagination": map[string]int{"total": 2}}},
			items: seqOf(map[string]any{"id": "<first>", "nested": map[string]any{"enabled": true}}, json.RawMessage(`{"id":"second"}`)),
			want:  `{"items":[{"id":"<first>","nested":{"enabled":true}},{"id":"second"}],"pagination":{"total":2}}`,
		},
		{
			name: "omitted with metadata", options: StreamListOptions{JSONField: "items", JSONFields: map[string]any{"workspace_id": "workspace"}, EmptyList: EmptyListOmit},
			items: seqOf(), want: `{"workspace_id":"workspace"}`,
		},
		{
			name: "multiple lists", options: StreamListOptions{JSONField: "custom", AdditionalLists: []StreamListField{
				{Name: "standard", Items: seqOf("read", "create"), EmptyList: EmptyListOmit},
				{Name: "unused", Items: seqOf(), EmptyList: EmptyListOmit},
			}},
			items: seqOf("custom action"), want: `{"custom":["custom action"],"standard":["read","create"]}`,
		},
		{
			name: "first list omitted", options: StreamListOptions{JSONField: "custom", EmptyList: EmptyListOmit, AdditionalLists: []StreamListField{
				{Name: "standard", Items: seqOf("read")},
			}},
			items: seqOf(), want: `{"standard":["read"]}`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(&cobra.Command{Use: "test"}, nil, WithPrintJSON())
			var out bytes.Buffer
			require.NoError(t, c.StreamListWithOptions(&out, nil, nil, tc.items, tc.options))
			assert.JSONEq(t, tc.want, out.String())
			assert.NotContains(t, out.String(), `\u003c`)
		})
	}
}

func TestStreamListJSONWritesBeforeNextItem(t *testing.T) {
	c := New(&cobra.Command{Use: "test"}, nil, WithPrintJSON())
	var out bytes.Buffer
	items := func(yield func(any, error) bool) {
		if !yield(map[string]string{"id": "first"}, nil) {
			return
		}
		assert.Contains(t, out.String(), `"id": "first"`)
		yield(map[string]string{"id": "second"}, nil)
	}
	require.NoError(t, c.StreamListWithOptions(&out, nil, nil, items, StreamListOptions{JSONField: "items"}))
	assert.JSONEq(t, `{"items":[{"id":"first"},{"id":"second"}]}`, out.String())
}

func TestStreamListJSONClosesPartialResults(t *testing.T) {
	fetchErr := errors.New("next page failed")
	for _, tc := range []struct {
		name    string
		items   iter.Seq2[any, error]
		options StreamListOptions
		want    string
		fetch   bool
	}{
		{name: "first page", items: seqErr(fetchErr), want: `[]`, fetch: true},
		{name: "later page", items: seqErr(fetchErr, "first"), want: `["first"]`, fetch: true},
		{name: "first encoding", items: seqOf(make(chan int)), want: `[]`},
		{name: "later encoding", items: seqOf("first", make(chan int)), want: `["first"]`},
		{name: "invalid raw JSON", items: seqOf("first", json.RawMessage(`{`)), want: `["first"]`},
		{
			name: "envelope", items: seqErr(fetchErr, "first"), options: StreamListOptions{JSONField: "items", JSONFields: map[string]any{"workspace_id": "workspace"}},
			want: `{"workspace_id":"workspace","items":["first"]}`, fetch: true,
		},
		{
			name: "additional list", items: seqOf("first"), options: StreamListOptions{JSONField: "items", AdditionalLists: []StreamListField{
				{Name: "other", Items: seqErr(fetchErr, "second")},
			}},
			want: `{"items":["first"],"other":["second"]}`, fetch: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(&cobra.Command{Use: "test"}, nil, WithPrintJSON())
			var out bytes.Buffer
			err := c.StreamListWithOptions(&out, nil, nil, tc.items, tc.options)
			require.Error(t, err)
			if tc.fetch {
				require.ErrorIs(t, err, fetchErr)
			}
			assert.JSONEq(t, tc.want, out.String())
		})
	}
}

type streamWriterFunc func([]byte) (int, error)

func (f streamWriterFunc) Write(p []byte) (int, error) { return f(p) }

func TestStreamListJSONPreservesFetchAndClosingErrors(t *testing.T) {
	c := New(&cobra.Command{Use: "test"}, nil, WithPrintJSON())
	fetchErr, writeErr := errors.New("fetch failed"), errors.New("write failed")
	fail := false
	w := streamWriterFunc(func(p []byte) (int, error) {
		if fail {
			return 0, writeErr
		}
		return len(p), nil
	})
	items := func(yield func(any, error) bool) {
		if !yield("first", nil) {
			return
		}
		fail = true
		yield(nil, fetchErr)
	}
	err := c.StreamList(w, nil, nil, items)
	require.ErrorIs(t, err, fetchErr)
	require.ErrorIs(t, err, writeErr)
}

func TestStreamListJSONStopsAfterWriterError(t *testing.T) {
	c := New(&cobra.Command{Use: "test"}, nil, WithPrintJSON())
	yielded := 0
	items := func(yield func(any, error) bool) {
		for range 3 {
			yielded++
			if !yield("item", nil) {
				return
			}
		}
	}
	w := streamWriterFunc(func(p []byte) (int, error) { return len(p) - 1, nil })
	require.ErrorIs(t, c.StreamList(w, nil, nil, items), io.ErrShortWrite)
	assert.Equal(t, 1, yielded)
}

func TestStreamListJSONRejectsInvalidEnvelopesBeforeWriting(t *testing.T) {
	for _, options := range []StreamListOptions{
		{JSONFields: map[string]any{"metadata": true}},
		{EmptyList: EmptyListOmit},
		{JSONField: "items", EmptyList: EmptyListMode(100)},
		{JSONField: "items", JSONFields: map[string]any{"items": "duplicate"}},
		{JSONField: "items", JSONFields: map[string]any{"metadata": make(chan int)}},
		{JSONField: "items", AdditionalLists: []StreamListField{{Name: "items", Items: seqOf()}}},
	} {
		c := New(&cobra.Command{Use: "test"}, nil, WithPrintJSON())
		var out bytes.Buffer
		require.Error(t, c.StreamListWithOptions(&out, nil, nil, seqOf(), options))
		assert.Empty(t, out.String())
	}
}
