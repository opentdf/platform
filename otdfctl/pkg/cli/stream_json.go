package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
)

// EmptyListMode controls how an empty streamed list is represented in JSON.
type EmptyListMode uint8

const (
	// EmptyListArray writes an empty JSON array.
	EmptyListArray EmptyListMode = iota
	// EmptyListNull writes JSON null, preserving a nil slice's representation.
	EmptyListNull
	// EmptyListOmit omits the list field from its JSON envelope.
	EmptyListOmit
)

// StreamListOptions describes a list's JSON envelope. The zero value writes a
// bare array. JSONFields contains the other envelope fields and is encoded
// before consuming items. JSONField must be set when JSONFields is nonempty or
// EmptyList is EmptyListOmit. AdditionalLists are streamed after the primary
// list. All list field names must be unique and absent from JSONFields.
type StreamListOptions struct {
	JSONField       string
	JSONFields      map[string]any
	EmptyList       EmptyListMode
	AdditionalLists []StreamListField
}

// StreamListField describes another list in a JSON response envelope.
type StreamListField struct {
	Name      string
	Items     iter.Seq2[any, error]
	EmptyList EmptyListMode
}

// StreamListWithOptions renders a list using its existing JSON envelope and
// empty-list representation. It buffers envelope metadata and one encoded item
// at a time in JSON mode. Styled mode ignores options and buffers all rows.
func (c *Cli) StreamListWithOptions(w io.Writer, headers []string, row func(any) []string, items iter.Seq2[any, error], options StreamListOptions) error {
	if c.IsJSONOutput() {
		return streamJSONList(w, items, options)
	}
	return renderStyledTable(w, headers, row, items)
}

func streamJSONList(w io.Writer, items iter.Seq2[any, error], options StreamListOptions) error {
	lists := append([]StreamListField{{Name: options.JSONField, Items: items, EmptyList: options.EmptyList}}, options.AdditionalLists...)
	envelope, err := validateJSONListOptions(options, lists)
	if err != nil {
		return err
	}
	hasFields := len(options.JSONFields) > 0
	if envelope {
		if err := writeJSONListMetadata(w, options.JSONFields); err != nil {
			return err
		}
	}
	for _, list := range lists {
		stream, err := newJSONListWriter(w, list, envelope, hasFields)
		if err != nil {
			return errors.Join(err, finishJSONListObject(w, envelope, hasFields))
		}
		closed, err := streamJSONItems(list.Items, stream)
		if !closed {
			return err
		}
		hasFields = hasFields || stream.started || list.EmptyList != EmptyListOmit
		if err != nil {
			return errors.Join(err, finishJSONListObject(w, envelope, hasFields))
		}
	}
	return finishJSONListObject(w, envelope, hasFields)
}

func streamJSONItems(items iter.Seq2[any, error], stream *jsonListWriter) (bool, error) {
	for item, err := range items {
		if err != nil {
			closeErr := stream.finish()
			return closeErr == nil, errors.Join(err, closeErr)
		}
		b, err := marshalStreamItem(item, stream.indent)
		if err != nil {
			closeErr := stream.finish()
			return closeErr == nil, errors.Join(err, closeErr)
		}
		if err := stream.write(b); err != nil {
			return false, err
		}
	}
	err := stream.finish()
	return err == nil, err
}

func validateJSONListOptions(options StreamListOptions, lists []StreamListField) (bool, error) {
	envelope := options.JSONField != ""
	if !envelope && (len(options.JSONFields) > 0 || len(lists) > 1) {
		return false, errors.New("JSON envelope fields require a list field name")
	}
	names := make(map[string]bool, len(options.JSONFields)+len(lists))
	for name := range options.JSONFields {
		names[name] = true
	}
	for _, list := range lists {
		if list.EmptyList > EmptyListOmit || (!envelope && list.EmptyList == EmptyListOmit) {
			return false, errors.New("invalid JSON empty-list mode")
		}
		if list.Items == nil {
			return false, errors.New("JSON list iterator is nil")
		}
		if envelope && (list.Name == "" || names[list.Name]) {
			return false, fmt.Errorf("JSON list field %q is empty or duplicated", list.Name)
		}
		names[list.Name] = true
	}
	return envelope, nil
}

func writeJSONListMetadata(w io.Writer, fields map[string]any) error {
	if fields == nil {
		fields = map[string]any{}
	}
	metadata, err := marshalStreamItem(fields, "")
	if err != nil {
		return err
	}
	prefix := bytes.TrimRight(bytes.TrimSuffix(metadata, []byte("}")), "\n")
	return writeStreamString(w, string(prefix))
}

func finishJSONListObject(w io.Writer, envelope, hasFields bool) error {
	if envelope {
		if hasFields {
			return writeStreamString(w, "\n}\n")
		}
		return writeStreamString(w, "}\n")
	}
	return writeStreamString(w, "\n")
}

type jsonListWriter struct {
	w           io.Writer
	fieldPrefix string
	indent      string
	empty       EmptyListMode
	envelope    bool
	started     bool
}

func newJSONListWriter(w io.Writer, list StreamListField, envelope, hasFields bool) (*jsonListWriter, error) {
	stream := &jsonListWriter{
		w:        w,
		indent:   "  ",
		empty:    list.EmptyList,
		envelope: envelope,
	}
	if !envelope {
		return stream, nil
	}
	name, err := marshalStreamItem(list.Name, "")
	if err != nil {
		return nil, err
	}
	stream.fieldPrefix = "\n  " + string(name) + ": "
	if hasFields {
		stream.fieldPrefix = "," + stream.fieldPrefix
	}
	stream.indent = "    "
	return stream, nil
}

func (s *jsonListWriter) write(b []byte) error {
	sep := ",\n" + s.indent
	if !s.started {
		sep = s.fieldPrefix + "[\n" + s.indent
	}
	if err := writeStreamString(s.w, sep); err != nil {
		return err
	}
	n, err := s.w.Write(b)
	if err != nil {
		return err
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	s.started = true
	return nil
}

func (s *jsonListWriter) finish() error {
	if s.started {
		tail := "\n]"
		if s.envelope {
			tail = "\n  ]"
		}
		return writeStreamString(s.w, tail)
	}
	if s.empty == EmptyListOmit {
		return nil
	}
	empty := "[]"
	if s.empty == EmptyListNull {
		empty = "null"
	}
	return writeStreamString(s.w, s.fieldPrefix+empty)
}

func writeStreamString(w io.Writer, s string) error {
	n, err := io.WriteString(w, s)
	if err == nil && n != len(s) {
		err = io.ErrShortWrite
	}
	return err
}

func marshalStreamItem(item any, indent string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent(indent, "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(item); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
