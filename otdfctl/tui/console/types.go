// Package console defines the session and navigation data shared by the terminal views.
package console

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/opentdf/platform/otdfctl/pkg/handlers"
)

// Nodes are indexed by an opaque unique reference, not by label. Children form a tree; Links can form cycles.
type Node struct {
	Ref, Kind, ID, Label, FQN    string
	Parent, NamespaceID          string
	Children, Links, Details     []string
	KID, KASURI, KeyMode, Status string // status: active or rotated for keys
	Base, DynamicUse             bool
	SubjectSets                  [][]ConditionGroup // Groups within each set and sets within a condition are ANDed.
}

// ConditionGroup applies Operator to its clauses.
type ConditionGroup struct {
	Operator string
	Clauses  []Clause
}

// Clause keeps values separate, even when they contain commas or brackets.
type Clause struct {
	Selector, Operator string
	Values             []string
	quoted             bool
}

// NewClause copies policy literals into a display-safe snapshot. If any value
// requires escaping, quote the entire list so a literal backslash cannot be
// confused with an escape. Never infer the encoding from the value itself.
func NewClause(selector, operator string, values []string) Clause {
	c := Clause{Selector: selector, Operator: operator, Values: slices.Clone(values)}
	for _, v := range values {
		if strings.IndexFunc(v, func(r rune) bool { return !strconv.IsPrint(r) || r == utf8.RuneError }) >= 0 {
			c.Values = c.QuotedValues()
			c.quoted = true
			break
		}
	}
	return c
}

// QuotedValues returns read-only, terminal-safe literals for display.
func (c Clause) QuotedValues() []string {
	if c.quoted {
		return c.Values
	}
	values := make([]string, len(c.Values))
	for i, v := range c.Values {
		values[i] = strings.ReplaceAll(strconv.Quote(v), "\ufffd", `\ufffd`)
	}
	return values
}

// Snapshot contains display-safe fields only, and is immutable after publication.
type Snapshot struct {
	Nodes    map[string]*Node
	Roots    map[string][]string // keyed by kind, plus audit
	Warnings []string            // incomplete reads; disable writes on incomplete inventory
}

type Session struct {
	Profile, Host string
	Insecure      bool
	Handler       *handlers.Handler
}

type Connector interface {
	Profiles(context.Context) (names []string, preferred string, err error)
	Connect(ctx context.Context, profile string, login bool, clientID string) (*Session, error)
}

// ConnectionError is safe for display. Never construct it from backend error text.
type ConnectionError string

func (e ConnectionError) Error() string { return string(e) }
