// Package console defines the session and navigation data shared by the terminal views.
package console

import (
	"context"

	"github.com/opentdf/platform/otdfctl/pkg/handlers"
)

// Nodes are indexed by an opaque unique reference, not by label. Children form a tree; Links can form cycles.
type Node struct {
	Ref, Kind, ID, Label, FQN    string
	Parent, NamespaceID          string
	Children, Links, Details     []string
	KID, KASURI, KeyMode, Status string // status: active or rotated for keys
	Base, DynamicUse             bool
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
