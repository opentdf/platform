package tui

import (
	"context"
	"sync"

	"github.com/opentdf/platform/otdfctl/tui/console"
)

// sessionPool owns connections even if Bubble Tea stops before delivering a
// connect result. Retired connections close only after their last request ends.
type sessionPool struct {
	mu           sync.Mutex
	generation   uint64
	stopped      bool
	sessions     map[*sessionLease]struct{}
	closeSession func(*console.Session)
}

type sessionLease struct {
	session *console.Session
	pool    *sessionPool
	refs    int
	retired bool
}

func newSessionPool(closeSession func(*console.Session)) *sessionPool {
	return &sessionPool{sessions: make(map[*sessionLease]struct{}), closeSession: closeSession}
}

func (p *sessionPool) advance(stop bool) uint64 {
	p.mu.Lock()
	p.generation++
	p.stopped = stop
	var closeList []*console.Session
	for l := range p.sessions {
		l.retired = true
		if l.refs == 0 {
			delete(p.sessions, l)
			closeList = append(closeList, l.session)
		}
	}
	gen := p.generation
	p.mu.Unlock()
	for _, s := range closeList {
		p.closeSession(s)
	}
	return gen
}

func (p *sessionPool) register(ctx context.Context, gen uint64, s *console.Session) *sessionLease {
	if s == nil {
		return nil
	}
	p.mu.Lock()
	if p.stopped || p.generation != gen || ctx.Err() != nil {
		p.mu.Unlock()
		p.closeSession(s)
		return nil
	}
	l := &sessionLease{session: s, pool: p}
	p.sessions[l] = struct{}{}
	p.mu.Unlock()
	return l
}

func (l *sessionLease) acquire() bool {
	l.pool.mu.Lock()
	defer l.pool.mu.Unlock()
	if l.retired {
		return false
	}
	l.refs++
	return true
}

func (l *sessionLease) release() {
	p := l.pool
	p.mu.Lock()
	l.refs--
	closeNow := l.retired && l.refs == 0
	if closeNow {
		delete(p.sessions, l)
	}
	p.mu.Unlock()
	if closeNow {
		p.closeSession(l.session)
	}
}
