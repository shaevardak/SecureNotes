// Package ratelimit: window ішіндегі оқиға санын шектейді (brute-force-тан қорғау).
package ratelimit

import (
	"sync"
	"time"
)

type Limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	events map[string][]time.Time
	Now    func() time.Time
}

func New(max int, window time.Duration) *Limiter {
	return &Limiter{max: max, window: window, events: map[string][]time.Time{}, Now: time.Now}
}

func (l *Limiter) prune(key string, now time.Time) []time.Time {
	list := l.events[key]
	cut := 0
	for cut < len(list) && now.Sub(list[cut]) >= l.window {
		cut++
	}
	list = list[cut:]
	if len(list) == 0 {
		delete(l.events, key)
	} else {
		l.events[key] = list
	}
	return list
}

// Allow оқиғаны жазады; шектен асса false қайтарады.
func (l *Limiter) Allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	list := l.prune(key, now)
	if len(list) >= l.max {
		return false
	}
	l.events[key] = append(list, now)
	return true
}

// Blocked оқиғаны жазбай, шектен асқанын тексереді.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.prune(key, l.Now())) >= l.max
}

// Record оқиғаны (мысалы, сәтсіз кіруді) жазады.
func (l *Limiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.Now()
	list := l.prune(key, now)
	l.events[key] = append(list, now)
}

func (l *Limiter) Reset(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.events, key)
}
