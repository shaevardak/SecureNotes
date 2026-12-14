// Package store: жад ішіндегі қойма (оқу жобасы үшін). Нақты жобада PostgreSQL/SQLite-пен ауыстырылады.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"
)

var (
	ErrEmailTaken = errors.New("email already registered")
	ErrNotFound   = errors.New("not found")
)

type User struct {
	ID           string
	Email        string
	PasswordHash string
}

// Note: Blob ішінде тақырып пен мәтін шифрланған күйде сақталады.
type Note struct {
	ID        string
	OwnerID   string
	Blob      string
	CreatedAt time.Time
}

type Store struct {
	mu      sync.RWMutex
	users   map[string]*User // id -> user
	byEmail map[string]string
	notes   map[string]*Note
}

func New() *Store {
	return &Store{
		users:   map[string]*User{},
		byEmail: map[string]string{},
		notes:   map[string]*Note{},
	}
}

func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Store) CreateUser(email, hash string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byEmail[email]; ok {
		return nil, ErrEmailTaken
	}
	u := &User{ID: NewID(), Email: email, PasswordHash: hash}
	s.users[u.ID] = u
	s.byEmail[email] = u.ID
	return u, nil
}

func (s *Store) UserByEmail(email string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.byEmail[email]
	if !ok {
		return nil, ErrNotFound
	}
	u := *s.users[id]
	return &u, nil
}

func (s *Store) UserByID(id string) (*User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	u, ok := s.users[id]
	if !ok {
		return nil, ErrNotFound
	}
	c := *u
	return &c, nil
}

func (s *Store) AddNote(n *Note) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := *n
	s.notes[n.ID] = &c
}

// NoteByOwner: жазба басқа пайдаланушыға тиесілі болса да ErrNotFound қайтарады.
func (s *Store) NoteByOwner(ownerID, id string) (*Note, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, ok := s.notes[id]
	if !ok || n.OwnerID != ownerID {
		return nil, ErrNotFound
	}
	c := *n
	return &c, nil
}

func (s *Store) NotesByOwner(ownerID string) []*Note {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []*Note
	for _, n := range s.notes {
		if n.OwnerID == ownerID {
			c := *n
			out = append(out, &c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

func (s *Store) DeleteNote(ownerID, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	n, ok := s.notes[id]
	if !ok || n.OwnerID != ownerID {
		return ErrNotFound
	}
	delete(s.notes, id)
	return nil
}
