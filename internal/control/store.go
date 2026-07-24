package control

import (
	"sync"

	"github.com/benjaminfkile/wisp-agent/internal/config"
)

// Store holds the mutable, persisted agent configuration behind a mutex so the
// control server can read and update it concurrently with the connection
// lifecycle. Every mutation is written through to disk (via the injected save
// function) before it is committed in memory, so the in-memory view and the
// persisted file never diverge.
type Store struct {
	mu   sync.Mutex
	fc   config.FileConfig
	save func(config.FileConfig) error
}

// NewStore builds a Store seeded with fc. save persists a FileConfig (typically
// config.Save); when nil it defaults to config.Save. Tests inject their own save
// to capture writes without touching the real filesystem.
func NewStore(fc config.FileConfig, save func(config.FileConfig) error) *Store {
	if save == nil {
		save = config.Save
	}
	return &Store{fc: fc, save: save}
}

// Snapshot returns a copy of the current configuration. FileConfig is a flat
// value type, so the returned struct is safe to read without further locking.
func (s *Store) Snapshot() config.FileConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.fc
}

// Update applies mutate to a copy of the current configuration, persists the
// result, and commits it in memory only when the save succeeds. If the save
// fails the in-memory config is left unchanged and the error is returned.
func (s *Store) Update(mutate func(*config.FileConfig)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.fc
	mutate(&next)
	if err := s.save(next); err != nil {
		return err
	}
	s.fc = next
	return nil
}
