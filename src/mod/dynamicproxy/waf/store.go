package waf

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Store retains at most 10,000 rule events for 30 days. Writes are batched;
// the bounded queue may drop events rather than delay proxy requests.
type Store struct {
	db      *bolt.DB
	queue   chan Event
	done    chan struct{}
	dropped atomic.Uint64
	errors  atomic.Uint64
	mu      sync.RWMutex
	closed  bool
}

var eventBucket = []byte("events")
var localStore atomic.Pointer[Store]

func SetStore(s *Store)  { localStore.Store(s) }
func LocalStore() *Store { return localStore.Load() }

const retentionCount = 10000
const retentionAge = 30 * 24 * time.Hour

func OpenStore(path string) (*Store, error) {
	db, err := bolt.Open(path, 0600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		db.Close()
		return nil, err
	}
	if err = db.Update(func(tx *bolt.Tx) error { _, err := tx.CreateBucketIfNotExists(eventBucket); return err }); err != nil {
		db.Close()
		return nil, err
	}
	s := &Store{db: db, queue: make(chan Event, 2048), done: make(chan struct{})}
	go s.worker()
	return s, nil
}

func (s *Store) Add(e Event) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return
	}
	select {
	case s.queue <- e:
	default:
		s.dropped.Add(1)
	}
}

func (s *Store) worker() {
	defer close(s.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	batch := make([]Event, 0, 256)
	flush := func() {
		if len(batch) > 0 {
			if err := s.write(batch, time.Now()); err != nil {
				s.errors.Add(1)
				s.dropped.Add(uint64(len(batch)))
			}
			batch = batch[:0]
		}
	}
	for {
		select {
		case e, ok := <-s.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, e)
			if len(batch) == cap(batch) {
				flush()
			}
		case <-ticker.C:
			flush()
			// Expired entries are removed during writes and on reads, so idle
			// instances need not write to disk every second.
		}
	}
}

func (s *Store) write(events []Event, now time.Time) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(eventBucket)
		count := b.Stats().KeyN
		for _, e := range events {
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			seq, err := b.NextSequence()
			if err != nil {
				return err
			}
			var key [8]byte
			binary.BigEndian.PutUint64(key[:], seq)
			if err = b.Put(key[:], data); err != nil {
				return err
			}
			count++
		}
		c := b.Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var e Event
			if err := json.Unmarshal(v, &e); err != nil {
				return err
			}
			if count > retentionCount || e.Time.Before(now.Add(-retentionAge)) {
				if err := c.Delete(); err != nil {
					return err
				}
				count--
			} else {
				break
			}
		}
		return nil
	})
}

// Snapshot filters expired entries even if the instance has been idle.
func (s *Store) Snapshot(now time.Time) ([]Event, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return nil, fmt.Errorf("WAF event database is closed")
	}
	var events []Event
	err := s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(eventBucket).ForEach(func(_, v []byte) error {
			var e Event
			if err := json.Unmarshal(v, &e); err != nil {
				return fmt.Errorf("invalid WAF event: %w", err)
			}
			if !e.Time.Before(now.Add(-retentionAge)) {
				events = append(events, e)
			}
			return nil
		})
	})
	return events, err
}

func (s *Store) Dropped() uint64 { return s.dropped.Load() }
func (s *Store) Errors() uint64  { return s.errors.Load() }

// Close must be called after request handlers have stopped adding events.
func (s *Store) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.queue)
	s.mu.Unlock()
	<-s.done
	return s.db.Close()
}
