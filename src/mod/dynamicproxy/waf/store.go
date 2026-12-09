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
	queue   chan storeItem
	done    chan struct{}
	dropped atomic.Uint64
	errors  atomic.Uint64
	mu      sync.RWMutex
	closed  bool
}

type storeItem struct {
	event         Event
	clear         chan clearResult
	includeLegacy bool
}

type ClearCounts struct {
	Removed int `json:"removed"`
	Unknown int `json:"unknown"`
}
type clearResult struct {
	counts ClearCounts
	err    error
}

var eventBucket = []byte("events")
var localStore atomic.Pointer[Store]

func SetStore(s *Store)  { localStore.Store(s) }
func LocalStore() *Store { return localStore.Load() }

const retentionCount = 10000
const retentionAge = 30 * 24 * time.Hour
const flushInterval = 10 * time.Second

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
	s := &Store{db: db, queue: make(chan storeItem, 2048), done: make(chan struct{})}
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
	case s.queue <- storeItem{event: e}:
	default:
		s.dropped.Add(1)
	}
}

func (s *Store) worker() {
	defer close(s.done)
	ticker := time.NewTicker(flushInterval)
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
		case item, ok := <-s.queue:
			if !ok {
				flush()
				return
			}
			if item.clear != nil {
				flush()
				counts, err := s.deleteDetectionEvents(item.includeLegacy)
				item.clear <- clearResult{counts: counts, err: err}
				continue
			}
			batch = append(batch, item.event)
			if len(batch) == cap(batch) {
				flush()
			}
		case <-ticker.C:
			flush()
			// Idle instances do not write to disk merely to check expiry.
		}
	}
}

// ClearDetectionEvents serializes deletion behind previously queued writes.
// Events recorded after the command may appear normally in the next batch.
func (s *Store) ClearDetectionEvents(includeLegacy bool) (ClearCounts, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return ClearCounts{}, fmt.Errorf("WAF event database is closed")
	}
	result := make(chan clearResult, 1)
	s.queue <- storeItem{clear: result, includeLegacy: includeLegacy}
	r := <-result
	return r.counts, r.err
}

func (s *Store) deleteDetectionEvents(includeLegacy bool) (ClearCounts, error) {
	var counts ClearCounts
	err := s.db.Update(func(tx *bolt.Tx) error {
		c := tx.Bucket(eventBucket).Cursor()
		for k, v := c.First(); k != nil; k, v = c.Next() {
			var event Event
			if err := json.Unmarshal(v, &event); err != nil {
				return err
			}
			if (!includeLegacy && event.Mode == "detection") || (includeLegacy && event.Mode == "" && !event.Blocked) {
				if err := c.Delete(); err != nil {
					return err
				}
				counts.Removed++
			} else if event.Mode == "" && !event.Blocked {
				counts.Unknown++
			}
		}
		return nil
	})
	if err != nil {
		return ClearCounts{}, err
	}
	return counts, nil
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
