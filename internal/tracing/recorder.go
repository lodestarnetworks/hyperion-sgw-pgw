// Package tracing records subscriber and equipment trace sessions (TS 32.422)
// that the MME activates on this gateway. Records describe the GTP-C messages
// of the traced UE: time, interface, direction, message type, sequence, TEID
// and cause. They never contain an IMSI, MSISDN, IMEI or UE address, so a
// trace file can be handled like any other operational log. Each trace
// session writes one JSON-lines file named by its trace reference.
package tracing

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lodestarnetworks/hyperion-sgw-pgw/pkg/gtpv2"
)

// Record is one traced GTP-C message.
type Record struct {
	Time      time.Time `json:"time"`
	Node      string    `json:"node"`
	Interface string    `json:"interface"`
	Direction string    `json:"direction"` // "received" or "sent"
	Type      uint8     `json:"messageType"`
	Sequence  uint32    `json:"sequence"`
	TEID      uint32    `json:"teid"`
	Cause     uint8     `json:"cause,omitempty"`
}

// Recorder appends records to one file per trace reference in a private
// directory.
type Recorder struct {
	dir  string
	node string

	mu    sync.Mutex
	files map[[6]byte]*os.File

	records atomic.Uint64
	errors  atomic.Uint64
}

// NewRecorder opens dir, creating it with owner-only permissions.
func NewRecorder(dir, node string) (*Recorder, error) {
	if dir == "" || node == "" {
		return nil, errors.New("tracing: directory and node name are required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("tracing: %w", err)
	}
	return &Recorder{dir: dir, node: node, files: make(map[[6]byte]*os.File)}, nil
}

// Message records m for the trace session reference.
func (r *Recorder) Message(reference [6]byte, iface, direction string, m gtpv2.Message) {
	if r == nil {
		return
	}
	record := Record{Time: time.Now().UTC(), Node: r.node, Interface: iface, Direction: direction,
		Type: m.Header.MessageType, Sequence: m.Header.SequenceNumber, TEID: m.Header.TEID}
	if ie, ok := m.Find(gtpv2.IECause, 0); ok {
		if cause, err := ie.Cause(); err == nil {
			record.Cause = cause.Value
		}
	}
	line, err := json.Marshal(record)
	if err != nil {
		r.errors.Add(1)
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	f := r.files[reference]
	if f == nil {
		name := filepath.Join(r.dir, gtpv2.TraceReferenceString(reference)+"-"+r.node+".jsonl")
		f, err = os.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			r.errors.Add(1)
			return
		}
		r.files[reference] = f
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		r.errors.Add(1)
		return
	}
	r.records.Add(1)
}

// End closes the file of a finished trace session.
func (r *Recorder) End(reference [6]byte) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if f := r.files[reference]; f != nil {
		_ = f.Close()
		delete(r.files, reference)
	}
}

// Close closes every open trace file.
func (r *Recorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var err error
	for reference, f := range r.files {
		err = errors.Join(err, f.Close())
		delete(r.files, reference)
	}
	return err
}

// Counters reports records written and records lost to errors.
func (r *Recorder) Counters() (records, failures uint64) {
	if r == nil {
		return 0, 0
	}
	return r.records.Load(), r.errors.Load()
}

// Sessions holds active trace sessions by a gateway-chosen key: the UE's S11
// TEID on the SGW-C, the PDN connection on the PGW-C.
type Sessions[K comparable] struct {
	mu   sync.Mutex
	jobs map[K]gtpv2.TraceInformation
}

func (s *Sessions[K]) Start(key K, job gtpv2.TraceInformation) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jobs == nil {
		s.jobs = make(map[K]gtpv2.TraceInformation)
	}
	s.jobs[key] = job
}

// Stop ends the session for key when reference matches, or any session when
// reference is nil, and returns what was stopped.
func (s *Sessions[K]) Stop(key K, reference *[6]byte) (gtpv2.TraceInformation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[key]
	if !ok || reference != nil && job.Reference != *reference {
		return gtpv2.TraceInformation{}, false
	}
	delete(s.jobs, key)
	return job, true
}

func (s *Sessions[K]) Get(key K) (gtpv2.TraceInformation, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job, ok := s.jobs[key]
	return job, ok
}

func (s *Sessions[K]) Count() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return uint64(len(s.jobs))
}
