package rules

import (
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"

	"golang.org/x/sys/unix"
)

// WriteReleaseAWAL writes a new, Release-A-readable PGW-U journal from a stopped
// worker's journal. The original remains read-only and locked throughout conversion.
// The old format has one policer per bearer (TS 23.401 section 4.7.3).
func WriteReleaseAWAL(source, destination string, limit int64) (int, error) {
	if !filepath.IsAbs(source) || !filepath.IsAbs(destination) || limit <= 0 {
		return 0, errors.New("supply absolute WAL paths and a positive byte limit")
	}
	fd, err := unix.Open(source, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 0, err
	}
	input := os.NewFile(uintptr(fd), source)
	defer input.Close()
	var stat unix.Stat_t
	if err := unix.Fstat(fd, &stat); err != nil {
		return 0, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Mode&0o077 != 0 || stat.Uid != uint32(os.Geteuid()) {
		return 0, errors.New("input must be a private regular WAL owned by the running uid")
	}
	if err := unix.Flock(fd, unix.LOCK_SH|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return 0, ErrWALLocked
		}
		return 0, err
	}
	if err := currentWALFile(input, source); err != nil {
		return 0, err
	}
	if stat.Size < walHeaderBytes {
		return 0, fmt.Errorf("%w: missing WAL header", ErrWALCorrupt)
	}
	reader := &WAL{file: input, maxBytes: limit}
	expected, err := reader.replay(stat.Size)
	if err != nil {
		return 0, fmt.Errorf("source replay: %w", err)
	}
	for i, current := range expected {
		if current.Local.IP.Is6() {
			return 0, errors.New("drain live IPv6 GTP-U sessions before rollback")
		}
		if current.ControlPeer.Addr().Is6() {
			return 0, errors.New("drain live IPv6 PFCP sessions before rollback")
		}
		if current.HasTransportMarking() {
			return 0, errors.New("drain live transport-marked PDNs before rollback")
		}
		if current.HasQuota() {
			return 0, errors.New("drain live online-charged (Gy quota) PDNs before rollback")
		}
		for _, bearer := range current.DedicatedBearers {
			if bearer.APNAMBRMember {
				return 0, errors.New("a live PDN still shares APN-AMBR with a dedicated bearer; drain the shared non-GBR bearers before rollback")
			}
		}
		expected[i] = releaseASession(current)
	}
	dir := filepath.Dir(destination)
	tmp, err := os.CreateTemp(dir, ".pgwu-rollback-*")
	if err != nil {
		return 0, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err := writeFull(tmp, []byte(walMagic)); err != nil {
		return 0, err
	}
	skipped, err := writeReleaseARecords(input, tmp, stat.Size)
	if err != nil {
		return 0, err
	}
	if err := tmp.Sync(); err != nil {
		return 0, err
	}
	info, err := tmp.Stat()
	if err != nil {
		return 0, err
	}
	check := &WAL{file: tmp, maxBytes: limit}
	actual, err := check.replay(info.Size())
	if err != nil {
		return 0, fmt.Errorf("converted WAL replay: %w", err)
	}
	if !reflect.DeepEqual(expected, actual) || check.stats.Records+skipped != reader.stats.Records || check.stats.RecoveredTail {
		return 0, errors.New("converted WAL failed session and record comparison")
	}
	if err := NewStoreWithLimit(max(1, len(actual))).Restore(actual); err != nil {
		return 0, fmt.Errorf("restore converted rules: %w", err)
	}
	parent, err := os.Open(dir)
	if err != nil {
		return 0, err
	}
	defer parent.Close()
	// link publishes a complete validated file without replacing an existing name.
	if err := os.Link(tmp.Name(), destination); err != nil {
		return 0, err
	}
	if err := parent.Sync(); err != nil {
		return 0, fmt.Errorf("WAL published, synchronising destination directory: %w", err)
	}
	return len(actual), nil
}

func releaseASession(s Session) Session {
	// Only drained history reaches here with quota URRs; the live check
	// refuses any active online-charged session.
	if s.HasQuota() {
		s.QuotaURRs, s.QuotaURRID = nil, 0
		s.DedicatedBearers = append([]Bearer(nil), s.DedicatedBearers...)
		for i := range s.DedicatedBearers {
			s.DedicatedBearers[i].QuotaURRID = 0
		}
	}
	if s.APNAMBR.QERID == 0 && !s.HasTransportMarking() {
		return s
	}
	s.MaxUplinkBitsPerSecond = releaseARate(s.MaxUplinkBitsPerSecond, s.APNAMBR.UplinkBPS)
	s.MaxDownlinkBitsPerSecond = releaseARate(s.MaxDownlinkBitsPerSecond, s.APNAMBR.DownlinkBPS)
	s.APNAMBR = AggregateRate{}
	s.DownlinkMark = 0
	s.DedicatedBearers = append([]Bearer(nil), s.DedicatedBearers...)
	for i := range s.DedicatedBearers {
		s.DedicatedBearers[i].APNAMBRMember = false
		s.DedicatedBearers[i].DownlinkMark = 0
	}
	return s
}

func releaseARate(bearer, aggregate uint64) uint64 {
	if bearer == 0 || (aggregate != 0 && aggregate < bearer) {
		return aggregate
	}
	return bearer
}

// Retain every representable revision and delete. The validated input can
// also contain fully drained IPv6 S5-U lifetimes with no Release A encoding.
func writeReleaseARecords(input, output *os.File, size int64) (uint64, error) {
	var skipped uint64
	records := io.NewSectionReader(input, walHeaderBytes, size-walHeaderBytes)
	for {
		var header [walRecordHeaderBytes]byte
		if _, err := io.ReadFull(records, header[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return skipped, nil
			}
			return 0, err
		}
		length := binary.BigEndian.Uint32(header[:4])
		if length < walPayloadBytesV1 || length > walMaxPayloadBytes {
			return 0, ErrWALCorrupt
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(records, payload); err != nil {
			return 0, err
		}
		if crc32.Checksum(payload, walCRC) != binary.BigEndian.Uint32(header[4:]) {
			return 0, ErrWALCorrupt
		}
		if payload[1] > walFormatVersionV4 {
			operation, state, err := decodeWALPayload(payload)
			if err != nil {
				return 0, err
			}
			// The source has already been replayed and every live IPv6 outer
			// lifetime refused. Its history has no equivalent IPv4 tunnel.
			if state.Local.IP.Is6() {
				skipped++
				continue
			}
			// A drained IPv6-owned lifetime can be replayed by Release A
			// without a control peer. The preflight above excludes live ones.
			if state.ControlPeer.Addr().Is6() {
				state.ControlPeer = netip.AddrPort{}
			}
			payload, err = encodeWALPayload(operation, releaseASession(state))
			if err != nil {
				return 0, err
			}
			if payload[1] > walFormatVersionV4 {
				return 0, errors.New("journal entry cannot be represented by Release A")
			}
			binary.BigEndian.PutUint32(header[:4], uint32(len(payload)))
			binary.BigEndian.PutUint32(header[4:], crc32.Checksum(payload, walCRC))
		}
		if err := writeFull(output, header[:]); err != nil {
			return 0, err
		}
		if err := writeFull(output, payload); err != nil {
			return 0, err
		}
	}
}
