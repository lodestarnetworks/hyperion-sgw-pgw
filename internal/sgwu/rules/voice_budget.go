package rules

import (
	"fmt"
	"net/netip"
)

// SetVoiceBudget enables admission on this SGW-U's shared forwarding path.
// Voice is reserved at its negotiated peak, which also covers policies where
// the requested guaranteed rate is lower. Both directions commit together.
func (s *Store) SetVoiceBudget(uplink, downlink uint64, ims ...netip.Addr) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if uplink == 0 || downlink == 0 || len(s.byUP) != 0 || s.voiceLimit[0] != 0 {
		return fmt.Errorf("%w: voice admission requires an unused store and positive limits", ErrInvalidSession)
	}
	s.imsPeers = map[netip.Addr]struct{}{}
	for _, p := range ims {
		s.imsPeers[p.Unmap()] = struct{}{}
	}
	s.voiceLimit = [2]uint64{uplink, downlink}
	return nil
}

func (s *Store) voiceDemand(session *Session) ([2]uint64, error) {
	var demand [2]uint64
	if session == nil {
		return demand, nil
	}
	for _, q := range session.QERs {
		if q.QCI != 1 && !(q.QCI == 0 && q.localQCI == 1) {
			continue
		}
		for i, rate := range [2]uint64{q.MaxUplinkBitsPerSecond, q.MaxDownlinkBitsPerSecond} {
			if rate == 0 {
				return demand, fmt.Errorf("%w: QCI 1 requires a bounded peak in both directions", ErrInvalidSession)
			}
			if rate > s.voiceLimit[i]-demand[i] {
				return demand, ErrCapacity
			}
			demand[i] += rate
		}
	}
	return demand, nil
}

// Called under the rule store lock after all other fallible validation.
func (s *Store) replaceVoiceReservation(old, next *Session) error {
	if s.voiceLimit[0] == 0 {
		return nil
	}
	before, err := s.voiceDemand(old)
	if err != nil {
		return err
	}
	after, err := s.voiceDemand(next)
	if err != nil {
		return err
	}
	var used [2]uint64
	for i := range used {
		if before[i] > s.voiceUsed[i] {
			return fmt.Errorf("%w: inconsistent voice reservation", ErrConflict)
		}
		used[i] = s.voiceUsed[i] - before[i]
		if after[i] > s.voiceLimit[i]-used[i] {
			return ErrCapacity
		}
		used[i] += after[i]
	}
	s.voiceUsed = used
	return nil
}

func (s *Store) VoiceReservations() (limit, used [2]uint64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.voiceLimit, s.voiceUsed
}

// Use the configured dedicated IMS PGW-U and the standard PFCP GBR IE when
// no vendor QCI is provisioned. This LTE profile serves IMS signalling on
// the non-GBR IMS bearer and conversational media on its GBR bearer.
func (s *Store) classifyIMSBearers(v *Session) {
	if len(s.imsPeers) == 0 {
		return
	}
	for id, q := range v.QERs {
		if q.localQCI != 0 {
			q.localQCI = 0
			v.QERs[id] = q
		}
	}
	for _, p := range v.PDRs {
		if p.SourceInterface != SourceAccess {
			continue
		}
		f := v.FARs[p.FARID]
		if f.DestinationInterface != DestinationCore || f.OuterHeader == nil {
			continue
		}
		if _, ok := s.imsPeers[f.OuterHeader.IP.Unmap()]; !ok {
			continue
		}
		for _, id := range p.QERIDs {
			q := v.QERs[id]
			if q.QCI != 0 {
				continue
			}
			q.localQCI = 5
			if q.GuaranteedUplinkBPS != 0 || q.GuaranteedDownlinkBPS != 0 {
				q.localQCI = 1
			}
			v.QERs[id] = q
		}
	}
}
