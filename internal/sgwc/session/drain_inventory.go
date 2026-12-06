package session

import (
	"errors"
	"net/netip"
	"sort"
)

// DrainRow names one PDN, including the two ends of its S11 tunnel. All PDNs
// sharing a tunnel must have a distinct linked default bearer.
type DrainRow struct {
	ID        uint64 `json:"id"`
	Owner     string `json:"subscriber_key"`
	APN       string `json:"apn"`
	SGWTEID   uint32 `json:"sgw_teid"`
	MMETEID   uint32 `json:"mme_teid"`
	LinkedEBI uint8  `json:"linked_ebi"`
}

func (s *Store) DrainInventory(sgw, mme netip.Addr) ([]DrainRow, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.checkMutable(); err != nil {
		return nil, err
	}
	rows := make([]DrainRow, 0, len(s.byID))
	for _, v := range s.byID {
		if v.S11Control.IP != sgw || v.MMEControl.IP != mme || v.MMEControl.TEID == 0 {
			return nil, errors.New("session has an unexpected S11 owner")
		}
		var ebi uint8
		for _, b := range v.Bearers {
			if b.Default {
				if ebi != 0 || b.EBI < 5 || b.EBI > 15 {
					return nil, errors.New("invalid default bearer")
				}
				ebi = b.EBI
			}
		}
		if ebi == 0 {
			return nil, errors.New("session has no linked default bearer")
		}
		rows = append(rows, DrainRow{ID: v.ID, Owner: v.SubscriberKey, APN: v.APN, SGWTEID: v.S11Control.TEID, MMETEID: v.MMEControl.TEID, LinkedEBI: ebi})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
	return rows, nil
}
