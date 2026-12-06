package pfcp

import "fmt"

// maxErrorIndicationRemotes bounds the Remote F-TEIDs accepted in one Error
// Indication Report. A user plane reports the tunnels of one PFCP session.
const maxErrorIndicationRemotes = 64

// NewErrorIndicationReportIE encodes the Error Indication Report grouped IE
// of a PFCP Session Report Request (TS 29.244 table 7.5.8.4-1). Each Remote
// F-TEID is the TEID Data I and GTP-U Peer Address of a received GTP-U Error
// Indication, i.e. a tunnel the remote peer no longer knows.
func NewErrorIndicationReportIE(remotes ...FTEID) (IE, error) {
	if len(remotes) == 0 || len(remotes) > maxErrorIndicationRemotes {
		return IE{}, fmt.Errorf("%w: Error Indication Report needs 1..%d remote F-TEIDs", ErrMalformedIE, maxErrorIndicationRemotes)
	}
	children := make([]IE, 0, len(remotes))
	for _, remote := range remotes {
		child, err := NewFTEIDIE(remote)
		if err != nil {
			return IE{}, err
		}
		children = append(children, child)
	}
	return NewGroupedIE(IEErrorIndicationReport, children...)
}

// ErrorIndicationReport decodes the Remote F-TEIDs of an Error Indication
// Report. At least one is mandatory; other child IEs are ignored.
func (ie IE) ErrorIndicationReport() ([]FTEID, error) {
	if ie.Type != IEErrorIndicationReport {
		return nil, fmt.Errorf("%w: IE type %d is not an Error Indication Report", ErrMalformedIE, ie.Type)
	}
	children, err := ie.Children()
	if err != nil {
		return nil, err
	}
	encoded := FindAllIEs(children, IEFTEID)
	if len(encoded) == 0 {
		return nil, fmt.Errorf("%w: Error Indication Report has no Remote F-TEID", ErrMissingIE)
	}
	if len(encoded) > maxErrorIndicationRemotes {
		return nil, fmt.Errorf("%w: Error Indication Report has %d remote F-TEIDs", ErrMalformedIE, len(encoded))
	}
	remotes := make([]FTEID, 0, len(encoded))
	for _, child := range encoded {
		remote, err := child.FTEID()
		if err != nil {
			return nil, err
		}
		remotes = append(remotes, remote)
	}
	return remotes, nil
}
