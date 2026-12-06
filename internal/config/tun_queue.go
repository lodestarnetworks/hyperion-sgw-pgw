package config

import (
	"errors"

	"gopkg.in/yaml.v3"
)

// TUNQueueLength is the optional packet limit of a Linux TUN transmit queue.
type TUNQueueLength uint16

func (q *TUNQueueLength) UnmarshalYAML(node *yaml.Node) error {
	var packets uint16
	if node.ShortTag() != "!!int" || node.Decode(&packets) != nil {
		return errors.New("config: tun_tx_queue_length must be an integer from 0 to 65535 packets")
	}
	*q = TUNQueueLength(packets)
	return nil
}
