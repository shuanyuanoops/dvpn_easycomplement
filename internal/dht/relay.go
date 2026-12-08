package dht

import (
	"encoding/json"
	"errors"
)

// RelayRecord is the public directory record for one relay. It does not contain
// client assignments or temporary circuit keys.
type RelayRecord struct {
	ID   string `json:"id"`
	Role string `json:"role"`
	Addr string `json:"addr"`
	Pub  string `json:"pub,omitempty"`
	AS   string `json:"as,omitempty"`
}

func relayKey(id string) string { return "relay:" + id }

func PutRelay(n *Node, rec RelayRecord, k int) error {
	if n == nil || rec.ID == "" || rec.Addr == "" {
		return errors.New("dht: bad relay record")
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	n.Put(relayKey(rec.ID), b, k)
	return nil
}

func GetRelay(n *Node, id string, k int) (RelayRecord, error) {
	var rec RelayRecord
	if n == nil || id == "" {
		return rec, errors.New("dht: bad lookup")
	}
	b, err := n.Get(relayKey(id), k)
	if err != nil {
		return rec, err
	}
	if err := json.Unmarshal(b, &rec); err != nil {
		return rec, err
	}
	return rec, nil
}
