package matrix

import (
	"encoding/json"
	"errors"
	"os"
)

// ClientFile is everything a client may know at runtime: entry address and
// three per-hop keys. It has no middle/exit IDs or addresses.
type ClientFile struct {
	Entry   string    `json:"entry"`
	Keys    [3][]byte `json:"keys"`
	TUNIP   string    `json:"tun_ip,omitempty"`
	TUNName string    `json:"tun_name,omitempty"`
	MTU     int       `json:"mtu,omitempty"`
}

// RelayFile is one relay's local view: its own key and only its adjacent
// addresses. It has no full path.
type RelayFile struct {
	ID      string `json:"id"`
	Role    string `json:"role"`
	Listen  string `json:"listen"`
	Next    string `json:"next,omitempty"`
	Prev    string `json:"prev,omitempty"`
	Key     []byte `json:"key"`
	Exit    bool   `json:"exit"`
	TUNIP   string `json:"tun_ip,omitempty"`
	TUNName string `json:"tun_name,omitempty"`
	MTU     int    `json:"mtu,omitempty"`
}

func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func ReadClient(path string) (ClientFile, error) {
	var c ClientFile
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.Entry == "" || len(c.Keys[0]) != 32 || len(c.Keys[1]) != 32 || len(c.Keys[2]) != 32 {
		return c, errors.New("matrix: bad client file")
	}
	return c, nil
}

func ReadRelay(path string) (RelayFile, error) {
	var r RelayFile
	b, err := os.ReadFile(path)
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, err
	}
	if r.Listen == "" || len(r.Key) != 32 {
		return r, errors.New("matrix: bad relay file")
	}
	return r, nil
}
