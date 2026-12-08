package matrix

import (
	"encoding/json"
	"errors"
	"os"
)

// ClientFile is everything a client may know at runtime: the first relay's
// address, the exit relay's temporary public key, and the client's own
// temporary keypair for replies. It has no per-hop keys, no middle/exit
// addresses, and no relay identities.
type ClientFile struct {
	Entry      string `json:"entry"`
	ExitPub    []byte `json:"exit_pub"`
	ClientPriv []byte `json:"client_priv"`
	TUNIP      string `json:"tun_ip,omitempty"`
	TUNName    string `json:"tun_name,omitempty"`
	MTU        int    `json:"mtu,omitempty"`
}

// RelayFile is one relay's local view. Position is a routing position in one
// row (0 = first, 1 = second, 2 = third/exit), not a network identity. The
// first and second relays carry no key material for the payload; only the
// third-position relay carries its temporary private key so it can open the
// payload the client encrypted to it.
type RelayFile struct {
	Position int    `json:"position"`
	Listen   string `json:"listen"`
	Next     string `json:"next,omitempty"`
	Prev     string `json:"prev,omitempty"`
	ExitPriv []byte `json:"exit_priv,omitempty"`
	TUNIP    string `json:"tun_ip,omitempty"`
	TUNName  string `json:"tun_name,omitempty"`
	MTU      int    `json:"mtu,omitempty"`
}

// IsExit reports whether this relay owns the last position (and therefore the
// exit TUN). Position is the only local role information.
func (r RelayFile) IsExit() bool { return r.Position == 2 }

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
	if c.Entry == "" || len(c.ExitPub) != 32 || len(c.ClientPriv) != 32 {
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
	if r.Listen == "" || r.Position < 0 || r.Position > 2 {
		return r, errors.New("matrix: bad relay file")
	}
	if r.IsExit() && len(r.ExitPriv) != 32 {
		return r, errors.New("matrix: exit relay lacks private key")
	}
	if !r.IsExit() && len(r.ExitPriv) != 0 {
		return r, errors.New("matrix: non-exit relay carries a payload key")
	}
	return r, nil
}
