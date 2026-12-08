package dhtnet

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net"
	"sort"
	"sync"
	"time"
)

type message struct {
	Op    string   `json:"op"`
	Key   string   `json:"key"`
	Val   []byte   `json:"val,omitempty"`
	TTL   int      `json:"ttl,omitempty"`
	K     int      `json:"k,omitempty"`
	Peers []string `json:"peers,omitempty"`
}

type response struct {
	Found bool     `json:"found"`
	Val   []byte   `json:"val,omitempty"`
	Peers []string `json:"peers,omitempty"`
}

type Node struct {
	ID    [32]byte
	Addr  string
	Peers []string

	conn  *net.UDPConn
	mu    sync.RWMutex
	store map[string][]byte
	done  chan struct{}
}

func New(addr string, peers []string) (*Node, error) {
	u, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", u)
	if err != nil {
		return nil, err
	}
	n := &Node{
		ID:    sha256.Sum256([]byte(addr)),
		Addr:  addr,
		Peers: append([]string(nil), peers...),
		conn:  c,
		store: map[string][]byte{},
		done:  make(chan struct{}),
	}
	go n.serve()
	return n, nil
}

func (n *Node) Close() error {
	close(n.done)
	return n.conn.Close()
}

func (n *Node) serve() {
	buf := make([]byte, 64*1024)
	for {
		nn, remote, err := n.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var m message
		if json.Unmarshal(buf[:nn], &m) != nil {
			continue
		}
		switch m.Op {
		case "join":
			n.mu.Lock()
			peer := remote.String()
			found := false
			for _, p := range n.Peers {
				if p == peer {
					found = true
				}
			}
			if !found {
				n.Peers = append(n.Peers, peer)
			}
			peers := append([]string(nil), n.Peers...)
			n.mu.Unlock()
			peers = append(peers, n.Addr)
			writeResp(n.conn, remote, response{Peers: peers})
		case "put":
			n.mu.Lock()
			n.store[m.Key] = append([]byte(nil), m.Val...)
			n.mu.Unlock()
			writeResp(n.conn, remote, response{Found: true})
			if m.TTL > 0 {
				for _, p := range n.closest(m.Key, m.K) {
					if p == n.Addr {
						continue
					}
					go rpc(p, message{Op: "put", Key: m.Key, Val: m.Val, TTL: m.TTL - 1, K: m.K}, 200*time.Millisecond)
				}
			}
		case "get":
			n.mu.RLock()
			v, ok := n.store[m.Key]
			n.mu.RUnlock()
			if ok {
				writeResp(n.conn, remote, response{Found: true, Val: v})
				continue
			}
			n.mu.RLock()
			peers := append([]string(nil), n.Peers...)
			n.mu.RUnlock()
			for _, p := range peers {
				if p == n.Addr {
					continue
				}
				if r, ok := rpc(p, message{Op: "get", Key: m.Key, K: m.K}, 200*time.Millisecond); ok && r.Found {
					writeResp(n.conn, remote, r)
					break
				}
			}
		}
	}
}

func writeResp(c *net.UDPConn, addr *net.UDPAddr, r response) {
	b, _ := json.Marshal(r)
	c.WriteToUDP(b, addr)
}

func rpc(addr string, m message, timeout time.Duration) (response, bool) {
	u, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return response{}, false
	}
	c, err := net.DialUDP("udp", nil, u)
	if err != nil {
		return response{}, false
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	b, _ := json.Marshal(m)
	if _, err := c.Write(b); err != nil {
		return response{}, false
	}
	buf := make([]byte, 64*1024)
	n, err := c.Read(buf)
	if err != nil {
		return response{}, false
	}
	var r response
	if json.Unmarshal(buf[:n], &r) != nil {
		return response{}, false
	}
	return r, true
}

// Join asks a bootstrap node for its peers and adopts them.
func (n *Node) Join(bootstrap string) error {
	r, ok := rpc(bootstrap, message{Op: "join"}, 500*time.Millisecond)
	if !ok {
		return errors.New("dhtnet: join failed")
	}
	n.mu.Lock()
	n.Peers = append(n.Peers, r.Peers...)
	n.mu.Unlock()
	return nil
}

// PutReliable writes locally and waits for at least one peer to acknowledge.
func (n *Node) PutReliable(key string, val []byte, k int) error {
	n.mu.Lock()
	n.store[key] = append([]byte(nil), val...)
	n.mu.Unlock()
	n.mu.RLock()
	peers := append([]string(nil), n.Peers...)
	n.mu.RUnlock()
	acks := 0
	var last error
	for _, p := range peers {
		if p == n.Addr {
			continue
		}
		if _, ok := rpc(p, message{Op: "put", Key: key, Val: val, TTL: 0, K: k}, 500*time.Millisecond); ok {
			acks++
		} else {
			last = errors.New("dhtnet: peer ack failed")
		}
	}
	if acks == 0 && len(peers) > 0 {
		if last != nil {
			return last
		}
		return errors.New("dhtnet: no peer acknowledged")
	}
	return nil
}

func (n *Node) Put(key string, val []byte, k int) {
	n.mu.Lock()
	n.store[key] = append([]byte(nil), val...)
	n.mu.Unlock()
	for _, p := range n.closest(key, k) {
		if p == n.Addr {
			continue
		}
		go rpc(p, message{Op: "put", Key: key, Val: val, TTL: 1, K: k}, 300*time.Millisecond)
	}
}

func (n *Node) Get(key string, k int) ([]byte, error) {
	n.mu.RLock()
	v, ok := n.store[key]
	n.mu.RUnlock()
	if ok {
		return append([]byte(nil), v...), nil
	}
	n.mu.RLock()
	peers := append([]string(nil), n.Peers...)
	n.mu.RUnlock()
	for _, p := range peers {
		if p == n.Addr {
			continue
		}
		if r, ok := rpc(p, message{Op: "get", Key: key, K: k}, 300*time.Millisecond); ok && r.Found {
			return r.Val, nil
		}
	}
	return nil, errors.New("dhtnet: key not found")
}

func (n *Node) closest(key string, k int) []string {
	target := sha256.Sum256([]byte(key))
	all := append([]string(nil), n.Peers...)
	all = append(all, n.Addr)
	sort.Slice(all, func(i, j int) bool {
		hi := sha256.Sum256([]byte(all[i]))
		hj := sha256.Sum256([]byte(all[j]))
		for b := 0; b < 32; b++ {
			di := hi[b] ^ target[b]
			dj := hj[b] ^ target[b]
			if di != dj {
				return di < dj
			}
		}
		return false
	})
	if k > len(all) {
		k = len(all)
	}
	return all[:k]
}
