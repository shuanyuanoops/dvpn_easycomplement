package dht

import (
	"crypto/sha256"
	"errors"
	"sort"
	"sync"
)

// Node is one DHT participant. It stores only the keys it is responsible for
// (the K closest nodes to the key), not the whole registry.
type Node struct {
	ID    [32]byte
	Addr  string
	Peers []*Node

	mu    sync.RWMutex
	store map[string][]byte
}

func NewNode(addr string) *Node {
	return &Node{ID: sha256.Sum256([]byte(addr)), Addr: addr, store: map[string][]byte{}}
}

func (n *Node) AddPeer(p *Node) {
	if p == nil || p == n {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, q := range n.Peers {
		if q == p {
			return
		}
	}
	n.Peers = append(n.Peers, p)
}

func xorLess(a, b [32]byte, target [32]byte) bool {
	for i := 0; i < 32; i++ {
		da := a[i] ^ target[i]
		db := b[i] ^ target[i]
		if da != db {
			return da < db
		}
	}
	return false
}

func (n *Node) closest(key [32]byte, k int) []*Node {
	n.mu.RLock()
	nodes := append([]*Node(nil), n.Peers...)
	n.mu.RUnlock()
	nodes = append(nodes, n)
	sort.Slice(nodes, func(i, j int) bool { return xorLess(nodes[i].ID, nodes[j].ID, key) })
	if k > len(nodes) {
		k = len(nodes)
	}
	return nodes[:k]
}

// Put replicates value to the K closest nodes known to n.
func (n *Node) Put(key string, value []byte, k int) {
	target := sha256.Sum256([]byte(key))
	for _, node := range n.closest(target, k) {
		node.mu.Lock()
		node.store[key] = append([]byte(nil), value...)
		node.mu.Unlock()
	}
}

// Get queries the K closest nodes and returns the first hit.
func (n *Node) Get(key string, k int) ([]byte, error) {
	target := sha256.Sum256([]byte(key))
	for _, node := range n.closest(target, k) {
		node.mu.RLock()
		v, ok := node.store[key]
		node.mu.RUnlock()
		if ok {
			return append([]byte(nil), v...), nil
		}
	}
	return nil, errors.New("dht: key not found")
}
