package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/hashicorp/raft"
)

// raftCommand is the serialized write/delete command replicated across Raft cluster nodes.
type raftCommand struct {
	Op    string `json:"op"`
	Key   string `json:"key"`
	Value []byte `json:"value,omitempty"`
}

// raftFSM implements raft.FSM to apply committed log entries to a node's local Backend.
type raftFSM struct {
	local Backend
}

// Apply executes a Raft quorum-committed log entry against the node's local Backend.
func (f *raftFSM) Apply(l *raft.Log) interface{} {
	var cmd raftCommand
	if err := json.Unmarshal(l.Data, &cmd); err != nil {
		return err
	}
	switch cmd.Op {
	case "put":
		return f.local.Put(cmd.Key, cmd.Value)
	case "delete":
		return f.local.Delete(cmd.Key)
	default:
		return errors.New("raft: unknown command op")
	}

}

// Snapshot captures a point-in-time copy of all entries in the local Backend.
func (f *raftFSM) Snapshot() (raft.FSMSnapshot, error) {
	keys, err := f.local.List("")
	if err != nil {
		return nil, err
	}
	data := make(map[string][]byte, len(keys))
	for _, k := range keys {
		val, err := f.local.Get(k)
		if err != nil {
			return nil, err
		}
		data[k] = val
	}
	return &fsmSnapshot{data: data}, nil
}

// Restore reloads the local Backend state from a Raft snapshot stream.
func (f *raftFSM) Restore(rc io.ReadCloser) error {
	defer rc.Close()
	var data map[string][]byte
	if err := json.NewDecoder(rc).Decode(&data); err != nil {
		return err
	}
	for k, v := range data {
		if err := f.local.Put(k, v); err != nil {
			return err
		}
	}
	return nil
}

// fsmSnapshot holds an in-memory snapshot of the FSM state for persistence.
type fsmSnapshot struct {
	data map[string][]byte
}

// Persist encodes the snapshot to the Raft SnapshotSink, canceling on error.
func (s *fsmSnapshot) Persist(sink raft.SnapshotSink) error {
	if err := json.NewEncoder(sink).Encode(s.data); err != nil {
		_ = sink.Cancel()
		return err
	}
	return sink.Close()
}

// Release is invoked by Raft after snapshot persistence completes.
func (s *fsmSnapshot) Release() {}

// ErrNotLeader is returned when a write or delete is attempted on a Standby (Follower) node.
var ErrNotLeader = errors.New("storage: raft node is not the leader")

// RaftBackend implements Backend using HashiCorp Raft consensus over a local Backend.
type RaftBackend struct {
	nodeID string
	raft   *raft.Raft
	local  Backend
}

// IsLeader reports whether this Raft node currently holds cluster leadership.
func (r *RaftBackend) IsLeader() bool {
	return r.raft.State() == raft.Leader
}

// Shutdown gracefully stops the underlying Raft node.
func (r *RaftBackend) Shutdown() error {
	return r.raft.Shutdown().Error()
}

// apply verifies leadership, submits the command to Raft consensus, and returns any FSM apply error.
func (r *RaftBackend) apply(cmd raftCommand) error {
	if !r.IsLeader() {
		return ErrNotLeader
	}
	data, err := json.Marshal(cmd)
	if err != nil {
		return err
	}
	future := r.raft.Apply(data, 5*time.Second)
	if err := future.Error(); err != nil {
		return err
	}
	if resp := future.Response(); resp != nil {
		if applyErr, ok := resp.(error); ok {
			return applyErr
		}
	}
	return nil
}

// Put replicates a key-value write across the Raft cluster (leader only).
func (r *RaftBackend) Put(key string, value []byte) error {
	return r.apply(raftCommand{Op: "put", Key: key, Value: value})
}

// Delete replicates a key deletion across the Raft cluster (leader only).
func (r *RaftBackend) Delete(key string) error {
	return r.apply(raftCommand{Op: "delete", Key: key})
}

// Get reads the encrypted value for key from this node's local Backend.
func (r *RaftBackend) Get(key string) ([]byte, error) {
	return r.local.Get(key)
}

// List returns all keys matching prefix from this node's local Backend.
func (r *RaftBackend) List(prefix string) ([]string, error) {
	return r.local.List(prefix)
}

// NewRaftCluster wires up an in-memory multi-node Raft cluster backed by locals
// and bootstraps initial leader election.
func NewRaftCluster(locals []Backend) ([]*RaftBackend, error) {
	n := len(locals)
	if n == 0 {
		return nil, errors.New("storage: at least one node required")
	}

	addrs := make([]raft.ServerAddress, n)
	transports := make([]*raft.InmemTransport, n)
	var servers []raft.Server

	for i := 0; i < n; i++ {
		nodeID := fmt.Sprintf("node-%d", i+1)
		addr, trans := raft.NewInmemTransport("")
		addrs[i] = addr
		transports[i] = trans
		servers = append(servers, raft.Server{
			ID:      raft.ServerID(nodeID),
			Address: addr,
		})
	}

	for i := 0; i < n; i++ {
		for j := 0; j < n; j++ {
			if i != j {
				transports[i].Connect(addrs[j], transports[j])
			}
		}
	}

	nodes := make([]*RaftBackend, n)
	for i := 0; i < n; i++ {
		nodeID := fmt.Sprintf("node-%d", i+1)

		conf := raft.DefaultConfig()
		conf.LocalID = raft.ServerID(nodeID)
		conf.HeartbeatTimeout = 50 * time.Millisecond
		conf.ElectionTimeout = 50 * time.Millisecond
		conf.LeaderLeaseTimeout = 50 * time.Millisecond
		conf.CommitTimeout = 5 * time.Millisecond

		fsm := &raftFSM{local: locals[i]}
		store := raft.NewInmemStore()
		snaps := raft.NewInmemSnapshotStore()

		r, err := raft.NewRaft(conf, fsm, store, store, snaps, transports[i])
		if err != nil {
			return nil, err
		}

		nodes[i] = &RaftBackend{
			nodeID: nodeID,
			raft:   r,
			local:  locals[i],
		}
	}

	cfg := raft.Configuration{Servers: servers}
	if err := nodes[0].raft.BootstrapCluster(cfg).Error(); err != nil {
		return nil, err
	}

	return nodes, nil
}

// NewTCPRaftNode starts a real TCP-transport Raft node listening on bindAddr.
func NewTCPRaftNode(nodeID string, bindAddr string, local Backend) (*RaftBackend, error) {
	tcpAddr, err := net.ResolveTCPAddr("tcp", bindAddr)
	if err != nil {
		return nil, err
	}

	trans, err := raft.NewTCPTransport(bindAddr, tcpAddr, 3, 10*time.Second, io.Discard)
	if err != nil {
		return nil, err
	}

	conf := raft.DefaultConfig()
	conf.LocalID = raft.ServerID(nodeID)

	fsm := &raftFSM{local: local}
	store := raft.NewInmemStore()
	snaps := raft.NewInmemSnapshotStore()

	r, err := raft.NewRaft(conf, fsm, store, store, snaps, trans)
	if err != nil {
		return nil, err
	}

	return &RaftBackend{
		nodeID: nodeID,
		raft:   r,
		local:  local,
	}, nil
}

// Bootstrap initializes cluster membership with peer IDs/addresses and starts leader election.
func (r *RaftBackend) Bootstrap(peers map[string]string) error {
	var servers []raft.Server
	for id, addr := range peers {
		servers = append(servers, raft.Server{
			ID:      raft.ServerID(id),
			Address: raft.ServerAddress(addr),
		})
	}
	return r.raft.BootstrapCluster(raft.Configuration{Servers: servers}).Error()
}
