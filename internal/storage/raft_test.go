package storage

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestRaftClusterReplicationAndFailover(t *testing.T) {
	locals := []Backend{
		NewMemBackend(),
		NewMemBackend(),
		NewMemBackend(),
	}

	nodes, err := NewRaftCluster(locals)
	if err != nil {
		t.Fatal(err)
	}

	defer func() {
		for _, n := range nodes {
			_ = n.Shutdown()
		}
	}()

	leader := waitForLeader(t, nodes)

	var standbys []*RaftBackend
	for _, n := range nodes {
		if n != leader {
			standbys = append(standbys, n)
		}
	}

	if err := standbys[0].Put("kv/test", []byte("forbidden")); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("standby should reject writes, got: %v", err)
	}

	if err := leader.Put("kv/secret1", []byte("secret-data-1")); err != nil {
		t.Fatalf("leader put failed: %v", err)
	}

	time.Sleep(50 * time.Millisecond)
	for _, sb := range standbys {
		val, err := sb.Get("kv/secret1")
		if err != nil || !bytes.Equal(val, []byte("secret-data-1")) {
			t.Fatalf("replication failed (%s): err=%v, val=%s", sb.nodeID, err, val)
		}
	}

	if err := leader.Shutdown(); err != nil {
		t.Fatalf("leader shutdown failed: %v", err)
	}

	newLeader := waitForLeader(t, standbys)
	if newLeader.nodeID == leader.nodeID {
		t.Fatal("new leader cannot be the same as the shut-down leader")
	}

	if err := newLeader.Put("kv/secret2", []byte("after-failover")); err != nil {
		t.Fatalf("newLeader put failed: %v", err)
	}
	val, err := newLeader.Get("kv/secret2")
	if err != nil || !bytes.Equal(val, []byte("after-failover")) {
		t.Fatalf("newLeader get failed: %v, val=%s", err, val)
	}
}

func waitForLeader(t *testing.T, nodes []*RaftBackend) *RaftBackend {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range nodes {
			if n.IsLeader() {
				return n
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("timed out waiting for a node to be elected Leader")
	return nil
}
