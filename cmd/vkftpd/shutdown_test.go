package main

import (
	"errors"
	"os"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

type testServer struct {
	serve func() error
	stop  func() error
}

func (s testServer) ListenAndServe() error { return s.serve() }
func (s testServer) Stop() error           { return s.stop() }

func TestShutdownOnServerFailure(t *testing.T) {
	failure := errors.New("listen failed")
	stopped := make(chan struct{})
	servers := []fileServer{
		testServer{serve: func() error { return failure }, stop: func() error { return nil }},
		testServer{serve: func() error { <-stopped; return nil }, stop: func() error { close(stopped); return nil }},
	}
	reason, err := runServers(servers, make(chan os.Signal))
	require.ErrorIs(t, err, failure)
	require.Equal(t, "server_error", reason)
}

func TestShutdownBoundsStuckCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		signals := make(chan os.Signal, 1)
		signals <- syscall.SIGTERM
		release := make(chan struct{})
		defer close(release)
		stuck := func() error { <-release; return nil }
		start := time.Now()
		reason, err := runServers([]fileServer{testServer{serve: stuck, stop: stuck}}, signals)
		require.Error(t, err)
		require.Equal(t, "shutdown_timeout", reason)
		require.Equal(t, 5*time.Second, time.Since(start))
	})
}
