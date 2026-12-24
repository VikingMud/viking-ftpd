package users

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCharacterCache(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		source := NewMemorySource()
		c := NewCharacterCache(source, time.Minute)
		set := func(level int) { source.AddUser(&User{Username: "alice", Level: level}) }
		check := func(level int) {
			t.Helper()
			got, err := c.Character("alice")
			require.NoError(t, err)
			require.Equal(t, level, got.Level)
		}
		set(WIZARD)
		check(WIZARD)
		set(ARCHWIZARD)
		time.Sleep(59 * time.Second)
		check(WIZARD)
		time.Sleep(time.Second)
		check(ARCHWIZARD) // previous hit did not extend TTL
		set(ELDER)
		c.Invalidate("alice")
		check(ELDER)
		source.RemoveUser("alice")
		time.Sleep(time.Minute)
		_, err := c.Character("alice")
		require.ErrorIs(t, err, ErrUserNotFound)
		set(WIZARD)
		check(WIZARD)
		time.Sleep(5 * time.Minute)
		source.AddUser(&User{Username: "bob", Level: WIZARD})
		_, err = c.Character("bob")
		require.NoError(t, err)
		require.NotContains(t, c.entries, "alice")
	})
}

func TestCharacterCacheDisabled(t *testing.T) {
	source := NewMemorySource()
	c := NewCharacterCache(source, 0)
	for _, level := range []int{ARCHWIZARD, WIZARD} {
		source.AddUser(&User{Username: "alice", Level: level})
		got, err := c.Character("alice")
		require.NoError(t, err)
		require.Equal(t, level, got.Level)
	}
	require.Empty(t, c.entries)
}

type countingSource struct{ calls atomic.Int32 }

func (s *countingSource) LoadUser(name string) (*User, error) {
	s.calls.Add(1)
	return &User{Username: name, Level: WIZARD}, nil
}

func TestCharacterCacheConcurrent(t *testing.T) {
	source := new(countingSource)
	c := NewCharacterCache(source, time.Hour)
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() { _, _ = c.Character("alice") })
	}
	wg.Wait()
	require.Equal(t, int32(1), source.calls.Load())
}

func BenchmarkCharacterCache(b *testing.B) {
	root := b.TempDir()
	require.NoError(b, os.Mkdir(filepath.Join(root, "a"), 0755))
	require.NoError(b, os.WriteFile(filepath.Join(root, "a", "alice.o"), []byte("password \"example\"\nlevel 31\n"), 0600))
	for _, ttl := range []time.Duration{0, time.Minute} {
		b.Run(ttl.String(), func(b *testing.B) {
			cache := NewCharacterCache(NewFileSource(root), ttl)
			b.ReportAllocs()
			for b.Loop() {
				if _, err := cache.Character("alice"); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
