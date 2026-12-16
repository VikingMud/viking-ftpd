package logging

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConcurrentClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	w, err := NewRotatingWriter(path, 5, time.Hour)
	require.NoError(t, err)
	_, err = w.Write([]byte("abc"))
	require.NoError(t, err)
	file := w.f
	results := make(chan error, 8)
	for range cap(results) {
		go func() { results <- w.Close() }()
	}
	for range cap(results) {
		require.NoError(t, <-results)
	}
	require.NoError(t, w.Close())
	_, err = file.Stat()
	require.ErrorIs(t, err, os.ErrClosed)

	// A write large enough to trigger rotation must never reopen the log.
	require.NoError(t, os.Remove(path))
	n, err := w.Write([]byte("def"))
	require.ErrorIs(t, err, os.ErrClosed)
	require.Zero(t, n)
	require.NoFileExists(t, path)
}

func TestRapidRotation(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		// Virtual time keeps all rotations in the same second.
		path := filepath.Join(dir, "app.log")
		w, err := NewRotatingWriter(path, 5, time.Hour)
		require.NoError(t, err)
		defer w.Close()
		for _, line := range []string{"aaa", "bbb", "ccc", "ddd"} {
			_, err := w.Write([]byte(line))
			require.NoError(t, err)
		}
		base := filepath.Join(dir, "old", "app.log."+time.Now().Format("20060102-150405"))
		for file, want := range map[string]string{base: "aaa", base + ".1": "bbb", base + ".2": "ccc", path: "ddd"} {
			got, err := os.ReadFile(file)
			require.NoError(t, err)
			require.Equal(t, want, string(got), file)
		}
	})
}

func TestRotationFailureKeepsAppendingAndRecovers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.log")
	blocker := filepath.Join(dir, "old")
	require.NoError(t, os.WriteFile(blocker, nil, 0600))
	require.NoError(t, os.WriteFile(path, []byte("start"), 0600))
	w, err := NewRotatingWriter(path, 5, time.Hour)
	require.NoError(t, err)
	defer w.Close()

	_, err = w.Write([]byte(" more"))
	require.NoError(t, err)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "start more", string(got))

	require.NoError(t, os.Remove(blocker))
	_, err = w.Write([]byte("end"))
	require.NoError(t, err)
	archives, err := os.ReadDir(blocker)
	require.NoError(t, err)
	require.Len(t, archives, 1)
	got, err = os.ReadFile(filepath.Join(blocker, archives[0].Name()))
	require.NoError(t, err)
	require.Equal(t, "start more", string(got))
	got, err = os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "end", string(got))
}

func TestRotationAfterExternalReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.log")
	w, err := NewRotatingWriter(path, 5, time.Hour)
	require.NoError(t, err)
	defer w.Close()
	_, err = w.Write([]byte("abc"))
	require.NoError(t, err)
	require.NoError(t, os.Rename(path, path+".moved"))
	require.NoError(t, os.WriteFile(path, []byte("x"), 0600))
	_, err = w.Write([]byte("yz"))
	require.NoError(t, err)
	got, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "xyz", string(got))
}

func TestFailedRenameReleasesReservation(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "archive")
	require.NoError(t, os.WriteFile(base, []byte("earlier"), 0600))
	err := archiveLog(filepath.Join(dir, "missing"), base)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoFileExists(t, base+".1")
	got, err := os.ReadFile(base)
	require.NoError(t, err)
	require.Equal(t, "earlier", string(got))
}
