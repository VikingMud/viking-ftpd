package logging

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// RotatingWriter is a file writer that automatically rotates log files
// based on size and verifies file identity periodically to handle external moves.
type RotatingWriter struct {
	mu             sync.Mutex
	f              *os.File
	path           string
	dir            string
	base           string
	maxSize        int64
	approxSize     int64
	rotationFailed bool
	verifyInterval time.Duration
	stopCh         chan struct{}
	wg             sync.WaitGroup
	closeOnce      sync.Once
	closeErr       error
}

// NewRotatingWriter creates a new rotating writer that:
// - Rotates when file size exceeds maxSize
// - Periodically verifies file identity (handles external moves/deletes)
// - Rotates immediately if existing file already exceeds maxSize
func NewRotatingWriter(path string, maxSize int64, verifyInterval time.Duration) (*RotatingWriter, error) {
	w := &RotatingWriter{
		path:           path,
		dir:            filepath.Dir(path),
		base:           filepath.Base(path),
		maxSize:        maxSize,
		verifyInterval: verifyInterval,
		stopCh:         make(chan struct{}),
	}

	// Open the file for appending
	if err := w.openForAppendLocked(); err != nil {
		return nil, err
	}

	// If existing file already exceeds max, rotate now so we start clean
	if w.approxSize >= w.maxSize {
		w.tryRotateLocked()
	}

	// Start background verifier goroutine
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		ticker := time.NewTicker(w.verifyInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				w.mu.Lock()
				_ = w.verifyLocked()
				w.mu.Unlock()
			case <-w.stopCh:
				return
			}
		}
	}()

	return w, nil
}

// Write implements io.Writer
func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.f == nil {
		return 0, os.ErrClosed
	}
	if w.approxSize > 0 && w.approxSize+int64(len(p)) >= w.maxSize {
		w.tryRotateLocked()
	}

	n, err := w.f.Write(p)
	w.approxSize += int64(n)
	return n, err
}

// Close stops the verifier and returns the same result to all callers.
func (w *RotatingWriter) Close() error {
	w.closeOnce.Do(func() {
		close(w.stopCh)
		w.wg.Wait()
		w.mu.Lock()
		defer w.mu.Unlock()
		w.closeErr = w.f.Close()
		w.f = nil
	})
	return w.closeErr
}

// openForAppendLocked opens the file for appending and initializes state
func (w *RotatingWriter) openForAppendLocked() error {
	// Ensure directory exists
	if err := os.MkdirAll(w.dir, 0755); err != nil {
		return fmt.Errorf("creating log directory: %w", err)
	}

	// Open file for append/create
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("opening log file: %w", err)
	}

	// Get current file size
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return fmt.Errorf("stat log file: %w", err)
	}

	// Keep the previous descriptor writable until its replacement is ready.
	if w.f != nil {
		_ = w.f.Close()
	}
	w.f = f
	w.approxSize = fi.Size()
	return nil
}

// tryRotateLocked keeps logging on the open descriptor if archiving fails.
// Report once per failure streak without calling back into the logger.
func (w *RotatingWriter) tryRotateLocked() {
	err := w.rotateLocked()
	if err != nil && !w.rotationFailed {
		fmt.Fprintf(os.Stderr, "log rotation failed for %s: %v\n", w.path, err)
	}
	w.rotationFailed = err != nil
}

func (w *RotatingWriter) rotateLocked() error {
	// An external move may have happened since the last verification.
	same, err := sameFileAsPath(w.f, w.path)
	if os.IsNotExist(err) || (err == nil && !same) {
		return w.openForAppendLocked()
	}
	if err != nil {
		return err
	}

	oldDir := filepath.Join(w.dir, "old")
	if err := os.MkdirAll(oldDir, 0755); err != nil {
		return fmt.Errorf("creating old/ directory: %w", err)
	}

	base := filepath.Join(oldDir, w.base+"."+time.Now().Format("20060102-150405"))
	if err := archiveLog(w.path, base); err != nil {
		return err
	}
	return w.openForAppendLocked()
}

// archiveLog reserves a unique destination before rename, which can otherwise
// replace a previous archive on Unix. Keep the MUD timestamp for the first one.
func archiveLog(path, base string) error {
	dest := base
	for i := 1; ; i++ {
		file, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if os.IsExist(err) {
			dest = fmt.Sprintf("%s.%d", base, i)
			continue
		}
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			_ = os.Remove(dest)
			return err
		}
		if err := os.Rename(path, dest); err != nil {
			_ = os.Remove(dest)
			return err
		}
		return nil
	}
}

// verifyLocked checks if the open file descriptor still points to the expected path
// and corrects size drift from external modifications
func (w *RotatingWriter) verifyLocked() error {
	// Check if our open fd still points to the path
	same, err := sameFileAsPath(w.f, w.path)
	if err != nil || !same {
		// Path missing, unreadable, or points to different file
		return w.openForAppendLocked()
	}

	// Correct size drift from external modifications
	fiOpen, err := w.f.Stat()
	if err != nil {
		return w.openForAppendLocked()
	}

	realSize := fiOpen.Size()
	// If drift exceeds 8KB, sync with actual size
	if abs64(realSize-w.approxSize) > 8*1024 {
		w.approxSize = realSize
	}

	return nil
}

// sameFileAsPath compares identity of the open fd vs the current path target.
// Returns true if they refer to the same file object.
// Uses os.SameFile which handles platform differences (dev+ino on Unix, file ID on Windows).
func sameFileAsPath(f *os.File, path string) (bool, error) {
	// Use Lstat to avoid following symlinks
	fiPath, err := os.Lstat(path)
	if err != nil {
		return false, err
	}

	fiOpen, err := f.Stat()
	if err != nil {
		return false, err
	}

	return os.SameFile(fiOpen, fiPath), nil
}

// abs64 returns the absolute value of an int64
func abs64(x int64) int64 {
	if x < 0 {
		return -x
	}
	return x
}
