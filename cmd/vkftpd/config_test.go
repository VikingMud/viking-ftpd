package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCacheDurations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	for _, tc := range []struct {
		input             string
		character, access int
	}{
		{"{}", 60, 60},
		{`{"character_cache_time":0,"access_cache_time":15}`, 0, 15},
		{`{"character_cache_time":12,"access_cache_time":0}`, 12, 0},
	} {
		require.NoError(t, os.WriteFile(path, []byte(tc.input), 0600))
		var cfg Config
		require.NoError(t, LoadConfig(path, &cfg))
		require.Equal(t, tc.character, cfg.CharacterCacheTime)
		require.Equal(t, tc.access, cfg.AccessCacheTime)
	}
	for _, input := range []string{`{"character_cache_time":-1}`, `{"access_cache_time":-1}`, `{"character_cache_time":9223372037}`, `{"access_cache_time":9223372037}`} {
		require.NoError(t, os.WriteFile(path, []byte(input), 0600))
		require.Error(t, LoadConfig(path, &Config{}))
	}
}
