package main

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func configFixture(t *testing.T) (string, map[string]any) {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "characters"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "access.o"), nil, 0600))
	return filepath.Join(dir, "config.json"), map[string]any{
		"ftp_root_dir":       ".",
		"character_dir_path": "characters",
		"access_file_path":   "access.o",
	}
}

func writeConfig(t *testing.T, path string, fields map[string]any) {
	t.Helper()
	data, err := json.Marshal(fields)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0600))
}

func TestConfigDefaultsAndPaths(t *testing.T) {
	path, fields := configFixture(t)
	dir := filepath.Dir(path)
	t.Chdir(filepath.Dir(dir))
	writeConfig(t, path, fields)
	var cfg Config
	require.NoError(t, LoadConfig(filepath.Join(filepath.Base(dir), "config.json"), &cfg))
	require.Equal(t, Config{
		FTPRootDir: dir, CharacterDirPath: filepath.Join(dir, "characters"), AccessFilePath: filepath.Join(dir, "access.o"),
		Port: 2121, MaxConnections: 10, IdleTimeout: 300, PasvPortRange: []int{50000, 50100},
		CharacterCacheTime: 60, AccessCacheTime: 60, MaxLogSize: 1000000, LogVerifyInterval: 45, LogLevel: "info",
	}, cfg)

	fields["listen_addr"] = "127.0.0.1"
	fields["sftp_port"] = 2022
	fields["tls_cert_file"] = "cert.pem"
	fields["tls_key_file"] = filepath.Join(dir, "key.pem")
	fields["character_cache_time"] = 0
	fields["access_cache_time"] = 15
	fields["max_connections"] = 0
	fields["idle_timeout"] = 0
	writeConfig(t, path, fields)
	require.NoError(t, LoadConfig(path, &cfg))
	require.Equal(t, cfg.ListenAddr, cfg.SFTPListenAddr)
	require.Equal(t, filepath.Join(dir, "vkftpd_host_key"), cfg.SSHHostKeyFile)
	require.Equal(t, filepath.Join(dir, "cert.pem"), cfg.TLSCertFile)
	require.Equal(t, fields["tls_key_file"], cfg.TLSKeyFile)
	require.Equal(t, 10, cfg.MaxConnections)
	require.Equal(t, 300, cfg.IdleTimeout)
	require.Zero(t, cfg.CharacterCacheTime)
	require.Equal(t, 15, cfg.AccessCacheTime)

	fields["character_cache_time"] = 12
	fields["access_cache_time"] = 0
	writeConfig(t, path, fields)
	require.NoError(t, LoadConfig(path, &cfg))
	require.Equal(t, 12, cfg.CharacterCacheTime)
	require.Zero(t, cfg.AccessCacheTime)
}

func TestInvalidConfig(t *testing.T) {
	path, fields := configFixture(t)
	for _, tc := range []struct {
		field string
		value any
	}{
		{"ftp_root_dir", nil}, {"character_dir_path", nil}, {"access_file_path", nil},
		{"ftp_root_dir", "access.o"}, {"character_dir_path", "access.o"}, {"access_file_path", "characters"},
		{"ftp_root_dir", "missing"}, {"character_dir_path", "missing"}, {"access_file_path", "missing"},
		{"port", 0}, {"port", 65536}, {"sftp_port", -1}, {"sftp_port", 65536},
		{"pasv_port_range", []int{100}}, {"pasv_port_range", []int{100, 101, 102}},
		{"pasv_port_range", []int{101, 100}}, {"pasv_port_range", []int{0, 100}}, {"pasv_port_range", []int{100, 65536}},
		{"idle_timeout", -1}, {"idle_timeout", int64(9223372037)},
		{"max_connections", -1}, {"max_connections", int64(2147483648)},
		{"character_cache_time", -1}, {"access_cache_time", -1},
		{"character_cache_time", int64(9223372037)}, {"access_cache_time", int64(9223372037)},
		{"max_log_size", -1}, {"max_log_size", 0}, {"log_verify_interval", -1}, {"log_verify_interval", 0},
		{"log_verify_interval", int64(9223372037)}, {"log_level", "verbose"},
		{"tls_key_file", "key.pem"}, {"tls_cert_file", "cert.pem"}, {"log_levle", "debug"},
	} {
		t.Run(tc.field, func(t *testing.T) {
			fields := maps.Clone(fields)
			if tc.value == nil {
				delete(fields, tc.field)
			} else {
				fields[tc.field] = tc.value
			}
			writeConfig(t, path, fields)

			cfg := Config{Port: 1234}
			require.ErrorContains(t, LoadConfig(path, &cfg), tc.field)
			require.Equal(t, Config{Port: 1234}, cfg)
		})
	}
}

func TestRejectTrailingJSON(t *testing.T) {
	path, fields := configFixture(t)
	data, err := json.Marshal(fields)
	require.NoError(t, err)
	for _, extra := range []string{"{}", "garbage"} {
		require.NoError(t, os.WriteFile(path, append(data, extra...), 0600))
		require.ErrorContains(t, LoadConfig(path, &Config{}), "single JSON object")
	}
}
