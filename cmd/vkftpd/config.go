package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"time"

	"github.com/mmcdole/viking-ftpd/pkg/logging"
)

// Config holds the FTP server configuration
type Config struct {
	// Core server settings
	ListenAddr     string `json:"listen_addr"`     // Address to listen on (e.g., "0.0.0.0")
	Port           int    `json:"port"`            // Port to listen on (e.g., 2121)
	MaxConnections int    `json:"max_connections"` // Maximum concurrent connections
	IdleTimeout    int    `json:"idle_timeout"`    // Connection idle timeout in seconds
	FTPRootDir     string `json:"ftp_root_dir"`    // Root directory that FTP users will be restricted to
	HomePattern    string `json:"home_pattern"`    // Pattern for user home directories (e.g., "players/%s")

	// Transfer settings
	PasvPortRange []int  `json:"pasv_port_range"` // Range of ports for passive mode transfers
	PasvAddress   string `json:"pasv_address"`    // Public IP for passive mode connections
	PasvIPVerify  bool   `json:"pasv_ip_verify"`  // Whether to verify data connection IPs

	// Security settings
	TLSCertFile string `json:"tls_cert_file"` // Path to TLS certificate file
	TLSKeyFile  string `json:"tls_key_file"`  // Path to TLS private key file

	// SFTP settings (optional; SFTP is disabled unless sftp_port is set)
	SFTPListenAddr string `json:"sftp_listen_addr"`  // Address for the SFTP listener (defaults to listen_addr)
	SFTPPort       int    `json:"sftp_port"`         // Port for SFTP (0 = disabled)
	SSHHostKeyFile string `json:"ssh_host_key_file"` // Path to SSH host key (auto-generated if missing)

	// MUD-specific paths
	CharacterDirPath string `json:"character_dir_path"` // Path to character files directory
	AccessFilePath   string `json:"access_file_path"`   // Path to the MUD's access.o file

	// Cache settings
	CharacterCacheTime int `json:"character_cache_time"` // How long to cache character data (seconds)
	AccessCacheTime    int `json:"access_cache_time"`    // How long to cache access data (seconds)

	// Logging settings
	AccessLogPath     string `json:"access_log_path"`     // Path to access log file
	AppLogPath        string `json:"app_log_path"`        // Path to application log file
	LogLevel          string `json:"log_level"`           // Log level (debug, info, warn, error, panic)
	MaxLogSize        int    `json:"max_log_size"`        // Maximum log size in bytes before rotation
	LogVerifyInterval int    `json:"log_verify_interval"` // Seconds between file verification checks

	// Status monitoring (optional)
	StatusDir string `json:"status_dir"` // Directory for status files (last_start, running, last_stop)
}

// LoadConfig publishes the new configuration only after validation succeeds.
func LoadConfig(path string, config *Config) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("resolving config path: %w", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading config file: %w", err)
	}

	// Set defaults before decoding so explicit zero can disable either cache.
	cfg := Config{
		Port:               2121,
		PasvPortRange:      []int{50000, 50100},
		CharacterCacheTime: 60,
		AccessCacheTime:    60,
		MaxLogSize:         1000000,
		LogVerifyInterval:  45,
		LogLevel:           string(logging.LogLevelInfo),
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return fmt.Errorf("parsing config file: %w", err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return fmt.Errorf("config file must contain a single JSON object")
	}

	// Preserve the existing zero-as-default behavior for connection settings.
	if cfg.MaxConnections == 0 {
		cfg.MaxConnections = 10
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 300
	}
	if cfg.SFTPPort != 0 {
		if cfg.SFTPListenAddr == "" {
			cfg.SFTPListenAddr = cfg.ListenAddr
		}
		if cfg.SSHHostKeyFile == "" {
			cfg.SSHHostKeyFile = "vkftpd_host_key"
		}
	}

	dir := filepath.Dir(path)
	for _, name := range []*string{
		&cfg.FTPRootDir, &cfg.CharacterDirPath, &cfg.AccessFilePath,
		&cfg.AccessLogPath, &cfg.AppLogPath, &cfg.StatusDir,
		&cfg.TLSCertFile, &cfg.TLSKeyFile, &cfg.SSHHostKeyFile,
	} {
		if *name != "" && !filepath.IsAbs(*name) {
			*name = filepath.Join(dir, *name)
		}
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	*config = cfg
	return nil
}

// Validate checks resolved settings before logging or listeners start.
func (c *Config) Validate() error {
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("port must be between 1 and 65535, got %d", c.Port)
	}
	if c.SFTPPort < 0 || c.SFTPPort > 65535 {
		return fmt.Errorf("sftp_port must be zero or between 1 and 65535, got %d", c.SFTPPort)
	}
	if r := c.PasvPortRange; len(r) != 2 || r[0] < 1 || r[1] > 65535 || r[0] > r[1] {
		return fmt.Errorf("pasv_port_range must contain two ascending ports within 1–65535, got %v", r)
	}
	// Both servers use int32 active connection counters.
	if c.MaxConnections < 0 || c.MaxConnections > math.MaxInt32 {
		return fmt.Errorf("max_connections must be between 0 and %d", math.MaxInt32)
	}
	const maxSeconds = math.MaxInt64 / int64(time.Second)
	if c.IdleTimeout < 0 || int64(c.IdleTimeout) > maxSeconds {
		return fmt.Errorf("idle_timeout must be between 0 and %d seconds", maxSeconds)
	}
	if c.CharacterCacheTime < 0 || int64(c.CharacterCacheTime) > maxSeconds {
		return fmt.Errorf("character_cache_time must be between 0 and %d seconds", maxSeconds)
	}
	if c.AccessCacheTime < 0 || int64(c.AccessCacheTime) > maxSeconds {
		return fmt.Errorf("access_cache_time must be between 0 and %d seconds", maxSeconds)
	}
	if c.MaxLogSize <= 0 {
		return fmt.Errorf("max_log_size must be positive")
	}
	if c.LogVerifyInterval <= 0 || int64(c.LogVerifyInterval) > maxSeconds {
		return fmt.Errorf("log_verify_interval must be between 1 and %d seconds", maxSeconds)
	}
	switch logging.LogLevel(c.LogLevel) {
	case logging.LogLevelDebug, logging.LogLevelInfo, logging.LogLevelWarn, logging.LogLevelError, logging.LogLevelPanic:
	default:
		return fmt.Errorf("log_level must be debug, info, warn, error, or panic, got %q", c.LogLevel)
	}
	if (c.TLSCertFile == "") != (c.TLSKeyFile == "") {
		return fmt.Errorf("tls_cert_file and tls_key_file must be specified together")
	}

	for _, field := range []struct {
		name, path string
		directory  bool
	}{
		{"ftp_root_dir", c.FTPRootDir, true},
		{"character_dir_path", c.CharacterDirPath, true},
		{"access_file_path", c.AccessFilePath, false},
	} {
		if field.path == "" {
			return fmt.Errorf("%s is required", field.name)
		}
		info, err := os.Stat(field.path)
		if err != nil {
			return fmt.Errorf("%s: %w", field.name, err)
		}
		if field.directory && !info.IsDir() {
			return fmt.Errorf("%s must be a directory, got %q", field.name, field.path)
		}
		if !field.directory && !info.Mode().IsRegular() {
			return fmt.Errorf("%s must be a regular file, got %q", field.name, field.path)
		}
	}
	return nil
}
