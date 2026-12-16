package main

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/mmcdole/viking-ftpd/pkg/authentication"
	"github.com/mmcdole/viking-ftpd/pkg/authorization"
	"github.com/mmcdole/viking-ftpd/pkg/ftpserver"
	"github.com/mmcdole/viking-ftpd/pkg/logging"
	"github.com/mmcdole/viking-ftpd/pkg/sftpserver"
	"github.com/mmcdole/viking-ftpd/pkg/status"
	"github.com/mmcdole/viking-ftpd/pkg/users"
	"github.com/spf13/cobra"
)

var (
	version     = "dev" // Will be set during build
	cfgFile     string
	showVersion bool
)

func main() {
	cobra.CheckErr(rootCmd.Execute())
}

var rootCmd = &cobra.Command{
	Use:           "vkftpd",
	Short:         "VikingMUD FTP Server",
	SilenceUsage:  false,
	SilenceErrors: true,
	Long: `VikingMUD FTP Server (vkftpd) - Secure FTP access to VikingMUD

This server integrates with VikingMUD's authentication and access control systems,
providing secure FTP access while respecting the MUD's permissions system.

Configuration file must be in JSON format with the following structure:
{
    "listen_addr": "0.0.0.0",
    "port": 2121,
    "max_connections": 10,
    "idle_timeout": 300,
    "ftp_root_dir": "/mud/lib",
    "home_pattern": "players/%s",
    "pasv_port_range": [2122, 2150],
    "pasv_address": "",
    "pasv_ip_verify": false,
    "tls_cert_file": "/path/to/cert.pem",
    "tls_key_file": "/path/to/key.pem",
    "sftp_listen_addr": "0.0.0.0",
    "sftp_port": 2022,
    "ssh_host_key_file": "/path/to/vkftpd_host_key",
    "character_dir_path": "/mud/lib/characters",
    "access_file_path": "/mud/lib/dgd/sys/data/access.o",
    "character_cache_time": 60,
    "access_cache_time": 60,
    "access_log_path": "/mud/lib/log/vkftpd-access.log",
    "app_log_path": "/mud/lib/log/vkftpd-app.log",
    "log_level": "info"
}`,
	RunE: func(cmd *cobra.Command, args []string) error {
		if showVersion {
			fmt.Printf("VikingMUD FTP Server %s\n", version)
			return nil
		}

		if cfgFile == "" {
			return fmt.Errorf("config file is required (use --config)")
		}

		// Load configuration
		var config Config
		if err := LoadConfig(cfgFile, &config); err != nil {
			return fmt.Errorf("failed to load config: %w", err)
		}

		// Initialize logging
		if err := logging.Initialize(
			config.AccessLogPath,
			config.AppLogPath,
			logging.LogLevel(config.LogLevel),
			int64(config.MaxLogSize),
			time.Duration(config.LogVerifyInterval)*time.Second,
		); err != nil {
			return fmt.Errorf("failed to initialize logging: %w", err)
		}
		defer logging.Shutdown()

		// Create user source
		charSource := users.NewFileSource(config.CharacterDirPath)

		// Create authenticator
		// Use a multi-hash verifier that supports both legacy unixcrypt and argon2id
		authenticator := authentication.NewAuthenticator(charSource, authentication.NewVerifier())

		// Create authorizer for permission checks
		accessSource := authorization.NewAccessFileSource(config.AccessFilePath)
		characters := users.NewCharacterCache(charSource, time.Duration(config.CharacterCacheTime)*time.Second)
		authorizer := authorization.NewAuthorizer(accessSource, characters, time.Duration(config.AccessCacheTime)*time.Second)

		// Create and start FTP server
		server, err := ftpserver.New(&ftpserver.Config{
			ListenAddr:     config.ListenAddr,
			Port:           config.Port,
			RootDir:        config.FTPRootDir,
			HomePattern:    config.HomePattern,
			TLSCertFile:    config.TLSCertFile,
			TLSKeyFile:     config.TLSKeyFile,
			PasvPortRange:  [2]int(config.PasvPortRange),
			PasvAddress:    config.PasvAddress,
			PasvIPVerify:   config.PasvIPVerify,
			IdleTimeout:    time.Duration(config.IdleTimeout) * time.Second,
			MaxConnections: config.MaxConnections,
			OnLogin:        characters.Invalidate,
		}, authorizer, authenticator, version)
		if err != nil {
			return fmt.Errorf("failed to create FTP server: %w", err)
		}

		// Create SFTP server if enabled
		var sftpServer *sftpserver.Server
		if config.SFTPPort > 0 {
			sftpServer, err = sftpserver.New(&sftpserver.Config{
				ListenAddr:     config.SFTPListenAddr,
				Port:           config.SFTPPort,
				RootDir:        config.FTPRootDir,
				HomePattern:    config.HomePattern,
				HostKeyFile:    config.SSHHostKeyFile,
				IdleTimeout:    time.Duration(config.IdleTimeout) * time.Second,
				MaxConnections: config.MaxConnections,
				OnLogin:        characters.Invalidate,
			}, authorizer, authenticator, charSource, version)
			if err != nil {
				return fmt.Errorf("failed to create SFTP server: %w", err)
			}
		}

		// Initialize status writer if configured
		var statusWriter *status.Writer
		if config.StatusDir != "" {
			statusWriter, err = status.New(config.StatusDir, 10*time.Second, version)
			if err != nil {
				return fmt.Errorf("failed to create status writer: %w", err)
			}

			providers := []status.MetricsProvider{server}
			if sftpServer != nil {
				providers = append(providers, sftpServer)
			}
			statusWriter.SetMetricsProvider(status.NewMultiProvider(providers...))

			if err := statusWriter.WriteStartFile(); err != nil {
				return fmt.Errorf("failed to write start file: %w", err)
			}

			statusWriter.StartHeartbeat()

			// Fallback for panics and unexpected exits
			defer statusWriter.Shutdown("unexpected_exit")
		}

		if sftpServer != nil {
			logging.App.Info("Starting VikingMUD FTP Server", "version", version, "listen_addr", config.ListenAddr, "port", config.Port, "sftp_port", config.SFTPPort)
		} else {
			logging.App.Info("Starting VikingMUD FTP Server", "version", version, "listen_addr", config.ListenAddr, "port", config.Port)
		}

		servers := []fileServer{server}
		if sftpServer != nil {
			servers = append(servers, sftpServer)
		}

		signals := make(chan os.Signal, 1)
		signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(signals)

		reason, err := runServers(servers, signals)
		if statusWriter != nil {
			err = errors.Join(err, statusWriter.Shutdown(reason))
		}
		return err
	},
}

func init() {
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "", "config file path")
	rootCmd.PersistentFlags().BoolVarP(&showVersion, "version", "v", false, "show version")
}

type fileServer interface {
	ListenAndServe() error
	Stop() error
}

// runServers closes every server immediately on a signal or listener failure.
// The timeout only bounds cleanup if a handler gets stuck during shutdown.
func runServers(servers []fileServer, signals chan os.Signal) (string, error) {
	results := make(chan error, 2*len(servers))
	for _, server := range servers {
		go func() { results <- server.ListenAndServe() }()
	}

	remaining := 2 * len(servers)
	reason := "server_stopped"
	var err error
	select {
	case sig := <-signals:
		signal.Stop(signals)
		reason = "signal_" + sig.String()
		logging.App.Info("Stopping servers", "signal", sig)
	case err = <-results:
		remaining--
		if err != nil {
			reason = "server_error"
			logging.App.Error("Server error", "error", err)
		}
	}

	timeout := time.NewTimer(5 * time.Second)
	defer timeout.Stop()
	for _, server := range servers {
		go func() { results <- server.Stop() }()
	}
	for range remaining {
		select {
		case result := <-results:
			err = errors.Join(err, result)
		case <-timeout.C:
			logging.App.Error("Server shutdown timed out")
			return "shutdown_timeout", errors.Join(err, errors.New("server shutdown timed out"))
		}
	}
	return reason, err
}
