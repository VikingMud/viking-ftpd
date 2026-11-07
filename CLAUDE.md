# viking-ftpd

FTP/FTPS/SFTP server for VikingMUD that authenticates and authorizes against the MUD's LPC-serialized character files and `access.o` tree.

Build `make build` (stamps version). Test `go test -race ./...`.

- `pkg/lpc` parses the LPC save format; `pkg/users` reads character files; `pkg/authorization` resolves `access.o` (permissions inherit down the tree unless revoked; Grant > Write > Read).
- SFTP reuses FTP's authenticator, authorizer, jail, and logging, and serves only the `sftp` subsystem (no shell/exec/scp/links). The host key at `ssh_host_key_file` is generated once; never silently regenerate it.
- Security: always run hash verification, even for unknown users (timing and enumeration); keep all paths jailed in `ftp_root_dir`; never log password hashes.
- The MUD reads the `status_dir` files (`last_start`, `running` every 10s, `last_stop`) to detect crashes. Keep them plain `key: value`.
