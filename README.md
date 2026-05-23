# Bluewave Vault Daemon (bw_vaultd)

A background daemon for secure, in-memory storage of API keys and secrets. Communicates via Unix Domain Sockets and employs AES-256-GCM for data persistence.

## Architecture

The system operates as a stateful service with two modes:
- **Locked**: Primary state on startup. All data on disk is encrypted. Service refuses all storage operations.
- **Unlocked**: Transitioned via IPC with a 32-byte Master Key. Data is decrypted into heap-allocated, pinned memory.

### Security Features
- **Memory Pinning**: Uses `mlock` on decrypted record arrays and master keys to prevent sensitive data from being written to swap partitions.
- **Security Zeroing**: Uses `explicit_bzero` on all sensitive buffers (socket buffers, plaintext ciphertext buffers, master key) immediately after use or during shutdown.
- **Atomic Persistence**: Employs a `write -> fsync -> rename` pattern to ensure file integrity during saves.
- **Thread Safety**: All storage operations are synchronized via a global pthread mutex.

## Technical Specifications
- **Encryption**: AES-256-GCM (OpenSSL).
- **IPC**: Unix Domain Sockets (`/tmp/bw_vault.sock`).
- **Binary Format**: Fixed-size `SecretRecord` structs (457 bytes).
- **Concurrency**: Thread-safe storage engine.

## Prerequisites
- OpenSSL Development headers (`libssl-dev`)
- GCC and Make
- Pthread library

## Build
```bash
make clean && make
```

## Protocol Usage
Communication is handled by sending binary payloads to the Unix socket.

| Command Byte | Description | Payload |
|--------------|-------------|---------|
| `0x01`       | Unlock      | 32-byte Master Key |
| `0x02`       | Store       | `SecretRecord` struct |
| `0x03`       | Sync        | None |
| `0x04`       | Delete      | Target `SecretRecord` |

## Deployment
Start the daemon in the background:
```bash
./bw_vaultd &
```

Once running, the daemon must be unlocked by a client before it can process secret storage or retrieval.

## Cleanup
The daemon handles `SIGINT` and `SIGTERM` by:
1. Syncing current memory state to disk.
2. Zeroing all decrypted secrets in RAM.
3. Unlocking and freeing allocated heap memory.
4. Cleaning up the Unix socket file.
