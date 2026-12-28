#ifndef YRL_WINDOWS_H
#define YRL_WINDOWS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Private/public/pin buffers are exactly 32 bytes. Strings are UTF-8 NUL terminated.
   Caller owns all buffers and keeps them alive through each blocking call.
   The caller must protect the private key at rest and clear password bytes. */
/* Compiled-profile JSON in caller storage, UTF-8 with a terminal NUL.
   Returns the actual byte count including NUL, or -1 for null/short output.
   Not a server policy or wire compatibility negotiation. */
int32_t yrl_win_build_capabilities(char *out, size_t capacity);
int32_t yrl_win_generate_identity(uint8_t *private_out, uint8_t *public_out);
int32_t yrl_win_public_identity(const uint8_t *private_key, uint8_t *public_out);
/* Authenticated reachability of one already pinned Gatekeeper; no discovery. */
int32_t yrl_win_probe(const char *host, uint16_t tcp_port, uint16_t udp_port,
                      uint16_t spa_port, const uint8_t *gate,
                      const uint8_t *private_key, const char *profile_store);
int64_t yrl_win_connect(const char *host, uint16_t tcp_port, uint16_t udp_port,
                        uint16_t spa_port, const uint8_t *gate, const uint8_t *executor,
                        const uint8_t *private_key, const char *account,
                        const uint8_t *password, size_t password_len,
                        const char *profile_store);
void yrl_win_disconnect(int64_t session);
int64_t yrl_win_terminal_open(int64_t session, uint16_t rows, uint16_t cols);
/* out must have capacity 65536; 0 means timeout, negative means error/closed. */
int32_t yrl_win_terminal_read(int64_t terminal, uint8_t *out, size_t capacity);
int32_t yrl_win_terminal_write(int64_t terminal, const uint8_t *input, size_t length);
int32_t yrl_win_terminal_resize(int64_t terminal, uint16_t rows, uint16_t cols);
void yrl_win_terminal_close(int64_t terminal);

/* M3 read-only directory snapshot, one blocking call. dir is 1..4096 raw
   POSIX bytes (no NUL, "." requests the user's home); out is exactly 262144
   writable bytes, unchanged on error. Positive return is complete length:
   "YDL1", path_len:u16, row_count:u16, canonical_path bytes, then each row:
   kind:u8 (0 file, 1 dir, 2 symlink, 3 other), size:u64, mtime:i64,
   mode:u16, name_len:u16, raw name bytes. All integers little-endian.
   -1 invalid arguments; -2 absent/closed session; -3 request refused or
   failed; -4 listing exceeds row/byte bounds (no partial listing);
   -5 directory read already pending for this session or process limit. */
int32_t yrl_win_directory_read(int64_t session, const uint8_t *dir,
                               size_t dir_len, uint8_t *out, size_t capacity);

/* One download per session, up to 512 MiB. Both inputs are counted and
   copied before return; neither requires a trailing NUL. Remote uses an
   absolute POSIX byte path. Target is an independently chosen UTF-8 DOS
   path on a supported local volume, not derived implicitly from remote.
   The worker stages and verifies the file before no-replace publication.
   Positive: download handle, not success. -1 invalid; -2 absent session or
   unavailable runtime; -3 request already pending or process limit. */
int64_t yrl_win_download_start(int64_t session, const uint8_t *remote,
                               size_t remote_len, const uint8_t *target,
                               size_t target_len);

/* For the same session and handle. The two distinct outputs are writable
   u64 counters. 1 pending; 2 publication in progress; 0 saved. Terminal
   results are consumed on read. -1 invalid; -2 unknown/closed/consumed;
   -4 cancelled; -5 unsupported destination; -6 not received or invalid;
   -7 destination exists; -8 local I/O error; -9 receive deadline.
   No power-loss durability or partial-file recovery guarantee here. */
/* 1 when the authenticated session responds with the create-only contract. */
int32_t yrl_win_create_support(int64_t session);
/* 0 ended, 1 reconnecting, 2 connected. */
int32_t yrl_win_transport_state(int64_t session);
/* Share the bounded transfer slot and poll/cancel functions below.
   Upload result -10 is uncertain; -11 means the server did not permit a start. */
int64_t yrl_win_upload_start(int64_t session, const uint8_t *remote,
                             size_t remote_len, const uint8_t *source,
                             size_t source_len);
int32_t yrl_win_download_poll(int64_t session, int64_t handle,
                              uint64_t *done, uint64_t *total);

/* 1 publication prevented (continue polling for cleanup); 0 do not infer
   cancellation, await the terminal outcome. -1 invalid; -2 unknown/closed. */
int32_t yrl_win_download_cancel(int64_t session, int64_t handle);

#ifdef __cplusplus
}
#endif
#endif
