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

#ifdef __cplusplus
}
#endif
#endif
