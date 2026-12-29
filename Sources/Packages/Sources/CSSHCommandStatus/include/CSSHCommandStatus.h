#pragma once

struct _LIBSSH2_CHANNEL;
int kcssh_prepare_command(struct _LIBSSH2_CHANNEL *channel);

struct _LIBSSH2_SESSION;
int kcssh_read_idle_packet(struct _LIBSSH2_SESSION *session);

#include <stddef.h>
typedef int (*kcssh_sign_callback)(struct _LIBSSH2_SESSION *, unsigned char **, size_t *,
                                   const unsigned char *, size_t, void **);
int kcssh_userauth_publickey(struct _LIBSSH2_SESSION *session, const char *user,
                             const unsigned char *key, size_t length,
                             kcssh_sign_callback sign, void **context, int *interactive);

size_t kcssh_next_banner(struct _LIBSSH2_SESSION *session, unsigned char *buffer, size_t capacity);
