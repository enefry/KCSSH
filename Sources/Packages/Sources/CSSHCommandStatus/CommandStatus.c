#include "CSSHCommandStatus.h"

// The pinned CSSH2 package exports the include directory. Use its matching
// source header here only, never a copied struct layout or an offset.
#define LIBSSH2_OPENSSL
#define HAVE_SYS_SOCKET_H
#define HAVE_SYS_UIO_H
#define HAVE_INTTYPES_H
#define HAVE_UNISTD_H
#include <../src/libssh2_priv.h>
#include <../src/transport.h>

#if LIBSSH2_VERSION_NUM != 0x010b01
#error "Recheck publickey reply lifetime, exit-status presence and idle session reads before updating this adapter"
#endif

// libssh2 1.11.1 initializes exit_status to zero, indistinguishable from a
// successful command. Set a marker on this fresh, worker-owned channel before
// exec. Only a received exit-status should replace it. Treat INT_MIN itself
// conservatively as unknown, never as a successful or retryable command.
int kcssh_prepare_command(LIBSSH2_CHANNEL *channel) {
    channel->exit_status = INT_MIN;
    return libssh2_channel_get_exit_status(channel) == INT_MIN;
}

// There is no channel to read on an idle tunnel. Let the pinned library
// process one packet, including server keepalives and key re-exchange.
int kcssh_read_idle_packet(LIBSSH2_SESSION *session) {
    return _libssh2_transport_read(session);
}

// RFC 4252 section 5.1. Only an explicit partial success can start a second
// factor. Never probe with "none" or retry a rejected key.
static int needs_interactive(const unsigned char *data, size_t length) {
    if(length < 6 || data[0] != SSH_MSG_USERAUTH_FAILURE ||
       _libssh2_ntohu32(data + 1) != length - 6 || data[length - 1] != 1)
        return 0;
    const char method[] = "keyboard-interactive";
    const unsigned char *end = data + length - 1;
    for(const unsigned char *p = data + 5; p < end;) {
        const unsigned char *comma = memchr(p, ',', end - p);
        const unsigned char *next = comma ? comma : end;
        if(next - p == sizeof(method) - 1 && !memcmp(p, method, sizeof(method) - 1))
            return 1;
        if(!comma) break;
        p = comma + 1;
    }
    return 0;
}

struct auth_observer {
    LIBSSH2_SESSION *session;
    LIBSSH2_FREE_FUNC((*release));
    int interactive;
};

// 1.11.1 frees the signed reply in state sent3, then clears the pointer
// and reports -19 for both rejection and partial success. Inspect only that
// live packet, before forwarding to the original allocator.
static LIBSSH2_FREE_FUNC(observe_reply) {
    struct auth_observer *observer = *abstract;
    LIBSSH2_SESSION *session = observer->session;
    if(ptr && session->userauth_pblc_state == libssh2_NB_state_sent3 &&
       ptr == session->userauth_pblc_data)
        observer->interactive = needs_interactive(ptr, session->userauth_pblc_data_len);
    observer->release(ptr, abstract);
}

int kcssh_userauth_publickey(LIBSSH2_SESSION *session, const char *user,
                             const unsigned char *key, size_t length,
                             kcssh_sign_callback sign, void **context, int *interactive) {
    // KCSSH owns a blocking session with default allocators and no abstract.
    // The sign callback uses a separate context. Never share state across hops.
    *interactive = 0;
    if(session->abstract || !libssh2_session_get_blocking(session))
        return LIBSSH2_ERROR_INVAL;
    struct auth_observer observer = { session, session->free, 0 };
    session->abstract = &observer;
    session->free = observe_reply;
    int rc = libssh2_userauth_publickey(session, user, key, length, sign, context);
    session->free = observer.release;
    session->abstract = NULL;
    *interactive = observer.interactive;
    return rc;
}

// libssh2_userauth_banner only records banners consumed by userauth_list.
// Key and password login leave these messages queued. Do not issue another
// authentication request just to see them.
#include <../src/packet.h>
size_t kcssh_next_banner(LIBSSH2_SESSION *session, unsigned char *buffer, size_t capacity) {
    unsigned char *packet = NULL;
    size_t size = 0, copied = 0;
    if(_libssh2_packet_ask(session, SSH_MSG_USERAUTH_BANNER, &packet, &size, 0, NULL, 0))
        return 0;
    if(size >= 9) {
        size_t length = _libssh2_ntohu32(packet + 1);
        if(length <= size - 9 && _libssh2_ntohu32(packet + 5 + length) == size - 9 - length) {
            copied = length < capacity ? length : capacity;
            memcpy(buffer, packet + 5, copied);
        }
    }
    LIBSSH2_FREE(session, packet);
    return copied;
}
