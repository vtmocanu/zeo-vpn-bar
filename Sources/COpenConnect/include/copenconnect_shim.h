#ifndef COPENCONNECT_SHIM_H
#define COPENCONNECT_SHIM_H

#include "openconnect.h"

/* Initializes the libraries once, including libxml2 before concurrent auth. */
int copenconnect_initialize(void);
int copenconnect_cancel(int command_pipe);
/* Breaks a blocked read of the running loop, which then closes its
 * connections and returns 0; run again, it reconnects with the same cookie.
 * 0 only when the command was written: a full pipe is -EAGAIN. */
int copenconnect_pause(int command_pipe);

enum copenconnect_message_class {
    COPENCONNECT_UNCLASSIFIED = 0,
    COPENCONNECT_CONNECT_FAILED = 1,
    COPENCONNECT_TLS_FAILED = 2,
    COPENCONNECT_SAML_REQUIRED = 3,
    COPENCONNECT_RECONNECTING = 4,
    COPENCONNECT_IP_CHANGED = 5,
    COPENCONNECT_SESSION_REJECTED = 6,
    COPENCONNECT_CONNECT_RESPONSE = 7,
    COPENCONNECT_TLS_NEGOTIATION = 8,
    COPENCONNECT_RECONNECT_DUE = 9
};
typedef void (*copenconnect_progress_class_vfn)(void *, int);
/* Classification is over exact, untranslated formats from the pinned stack.
 * Formatting stays in a fixed wipeable buffer. Only the class reaches Swift,
 * so untrusted arguments, secrets and unknown formats never become text. */
int copenconnect_classify_format(const char *format);
void copenconnect_progress(void *callbacks, int level, const char *format, ...);
void *copenconnect_callback_context(void *callbacks);
void copenconnect_free(struct openconnect_info *vpn, void *callbacks);
struct openconnect_info *copenconnect_new(
    const char *useragent, openconnect_validate_peer_cert_vfn validate,
    openconnect_process_auth_form_vfn form, copenconnect_progress_class_vfn progress,
    void *context, void **callbacks, int *command_pipe);

#endif
