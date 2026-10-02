#ifndef COPENCONNECT_SHIM_H
#define COPENCONNECT_SHIM_H

#include "openconnect.h"

/* Initializes the libraries once, including libxml2 before concurrent auth. */
int copenconnect_initialize(void);
int copenconnect_cancel(int command_pipe);

/* Swift cannot provide a variadic progress callback. The initial auth slice
 * discards all library text, including format arguments, before Swift sees it.
 * Later message classification belongs in this C trampoline. */
struct openconnect_info *copenconnect_new(
    const char *useragent, openconnect_validate_peer_cert_vfn validate,
    openconnect_process_auth_form_vfn form, void *context);

#endif
