#include "copenconnect_shim.h"
#include <pthread.h>
#include <unistd.h>
#include <errno.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdarg.h>
#include <string.h>

/* libxml2's public initialization ABI (parser.h). A declaration avoids an
 * additional SDK header-search setting; libxml2 is already linked. */
extern void xmlInitParser(void);

static pthread_once_t initialization_once = PTHREAD_ONCE_INIT;
static int initialization_result;

static void initialize_libraries(void)
{
    initialization_result = openconnect_init_ssl();
    if (initialization_result == 0) xmlInitParser();
}

int copenconnect_initialize(void)
{
    int result = pthread_once(&initialization_once, initialize_libraries);
    return result == 0 ? initialization_result : -result;
}

static int write_command(int command_pipe, char byte)
{
    ssize_t result;
    do { result = write(command_pipe, &byte, 1); } while (result < 0 && errno == EINTR);
    if (result == 1) return 0;
    return result == 0 ? -EIO : -errno;
}

int copenconnect_cancel(int command_pipe)
{
    /* A full pipe already holds a command that ends the wait. */
    int result = write_command(command_pipe, OC_CMD_CANCEL);
    return result == -EAGAIN ? 0 : result;
}

int copenconnect_pause(int command_pipe) { return write_command(command_pipe, OC_CMD_PAUSE); }

struct runner_callbacks {
    void *context;
    copenconnect_progress_class_vfn progress;
    int command_pipe;
};

void *copenconnect_callback_context(void *callbacks)
{
    return callbacks ? ((struct runner_callbacks *)callbacks)->context : NULL;
}

void copenconnect_free(struct openconnect_info *vpn, void *opaque)
{
    struct runner_callbacks *callbacks = opaque;
    /* Only fully initialized instances may enter the library destructor. */
    if (!vpn || !callbacks || callbacks->command_pipe < 0) return;
    openconnect_vpninfo_free(vpn);
    free(callbacks);
}

int copenconnect_classify_format(const char *format)
{
    if (!format) return COPENCONNECT_UNCLASSIFIED;
    if (!strcmp(format, "Failed to connect to %s%s%s:%s: %s\n") ||
        !strcmp(format, "Failed to reconnect to host %s: %s\n") ||
        !strcmp(format, "Failed to connect to host %s\n")) return COPENCONNECT_CONNECT_FAILED;
    if (!strcmp(format, "SSL connection failure due to fatal alert: %s\n") ||
        !strcmp(format, "SSL connection failure: %s\n")) return COPENCONNECT_TLS_FAILED;
    if (!strcmp(format, "SAML %s authentication is required via %s\n") ||
        !strcmp(format, "No SSO handler\n")) return COPENCONNECT_SAML_REQUIRED;
    if (!strcmp(format, "Attempting to connect to server %s%s%s:%s\n") ||
        !strcmp(format, "sleep %ds, remaining timeout %ds\n")) return COPENCONNECT_RECONNECTING;
    /* Printed before each new HTTPS session handshake. A reconnect to the
     * cached peer address prints neither message above unless an attempt
     * fails; GlobalProtect also opens sessions for HIP checks. */
    if (!strcmp(format, "SSL negotiation with %s\n")) return COPENCONNECT_TLS_NEGOTIATION;
    /* The four causes of a GlobalProtect TLS tunnel reconnect, each printed
     * right before it. A HIP check prints none of them. */
    if (!strcmp(format, "GPST Dead Peer Detection detected dead peer!\n") ||
        !strcmp(format, "GlobalProtect rekey due\n") ||
        !strcmp(format, "Read error on %s session: %s\n") ||
        !strcmp(format, "Write error on %s session: %s\n")) return COPENCONNECT_RECONNECT_DUE;
    if (!strcmp(format, "Reconnect gave different Legacy IP address (%s != %s)\n") ||
        !strcmp(format, "Reconnect gave different Legacy IP netmask (%s != %s)\n") ||
        !strcmp(format, "Reconnect gave different IPv6 address (%s != %s)\n") ||
        !strcmp(format, "Reconnect gave different IPv6 netmask (%s != %s)\n")) return COPENCONNECT_IP_CHANGED;
    if (!strcmp(format, "Cookie is no longer valid, ending session\n")) return COPENCONNECT_SESSION_REJECTED;
    if (!strcmp(format, "Got inappropriate HTTP CONNECT response: %s\n")) return COPENCONNECT_CONNECT_RESPONSE;
    return COPENCONNECT_UNCLASSIFIED;
}

void copenconnect_progress(void *opaque, int level, const char *format, ...)
{
    (void)level;
    struct runner_callbacks *callbacks = opaque;
    int message_class = copenconnect_classify_format(format);
    if (message_class == COPENCONNECT_UNCLASSIFIED) return;
    char buffer[1024];
    va_list arguments;
    va_start(arguments, format);
    (void)vsnprintf(buffer, sizeof(buffer), format, arguments);
    va_end(arguments);
    if (message_class == COPENCONNECT_CONNECT_RESPONSE) {
        const char *response = "Got inappropriate HTTP CONNECT response: HTTP/1.1 401 ";
        message_class = !strncmp(buffer, response, strlen(response)) ?
            COPENCONNECT_SESSION_REJECTED : COPENCONNECT_UNCLASSIFIED;
    }
    /* A fixed class is the allowlisted, redacted representation. No argument
     * or truncated formatted text crosses the callback boundary. */
    if (callbacks->progress) callbacks->progress(opaque, message_class);
    memset_s(buffer, sizeof(buffer), 0, sizeof(buffer));
}

struct openconnect_info *copenconnect_new(
    const char *useragent, openconnect_validate_peer_cert_vfn validate,
    openconnect_process_auth_form_vfn form, copenconnect_progress_class_vfn progress,
    void *context, void **output, int *command_pipe)
{
    *output = NULL;
    *command_pipe = -1;
    if (copenconnect_initialize() != 0) return NULL;
    struct runner_callbacks *callbacks = calloc(1, sizeof(*callbacks));
    if (!callbacks) return NULL;
    callbacks->context = context;
    callbacks->progress = progress;
    callbacks->command_pipe = -1;
    struct openconnect_info *vpn = openconnect_vpninfo_new(useragent, validate, NULL, form,
                                                        copenconnect_progress, callbacks);
    if (!vpn) { free(callbacks); return NULL; }
    int pipe = openconnect_setup_cmd_pipe(vpn);
    if (pipe < 0) {
        /* OpenConnect 9.21 library.c:53,193-198 leaves cmd_fd_write at zero;
         * library.c:778-780 then closes fd 0 on free. Do not invoke that
         * destructor after failed setup. Deliberately leak this incomplete
         * instance/callbacks; the single-attempt runner terminates on NULL. */
        return NULL;
    }
    callbacks->command_pipe = pipe;
    *command_pipe = pipe;
    *output = callbacks;
    return vpn;
}
