#include "copenconnect_shim.h"
#include <pthread.h>
#include <unistd.h>
#include <errno.h>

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

int copenconnect_cancel(int command_pipe)
{
    char byte = OC_CMD_CANCEL;
    ssize_t result;
    do { result = write(command_pipe, &byte, 1); } while (result < 0 && errno == EINTR);
    if (result == 1 || (result < 0 && errno == EAGAIN)) return 0;
    return result == 0 ? -EIO : -errno;
}

static void discard_progress(void *context, int level, const char *format, ...)
{
    (void)context;
    (void)level;
    (void)format;
}

struct openconnect_info *copenconnect_new(
    const char *useragent, openconnect_validate_peer_cert_vfn validate,
    openconnect_process_auth_form_vfn form, void *context)
{
    if (copenconnect_initialize() != 0) return NULL;
    return openconnect_vpninfo_new(useragent, validate, NULL, form,
                                  discard_progress, context);
}
