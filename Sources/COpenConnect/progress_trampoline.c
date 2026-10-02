#include "copenconnect_shim.h"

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
    return openconnect_vpninfo_new(useragent, validate, NULL, form,
                                  discard_progress, context);
}
