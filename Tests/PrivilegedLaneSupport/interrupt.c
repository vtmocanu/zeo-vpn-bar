#include "PrivilegedLaneSupport.h"

/* A caught, harmless disposition suppresses default termination while the
 * dispatch signal source requests cleanup. No library calls in the handler. */
void zeovpn_lane_signal_noop(int number) { (void)number; }
