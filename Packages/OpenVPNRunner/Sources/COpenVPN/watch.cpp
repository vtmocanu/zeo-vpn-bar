#include "copenvpn.h"

void copenvpn_watch_connected(copenvpn_watch *watch) { watch->is_used = watch->is_due = false; }

bool copenvpn_watch_look(copenvpn_watch *watch, const copenvpn_look *look) {
    // The surest sign of the server, whatever the clock says.
    if (look->delivered != watch->delivered) {
        watch->delivered = look->delivered;
        watch->has_reconnected = false;
        copenvpn_watch_connected(watch);
    }
    // Another time, not a later one: the clock can be set back. And only with a
    // new packet, because a clock that is set changes the time of an old one.
    if (look->received != watch->received && look->heard_at != 0) {
        const long long difference = look->heard_at - watch->heard_at;
        if (difference > COPENVPN_SAME_PACKET || difference < -COPENVPN_SAME_PACKET) {
            watch->heard_at = look->heard_at;
            watch->is_used = watch->is_due = false;
        }
    }
    watch->received = look->received;
    // Both in one look: which came first is not known, so the packet that was
    // sent counts as unanswered. If that is wrong, the wait below shows it.
    if (look->sent != watch->sent) {
        watch->sent = look->sent;
        if (!watch->is_used) {
            watch->is_used = true;
            watch->used_since = look->now;
        } else if (!watch->is_due && !watch->has_reconnected && look->now - watch->used_since >= look->limit) {
            watch->is_due = true;
            watch->due_since = look->now;
        }
    }
    if (!watch->is_due || look->now - watch->due_since < look->last_wait) return false;
    copenvpn_watch_connected(watch);
    watch->has_reconnected = true;
    return true;
}
