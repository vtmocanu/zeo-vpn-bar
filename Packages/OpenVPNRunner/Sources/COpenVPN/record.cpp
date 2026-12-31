#include <algorithm>
#include <cstring>
#include <string>

#include "copenvpn.h"

namespace {

// Copies the word after `label`, up to a comma or the end of the line. False
// when it is empty or too long.
template <std::size_t Size>
bool copy_word(const std::string &text, const char *label, char (&word)[Size]) {
    const auto at = text.find(label);
    if (at == std::string::npos) return false;
    const auto start = at + std::strlen(label);
    const std::string found = text.substr(start, text.find_first_of(",\r\n", start) - start);
    if (found.empty() || found.size() >= Size) return false;
    std::memcpy(word, found.c_str(), found.size() + 1);
    return true;
}

// Copies the word in brackets that starts at `start`, as much as fits. The place
// of the closing bracket.
template <std::size_t Size>
std::size_t copy_argument(const std::string &text, std::size_t start, char (&word)[Size]) {
    const auto end = std::min(text.find(']', start), text.size());
    const auto count = std::min(end - start, Size - 1);
    std::memcpy(word, text.data() + start, count);
    word[count] = 0;
    return end;
}

} // namespace

bool copenvpn_unread_route_read(copenvpn_unread_route *route, const char *line) {
    const std::string text(line);
    const bool is_ipv4 = text.compare(0, 28, "exception parsing IPv4 route") == 0;
    if (!is_ipv4 && text.compare(0, 28, "exception parsing IPv6 route") != 0) return false;
    *route = copenvpn_unread_route{};
    route->is_ipv6 = !is_ipv4;
    // Wherever it stands: with a word missing before it the place is another.
    route->excluded = text.find("[net_gateway]") != std::string::npos;
    // Behind the name of the option.
    const auto first = text.find("] [");
    if (first == std::string::npos) return true;
    const auto end = copy_argument(text, first + 3, route->address);
    if (!is_ipv4 || text.compare(end, 3, "] [") != 0) return true;
    copy_argument(text, end + 3, route->mask);
    // The library does not mark a bracket that is part of a word, so only the
    // whole form counts here, without any bracket inside. One word written as
    // "name] [mask" still looks like two. Only the server can send that, and it
    // could leave the exclusion out just as well.
    const std::string words = std::string("[route] [") + route->address + "] [" + route->mask + "] [net_gateway]";
    const auto start = text.find("[route]");
    if (start != 30 || text.compare(start, words.size(), words) != 0) return true;
    if (std::strchr(route->address, '[') != nullptr || std::strchr(route->mask, '[') != nullptr) return true;
    auto rest = start + words.size();
    if (text.compare(rest, 2, " [") == 0) {
        const auto close = text.find(']', rest);
        if (close == std::string::npos || text.find('[', rest + 2) < close) return true;
        rest = close + 1;
    }
    route->plain = text.compare(rest, 3, " : ") == 0;
    return true;
}

void copenvpn_record_clear(copenvpn_record *record) { *record = copenvpn_record{}; }

bool copenvpn_record_read(copenvpn_record *record, const char *line) {
    const std::string text(line);
    if (text.compare(0, 17, "PROTOCOL OPTIONS:") != 0) return false;
    copenvpn_record read{};
    read.complete = copy_word(text, "\n  data channel: cipher ", read.cipher);
    // These two are named only when they are in use. A name that is there but
    // cannot be read makes the record useless.
    for (const char *label : {", digest ", "\n  compress: "}) {
        if (text.find(label) == std::string::npos) continue;
        const bool copied = label[0] == ',' ? copy_word(text, label, read.digest) : copy_word(text, label, read.compression);
        read.complete = read.complete && copied;
    }
    *record = read;
    return true;
}

bool copenvpn_record_take(copenvpn_record *record, copenvpn_record *taken) {
    *taken = *record;
    copenvpn_record_clear(record);
    record->taken = true;
    return taken->complete;
}

bool copenvpn_record_begin(const copenvpn_record *record) { return !record->taken; }
