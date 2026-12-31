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

} // namespace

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
