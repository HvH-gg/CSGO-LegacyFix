#include "egress_policy.h"

#include <cstdint>
#include <cstring>

namespace legacyfix {
namespace {

struct Field {
    std::uint32_t number = 0;
    std::uint32_t wire = 0;
    std::uint64_t value = 0;
    const std::uint8_t* bytes = nullptr;
    std::size_t length = 0;
};

bool varint(const std::uint8_t*& p, const std::uint8_t* end, std::uint64_t& value) {
    value = 0;
    for (unsigned i = 0; i < 10 && p < end; ++i) {
        const auto byte = *p++;
        if (i == 9 && byte > 1) return false;
        value |= std::uint64_t(byte & 0x7f) << (7 * i);
        if ((byte & 0x80) == 0) return true;
    }
    return false;
}

bool field(const std::uint8_t*& p, const std::uint8_t* end, Field& out) {
    std::uint64_t tag;
    if (!varint(p, end, tag) || tag == 0 || (tag >> 3) > 0x1fffffff) return false;
    out = {};
    out.number = static_cast<std::uint32_t>(tag >> 3);
    out.wire = static_cast<std::uint32_t>(tag & 7);
    switch (out.wire) {
        case 0: return varint(p, end, out.value);
        case 1:
            if (end - p < 8) return false;
            p += 8;
            return true;
        case 2: {
            std::uint64_t length;
            if (!varint(p, end, length) || length > static_cast<std::uint64_t>(end - p)) return false;
            out.bytes = p;
            out.length = static_cast<std::size_t>(length);
            p += out.length;
            return true;
        }
        case 5:
            if (end - p < 4) return false;
            p += 4;
            return true;
        default: return false;
    }
}

bool ascii_equal(const Field& f, const char* text) {
    const auto length = std::strlen(text);
    if (f.wire != 2 || f.length != length) return false;
    for (std::size_t i = 0; i < length; ++i) {
        auto ch = f.bytes[i];
        if (ch >= 'A' && ch <= 'Z') ch += 'a' - 'A';
        if (ch != static_cast<std::uint8_t>(text[i])) return false;
    }
    return true;
}

bool valid_class(const std::uint8_t* data, std::size_t length) {
    const auto* p = data;
    const auto* end = p + length;
    while (p < end) {
        Field f;
        if (!field(p, end, f)) return false;
        // CSVCMsg_ClassInfo.class_t.class_id is signed int32. Negative ids
        // pass the old client's signed upper-bound check and index backwards.
        if (f.number == 1 && (f.wire != 0 || f.value > INT32_MAX)) return false;
    }
    return true;
}

bool valid_class_info(const std::uint8_t* data, std::size_t length) {
    const auto* p = data;
    const auto* end = p + length;
    while (p < end) {
        Field f;
        if (!field(p, end, f)) return false;
        if (f.number == 2 && (f.wire != 2 || !valid_class(f.bytes, f.length))) return false;
    }
    return true;
}

bool valid_file_response(const std::uint8_t* data, std::size_t length) {
    // net_File is bidirectional. On a client, a server message with deny=false
    // asks the client to upload the named local file. This plugin never needs
    // to ask clients for files; retain only the deny response form.
    const auto* p = data;
    const auto* end = p + length;
    bool denied = false;
    while (p < end) {
        Field f;
        if (!field(p, end, f)) return false;
        if (f.number == 4) {
            if (f.wire != 0 || f.value != 1) return false;
            denied = true;
        }
    }
    return denied;
}

bool valid_cvar(const std::uint8_t* data, std::size_t length) {
    const auto* p = data;
    const auto* end = p + length;
    bool download_url = false;
    bool nonempty_value = false;
    bool dictionary_name = false;
    while (p < end) {
        Field f;
        if (!field(p, end, f)) return false;
        if (f.number == 1) {
            if (f.wire != 2) return false;
            download_url |= ascii_equal(f, "sv_downloadurl");
        } else if (f.number == 2) {
            if (f.wire != 2) return false;
            nonempty_value |= f.length != 0;
        } else if (f.number == 3) {
            if (f.wire != 0) return false;
            dictionary_name = true;
        }
    }
    // A dictionary index hides the name; an unknown name might be sv_downloadurl.
    return !dictionary_name && !(download_url && nonempty_value);
}

bool valid_cvars(const std::uint8_t* data, std::size_t length) {
    const auto* p = data;
    const auto* end = p + length;
    while (p < end) {
        Field f;
        if (!field(p, end, f)) return false;
        if (f.number == 1 && (f.wire != 2 || !valid_cvar(f.bytes, f.length))) return false;
    }
    return true;
}

bool valid_set_convar(const std::uint8_t* data, std::size_t length) {
    const auto* p = data;
    const auto* end = p + length;
    while (p < end) {
        Field f;
        if (!field(p, end, f)) return false;
        if (f.number == 1 && (f.wire != 2 || !valid_cvars(f.bytes, f.length))) return false;
    }
    return true;
}

bool valid_split_screen(const std::uint8_t* data, std::size_t length) {
    const auto* p = data;
    const auto* end = p + length;
    while (p < end) {
        Field f;
        if (!field(p, end, f)) return false;
        if (f.number == 2 && (f.wire != 0 || f.value >= 2)) return false;
    }
    return true;
}

bool valid_voice_init(const std::uint8_t* data, std::size_t length) {
    const auto* p = data;
    const auto* end = p + length;
    bool celt = false;
    bool invalid_celt_version = false;
    while (p < end) {
        Field f;
        if (!field(p, end, f)) return false;
        if (f.number == 2) {
            if (f.wire != 2) return false;
            // The vulnerable table is in vaudio_celt; other codecs can have
            // their own version scheme.
            celt |= ascii_equal(f, "vaudio_celt");
        }
        if (f.number == 3) {
            if (f.wire != 0) return false;
            // A negative int32 is encoded as a ten-byte uint64 varint.
            if (f.value > INT32_MAX) return false;
            invalid_celt_version |= f.value >= 4;
        }
    }
    return !celt || !invalid_celt_version;
}

bool valid_create_string_table(const std::uint8_t* data, std::size_t length) {
    const auto* p = data;
    const auto* end = p + length;
    bool decal = false;
    bool excess = false;
    while (p < end) {
        Field f;
        if (!field(p, end, f)) return false;
        if (f.number == 1) {
            if (f.wire != 2) return false;
            decal |= ascii_equal(f, "decalprecache");
        }
        if (f.number == 2 || f.number == 3) {
            if (f.wire != 0) return false;
            excess |= f.value > 512;
        }
    }
    return !decal || !excess;
}

}  // namespace

bool safe_outgoing_message(int type, const std::uint8_t* payload, std::size_t length) {
    if (!payload && length != 0) return false;
    if (!payload) payload = reinterpret_cast<const std::uint8_t*>("");
    switch (type) {
        case 2: return valid_file_response(payload, length);
        case 6: return valid_set_convar(payload, length);
        case 10: return valid_class_info(payload, length);
        case 12: return valid_create_string_table(payload, length);
        case 14: return valid_voice_init(payload, length);
        case 22: return valid_split_screen(payload, length);
        default: return true;
    }
}

StreamInspection inspect_outgoing_stream(const std::uint8_t* data, std::size_t length,
                                         bool enforce_download_url) {
    if (!data || length == 0) return {};
    const auto* at = data;
    const auto* end = data + length;
    StreamInspection result;
    while (at < end) {
        std::uint64_t type, payload_size;
        if (!varint(at, end, type) || !varint(at, end, payload_size) ||
            payload_size > static_cast<std::uint64_t>(end - at))
            return {};
        if (type == 2 || (enforce_download_url && type == 6) || type == 10 ||
            type == 12 || type == 14 || type == 22) {
            const int message_type = static_cast<int>(type);
            result.inspected_types |= 1u << message_type;
            if (!safe_outgoing_message(message_type, at, static_cast<std::size_t>(payload_size))) {
                result.framed = true;
                result.safe = false;
                result.rejected_type = message_type;
                return result;
            }
        }
        at += static_cast<std::size_t>(payload_size);
    }
    result.framed = true;
    return result;
}

}  // namespace legacyfix
