#pragma once

#include <cstddef>
#include <cstdint>

namespace legacyfix {

// Validates the protobuf payload of the server messages that carry
// attacker-controlled fields used by the legacy client parsers or request a
// client file upload. A false result
// means the complete message must be dropped before it reaches any client.
bool safe_outgoing_message(int type, const std::uint8_t* payload, std::size_t length);

struct StreamInspection {
    bool framed = false;
    bool safe = true;
    unsigned inspected_types = 0;
    int rejected_type = 0;
};

// Parses a byte-aligned stream of [message type][payload size][payload] protobuf
// frames, as passed to INetChannel::SendData during signon. An unframed buffer
// is reported separately so the caller can avoid treating arbitrary data as a
// malformed net message.
StreamInspection inspect_outgoing_stream(const std::uint8_t* data, std::size_t length,
                                         bool enforce_download_url = true);

}  // namespace legacyfix
