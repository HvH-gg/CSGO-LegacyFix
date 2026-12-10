#include "challenge_policy.h"

#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

int failures = 0;

void u32(std::vector<std::uint8_t>& out, std::uint32_t value) {
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<std::uint8_t>(value >> (i * 8)));
}

std::vector<std::uint8_t> challenge(bool encrypted, std::uint32_t public_length = 1,
                                    std::uint32_t signature_length = 1) {
    std::vector<std::uint8_t> out{0xff, 0xff, 0xff, 0xff, 'A'};
    u32(out, 0x11223344);  // challenge
    u32(out, 3);  // Steam auth
    out.insert(out.end(), 2, 0);  // legacy key size
    out.insert(out.end(), 8, 0);  // SteamID
    out.push_back(1);  // secure
    for (char c : "connect-granted") out.push_back(static_cast<std::uint8_t>(c));
    u32(out, 13700);  // protocol
    out.push_back(0);  // lobby string
    out.push_back(0);  // password
    out.insert(out.end(), 8, 0);  // cookie
    out.push_back(0);  // friends
    out.push_back(0);  // Valve
    out.push_back(encrypted ? 1 : 0);
    if (encrypted) {
        u32(out, public_length);
        out.insert(out.end(), public_length, 0);
        u32(out, signature_length);
        out.insert(out.end(), signature_length, 0);
    }
    return out;
}

void check(const char* label, const std::vector<std::uint8_t>& bytes, bool expected) {
    const bool actual = legacyfix::safe_challenge_datagram(bytes.data(), bytes.size());
    if (actual != expected) {
        std::fprintf(stderr, "%s: expected %d, got %d\n", label, expected, actual);
        ++failures;
    }
}

}  // namespace

int main() {
    check("A2S query challenge", {0xff, 0xff, 0xff, 0xff, 'A', 1, 2, 3, 4}, true);
    check("unrelated packet", {0xff, 0xff, 0xff, 0xff, 'I', 1, 2, 3, 4}, true);
    check("normal unencrypted connect challenge", challenge(false), true);
    check("normal encrypted connect challenge", challenge(true), true);
    check("maximum key lengths", challenge(true, 1024, 1024), true);
    check("oversized public key", challenge(true, 1025, 1), false);
    check("oversized signature", challenge(true, 1, 1025), false);
    auto short_key = challenge(true);
    short_key.pop_back();
    check("truncated signature", short_key, false);
    auto malformed = challenge(true);
    malformed[5 + 8] = 1;
    check("legacy Steam key size", malformed, false);
    check("truncated connection challenge", {0xff, 0xff, 0xff, 0xff, 'A', 1}, false);
    if (failures) return 1;
    std::puts("challenge policy tests passed");
}
