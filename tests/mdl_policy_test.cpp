#include "mdl_policy.h"

#include <array>
#include <cstdint>
#include <cstdio>

int main() {
    int failures = 0;
    auto check = [&](const char* name, bool actual, bool expected) {
        if (actual != expected) {
            std::fprintf(stderr, "%s: expected %d, got %d\n", name, expected, actual);
            ++failures;
        }
    };
    std::array<std::uint8_t, 0x194> header{};
    header[0] = 'I'; header[1] = 'D'; header[2] = 'S'; header[3] = 'T';
    check("zero index", legacyfix::safe_mdl_header(header.data(), header.size(), 0x194), true);
    check("zero index classified safe", legacyfix::classify_mdl_header(header.data(), header.size(), 0x194)
          == legacyfix::MdlHeaderState::Safe, true);
    header[0x190] = 0xe0; header[0x191] = 0x01;
    check("last in bounds", legacyfix::safe_mdl_header(header.data(), header.size(), 0x214), true);
    check("one byte past", legacyfix::safe_mdl_header(header.data(), header.size(), 0x213), false);
    check("one byte past classified dangerous",
          legacyfix::classify_mdl_header(header.data(), header.size(), 0x213)
          == legacyfix::MdlHeaderState::Dangerous, true);
    header[0x193] = 0xff;
    check("negative index", legacyfix::safe_mdl_header(header.data(), header.size(), 0x100000), false);
    header[0x193] = 0;
    check("short header", legacyfix::safe_mdl_header(header.data(), 0x193, 0x214), false);
    check("short header classified unverified",
          legacyfix::classify_mdl_header(header.data(), 0x193, 0x214)
          == legacyfix::MdlHeaderState::Unverifiable, true);
    header[0] = 'X';
    check("wrong magic", legacyfix::safe_mdl_header(header.data(), header.size(), 0x214), false);
    check("wrong magic classified unverified",
          legacyfix::classify_mdl_header(header.data(), header.size(), 0x214)
          == legacyfix::MdlHeaderState::Unverifiable, true);
    check("valid path", legacyfix::safe_mdl_path("models/player/foo.MDL"), true);
    check("Source backslash path", legacyfix::safe_mdl_path("models\\Gibs\\wood_gib01e.mdl"), true);
    check("traversal", legacyfix::safe_mdl_path("models/../foo.mdl"), false);
    check("backslash traversal", legacyfix::safe_mdl_path("models\\..\\foo.mdl"), false);
    check("mixed traversal", legacyfix::safe_mdl_path("models/..\\foo.mdl"), false);
    check("absolute", legacyfix::safe_mdl_path("/models/foo.mdl"), false);
    check("UNC-style absolute", legacyfix::safe_mdl_path("\\\\models\\foo.mdl"), false);
    check("other file", legacyfix::is_mdl_path("models/foo.vtx"), false);
    return failures ? 1 : 0;
}
