#include "egress_policy.h"

#include <cstdint>
#include <cstdio>
#include <initializer_list>

namespace {

int failures = 0;

void check(const char* name, int type, std::initializer_list<std::uint8_t> bytes, bool expected) {
    const auto actual = legacyfix::safe_outgoing_message(type, bytes.begin(), bytes.size());
    if (actual != expected) {
        std::fprintf(stderr, "%s: expected %d, got %d\n", name, expected, actual);
        ++failures;
    }
}

void check_stream(const char* name, std::initializer_list<std::uint8_t> bytes,
                  bool framed, bool safe, unsigned inspected, int rejected) {
    const auto actual = legacyfix::inspect_outgoing_stream(bytes.begin(), bytes.size());
    if (actual.framed != framed || actual.safe != safe ||
        actual.inspected_types != inspected || actual.rejected_type != rejected) {
        std::fprintf(stderr, "%s: framed=%d safe=%d mask=%u rejected=%d\n",
                     name, actual.framed, actual.safe, actual.inspected_types, actual.rejected_type);
        ++failures;
    }
}

}  // namespace

int main() {
    check("server file upload request", 2, {0x12, 0x05, 'a','.','m','d','l', 0x20, 0x00}, false);
    check("server file upload request without deny", 2, {0x12, 0x05, 'a','.','m','d','l'}, false);
    check("server file denial", 2, {0x12, 0x05, 'a','.','m','d','l', 0x20, 0x01}, true);
    check("empty download URL", 6,
          {0x0a, 0x14, 0x0a, 0x12, 0x0a, 0x0e,
           's','v','_','d','o','w','n','l','o','a','d','u','r','l', 0x12, 0x00}, true);
    check("nonempty download URL", 6,
          {0x0a, 0x15, 0x0a, 0x13, 0x0a, 0x0e,
           's','v','_','d','o','w','n','l','o','a','d','u','r','l', 0x12, 0x01, 'x'}, false);
    check("dictionary cvar name", 6, {0x0a, 0x04, 0x0a, 0x02, 0x18, 0x01}, false);
    check("class id 1", 10, {0x12, 0x02, 0x08, 0x01}, true);
    check("negative class id", 10,
          {0x12, 0x0b, 0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}, false);
    check("split slot 1", 22, {0x10, 0x01}, true);
    check("split slot 2", 22, {0x10, 0x02}, false);
    check("negative split slot", 22,
          {0x10, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}, false);
    check("CELT version 3", 14,
          {0x12, 0x0b, 'v','a','u','d','i','o','_','c','e','l','t', 0x18, 0x03}, true);
    check("CELT version 4", 14,
          {0x12, 0x0b, 'v','a','u','d','i','o','_','c','e','l','t', 0x18, 0x04}, false);
    check("decal entries 512", 12,
          {0x0a, 0x0d, 'd','e','c','a','l','p','r','e','c','a','c','h','e', 0x18, 0x80, 0x04}, true);
    check("decal entries 513", 12,
          {0x0a, 0x0d, 'd','e','c','a','l','p','r','e','c','a','c','h','e', 0x18, 0x81, 0x04}, false);
    check("other table unaffected", 12, {0x0a, 0x03, 'f','o','o', 0x18, 0x81, 0x04}, true);
    check("malformed nested class", 10, {0x12, 0x02, 0x08}, false);
    check("unrelated message", 26, {0xff}, true);
    check_stream("normal mixed stream", {0x04, 0x00, 0x16, 0x02, 0x10, 0x01},
                 true, true, 1u << 22, 0);
    check_stream("unsafe file request stream", {0x02, 0x02, 0x20, 0x00},
                 true, false, 1u << 2, 2);
    check_stream("unsafe split-screen stream", {0x16, 0x02, 0x10, 0x02},
                 true, false, 1u << 22, 22);
    check_stream("unsafe voice stream",
                 {0x0e, 0x0f, 0x12, 0x0b, 'v','a','u','d','i','o','_','c','e','l','t', 0x18, 0x04},
                 true, false, 1u << 14, 14);
    check_stream("unsafe decal stream",
                 {0x0c, 0x12, 0x0a, 0x0d, 'd','e','c','a','l','p','r','e','c','a','c','h','e', 0x18, 0x81, 0x04},
                 true, false, 1u << 12, 12);
    check_stream("malformed stream", {0x0c, 0x05, 0x0a}, false, true, 0, 0);
    const std::uint8_t fastdl_stream[] = {0x06, 0x17, 0x0a, 0x15, 0x0a, 0x13,
        0x0a, 0x0e, 's','v','_','d','o','w','n','l','o','a','d','u','r','l',
        0x12, 0x01, 'x'};
    const auto allowed_fastdl = legacyfix::inspect_outgoing_stream(
        fastdl_stream, sizeof(fastdl_stream), false);
    if (!allowed_fastdl.framed || !allowed_fastdl.safe || allowed_fastdl.inspected_types != 0)
        ++failures;
    const auto blocked_fastdl = legacyfix::inspect_outgoing_stream(
        fastdl_stream, sizeof(fastdl_stream), true);
    if (!blocked_fastdl.framed || blocked_fastdl.safe || blocked_fastdl.rejected_type != 6)
        ++failures;
    return failures ? 1 : 0;
}
