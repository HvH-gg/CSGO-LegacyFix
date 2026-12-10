#pragma once

namespace legacyfix {

// Filters connectionless challenge datagrams at the engine's OS send calls,
// before any client netchannel exists. The hooks stay installed until restart.
class ChallengeGuard {
public:
    bool install(bool enabled);
    bool active() const { return complete_; }
    bool has_hooks() const { return hooked_; }

private:
    bool hooked_ = false;
    bool complete_ = false;
};

}  // namespace legacyfix
