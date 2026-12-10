#include "patch/registry.h"

#include "patches/listenevents_mask_count.h"
#include "sys/log.h"

namespace csgopatch {

PatchRegistry PatchRegistry::with_server_patches() {
    PatchRegistry registry;
    // Fixes for bugs parsed by the server process (a malicious or relayed client
    // -> server message). Shipped in the dedicated-server plugin.
    registry.add(make_listenevents_mask_count_patch());
    return registry;
}

void PatchRegistry::add(std::unique_ptr<IPatch> patch) {
    if (patch) patches_.push_back(std::move(patch));
}

ApplySummary PatchRegistry::apply_all() {
    ApplySummary summary;
    for (const auto& patch : patches_) {
        ApplyResult result = patch->apply();
        const char* id = patch->id().data();
        const char* detail = result.detail.c_str();
        summary.outcomes.push_back({std::string(patch->id()), result.status});
        switch (result.status) {
            case ApplyStatus::Applied:
                ++summary.applied;
                Log::info("patch '%s' applied: %s", id, detail);
                break;
            case ApplyStatus::AlreadyApplied:
                ++summary.already;
                Log::info("patch '%s' already applied: %s", id, detail);
                break;
            case ApplyStatus::NotApplicable:
                ++summary.not_applicable;
                Log::warn("patch '%s' not applicable: %s", id, detail);
                break;
            case ApplyStatus::Failed:
                ++summary.failed;
                Log::error("patch '%s' FAILED: %s", id, detail);
                break;
        }
    }
    Log::info("apply_all done: %d applied, %d already, %d n/a, %d failed",
              summary.applied, summary.already, summary.not_applicable, summary.failed);
    return summary;
}

}  // namespace csgopatch
