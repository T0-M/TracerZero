#include "util/latency.hpp"

#include <cmath>

namespace tz {

LatencyBucket bucket_for(double rtt_ms, const LatencyThresholds& t) {
    if (!(rtt_ms >= 0.0) || std::isinf(rtt_ms)) return LatencyBucket::Unknown;
    for (size_t i = 0; i < t.ms.size(); ++i)
        if (rtt_ms < t.ms[i]) return static_cast<LatencyBucket>(i);
    return LatencyBucket::Bad;
}

LatencyBucket segment_bucket(double hop_ms, double prev_ms, bool delta_mode,
                             const LatencyThresholds& t) {
    if (!delta_mode) return bucket_for(hop_ms, t);
    if (!(hop_ms >= 0.0)) return LatencyBucket::Unknown;
    double d = (prev_ms >= 0.0) ? hop_ms - prev_ms : hop_ms;
    if (d < 0) d = 0;
    return bucket_for(d, t);
}

uint32_t bucket_rgb(LatencyBucket b, int palette) {
    // Top bucket is magenta (default) so it is never confused with the red
    // threat ring. The colour-blind palette follows Okabe-Ito.
    static const uint32_t def[4] = {0x3DDC84, 0xF0DC3C, 0xFF911E, 0xE846E6};
    static const uint32_t cb[4] = {0x56B4E9, 0xF0E442, 0xE69F00, 0xCC79A7};
    if (b == LatencyBucket::Unknown) return 0x828EA0;
    const uint32_t* p = palette == 1 ? cb : def;
    return p[static_cast<int>(b)];
}

}  // namespace tz
