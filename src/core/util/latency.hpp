#pragma once
#include <array>
#include <cstdint>

namespace tz {

// Latency colour buckets used for map segments and list markers.
// Bucket 0..2 are "below threshold[i]", bucket 3 is everything above.
enum class LatencyBucket : uint8_t { Good = 0, Ok = 1, Slow = 2, Bad = 3, Unknown = 255 };

struct LatencyThresholds {
    std::array<double, 3> ms{50.0, 150.0, 250.0};
};

LatencyBucket bucket_for(double rtt_ms, const LatencyThresholds& t);

// Colour for a segment ending at `hop_ms`. In delta mode the increase over
// the previous responding hop is used instead of the absolute RTT.
LatencyBucket segment_bucket(double hop_ms, double prev_ms, bool delta_mode,
                             const LatencyThresholds& t);

// 0xRRGGBB colours per palette. Palette 0 = default, 1 = colour-blind safe.
uint32_t bucket_rgb(LatencyBucket b, int palette = 0);

}  // namespace tz
