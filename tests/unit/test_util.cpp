#include "tz_test.hpp"
#include "util/latency.hpp"
#include "util/stats.hpp"

using namespace tz;

TEST(latency_buckets_default_thresholds) {
    LatencyThresholds t;
    CHECK(bucket_for(0, t) == LatencyBucket::Good);
    CHECK(bucket_for(49.9, t) == LatencyBucket::Good);
    CHECK(bucket_for(50, t) == LatencyBucket::Ok);
    CHECK(bucket_for(149, t) == LatencyBucket::Ok);
    CHECK(bucket_for(150, t) == LatencyBucket::Slow);
    CHECK(bucket_for(250, t) == LatencyBucket::Bad);
    CHECK(bucket_for(9999, t) == LatencyBucket::Bad);
    CHECK(bucket_for(-1, t) == LatencyBucket::Unknown);
}

TEST(latency_delta_mode_uses_increase) {
    LatencyThresholds t;
    // 158 ms absolute is "slow", but only +8 ms over the previous hop.
    CHECK(segment_bucket(158, 150, false, t) == LatencyBucket::Slow);
    CHECK(segment_bucket(158, 150, true, t) == LatencyBucket::Good);
    // A drop in latency never goes negative.
    CHECK(segment_bucket(20, 40, true, t) == LatencyBucket::Good);
    CHECK(segment_bucket(-1, 40, true, t) == LatencyBucket::Unknown);
}

TEST(latency_top_bucket_is_not_red) {
    // The red ring means "flagged by VirusTotal", so no latency colour may be pure red.
    for (int p = 0; p < 2; ++p)
        for (int b = 0; b < 4; ++b) CHECK(bucket_rgb(LatencyBucket(b), p) != 0xFF0000u);
    CHECK_EQ(bucket_rgb(LatencyBucket::Bad, 0), 0xE846E6u);
}

TEST(rtt_stats) {
    RttStats s;
    CHECK_EQ(s.avg(), -1.0);
    s.add_sample(10);
    s.add_sample(20);
    s.add_loss();
    s.add_sample(30);
    CHECK_EQ(s.sent(), 4u);
    CHECK_EQ(s.received(), 3u);
    CHECK_NEAR(s.loss_pct(), 25.0, 1e-9);
    CHECK_NEAR(s.min(), 10, 1e-9);
    CHECK_NEAR(s.max(), 30, 1e-9);
    CHECK_NEAR(s.avg(), 20, 1e-9);
    CHECK_NEAR(s.stddev(), 10, 1e-9);
    CHECK_NEAR(s.jitter(), 10, 1e-9);
    CHECK_NEAR(s.last(), 30, 1e-9);
}
