#pragma once
#include <cstdint>

namespace tz {

// Running RTT statistics for a hop (Welford for variance; jitter is the
// mean absolute difference between consecutive samples, as in RFC 3550).
class RttStats {
public:
    void add_sample(double ms);
    void add_loss() { ++sent_; }

    uint32_t sent() const { return sent_; }
    uint32_t received() const { return recv_; }
    double loss_pct() const { return sent_ ? 100.0 * (sent_ - recv_) / sent_ : 0.0; }
    double min() const { return recv_ ? min_ : -1; }
    double max() const { return recv_ ? max_ : -1; }
    double avg() const { return recv_ ? mean_ : -1; }
    double last() const { return recv_ ? last_ : -1; }
    double stddev() const;
    double jitter() const { return recv_ > 1 ? jitter_sum_ / (recv_ - 1) : 0.0; }

private:
    uint32_t sent_ = 0, recv_ = 0;
    double min_ = 0, max_ = 0, mean_ = 0, m2_ = 0, last_ = 0, jitter_sum_ = 0;
};

}  // namespace tz
