#include "util/stats.hpp"

#include <cmath>

namespace tz {

void RttStats::add_sample(double ms) {
    ++sent_;
    ++recv_;
    if (recv_ == 1) {
        min_ = max_ = mean_ = ms;
        m2_ = 0;
    } else {
        if (ms < min_) min_ = ms;
        if (ms > max_) max_ = ms;
        jitter_sum_ += std::fabs(ms - last_);
        double d = ms - mean_;
        mean_ += d / recv_;
        m2_ += d * (ms - mean_);
    }
    last_ = ms;
}

double RttStats::stddev() const { return recv_ > 1 ? std::sqrt(m2_ / (recv_ - 1)) : 0.0; }

}  // namespace tz
