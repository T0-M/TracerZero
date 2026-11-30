#pragma once
#include <condition_variable>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "net/http.hpp"

// Scriptable HttpClient for tests.
class FakeHttp : public tz::HttpClient {
public:
    std::function<tz::HttpResponse(const tz::HttpRequest&)> on_get;
    std::function<tz::HttpResponse(const tz::HttpRequest&, const std::string&)> on_post;
    std::vector<std::string> post_bodies() {
        std::lock_guard<std::mutex> lk(mu_);
        return bodies_;
    }
    // For downloads: return status and the file to copy into place.
    std::function<std::pair<long, std::string>(const tz::HttpRequest&)> on_download;

    std::vector<tz::HttpRequest> requests() {
        std::lock_guard<std::mutex> lk(mu_);
        return reqs_;
    }

    tz::HttpResponse get(const tz::HttpRequest& req) override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            reqs_.push_back(req);
        }
        return on_get ? on_get(req) : tz::HttpResponse{404, "", ""};
    }

    tz::HttpResponse post(const tz::HttpRequest& req, const std::string& body, const std::string&) override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            reqs_.push_back(req);
            bodies_.push_back(body);
        }
        return on_post ? on_post(req, body) : tz::HttpResponse{404, "", ""};
    }

    tz::HttpResponse download(const tz::HttpRequest& req, const std::string& path, tz::ProgressFn progress,
                              const std::atomic<bool>*) override {
        {
            std::lock_guard<std::mutex> lk(mu_);
            reqs_.push_back(req);
        }
        tz::HttpResponse r;
        auto [status, src] = on_download ? on_download(req) : std::make_pair(404L, std::string());
        r.status = status;
        if (r.ok()) {
            std::ifstream in(src, std::ios::binary);
            std::ofstream out(path, std::ios::binary);
            out << in.rdbuf();
            if (progress) progress(100, 100);
        }
        return r;
    }

private:
    std::mutex mu_;
    std::vector<tz::HttpRequest> reqs_;
    std::vector<std::string> bodies_;
};
