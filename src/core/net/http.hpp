#pragma once
#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace tz {

struct HttpRequest {
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string userpwd;      // "user:password" for HTTP basic auth
    std::string proxy;        // empty = environment / none
    long timeout_s = 20;      // whole request (0 = none, for big downloads)
    long connect_timeout_s = 10;
};

struct HttpResponse {
    long status = 0;          // 0 = transport error
    std::string body;
    std::string error;
    bool ok() const { return status >= 200 && status < 300; }
};

// (downloaded bytes, total bytes or 0 if unknown)
using ProgressFn = std::function<void(uint64_t, uint64_t)>;

// Abstract so tests can inject canned responses.
class HttpClient {
public:
    virtual ~HttpClient() = default;
    virtual HttpResponse get(const HttpRequest& req) = 0;
    virtual HttpResponse post(const HttpRequest& req, const std::string& body,
                              const std::string& content_type) = 0;
    // Stream the body to `path`. Returns the response (body left empty).
    virtual HttpResponse download(const HttpRequest& req, const std::string& path,
                                  ProgressFn progress, const std::atomic<bool>* cancel) = 0;
};

class CurlHttpClient : public HttpClient {
public:
    CurlHttpClient();
    HttpResponse get(const HttpRequest& req) override;
    HttpResponse post(const HttpRequest& req, const std::string& body,
                      const std::string& content_type) override;
    HttpResponse download(const HttpRequest& req, const std::string& path, ProgressFn progress,
                          const std::atomic<bool>* cancel) override;
};

std::string url_escape(const std::string& s);

}  // namespace tz
