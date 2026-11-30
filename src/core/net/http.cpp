#include "net/http.hpp"

#include <curl/curl.h>

#include <cstdio>
#include <mutex>

namespace tz {

namespace {
std::once_flag g_curl_once;

size_t write_string(char* p, size_t sz, size_t n, void* ud) {
    static_cast<std::string*>(ud)->append(p, sz * n);
    return sz * n;
}

size_t write_file(char* p, size_t sz, size_t n, void* ud) {
    return std::fwrite(p, sz, n, static_cast<FILE*>(ud)) * sz;
}

struct ProgressCtx {
    ProgressFn fn;
    const std::atomic<bool>* cancel;
};

int xferinfo(void* ud, curl_off_t dltotal, curl_off_t dlnow, curl_off_t, curl_off_t) {
    auto* c = static_cast<ProgressCtx*>(ud);
    if (c->cancel && c->cancel->load()) return 1;  // abort transfer
    if (c->fn) c->fn(uint64_t(dlnow), uint64_t(dltotal));
    return 0;
}

CURL* make_handle(const HttpRequest& req, curl_slist** hdrs) {
    CURL* h = curl_easy_init();
    if (!h) return nullptr;
    curl_easy_setopt(h, CURLOPT_URL, req.url.c_str());
    curl_easy_setopt(h, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(h, CURLOPT_MAXREDIRS, 5L);
    curl_easy_setopt(h, CURLOPT_USERAGENT, "TracerZero/" TZ_VERSION);
    curl_easy_setopt(h, CURLOPT_TIMEOUT, req.timeout_s);
    curl_easy_setopt(h, CURLOPT_CONNECTTIMEOUT, req.connect_timeout_s);
    curl_easy_setopt(h, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(h, CURLOPT_ACCEPT_ENCODING, "");
    if (!req.proxy.empty()) curl_easy_setopt(h, CURLOPT_PROXY, req.proxy.c_str());
    if (!req.userpwd.empty()) {
        curl_easy_setopt(h, CURLOPT_HTTPAUTH, CURLAUTH_BASIC);
        curl_easy_setopt(h, CURLOPT_USERPWD, req.userpwd.c_str());
    }
    *hdrs = nullptr;
    for (const auto& [k, v] : req.headers) *hdrs = curl_slist_append(*hdrs, (k + ": " + v).c_str());
    if (*hdrs) curl_easy_setopt(h, CURLOPT_HTTPHEADER, *hdrs);
    return h;
}
}  // namespace

CurlHttpClient::CurlHttpClient() {
    std::call_once(g_curl_once, [] { curl_global_init(CURL_GLOBAL_DEFAULT); });
}

HttpResponse CurlHttpClient::get(const HttpRequest& req) {
    HttpResponse r;
    curl_slist* hdrs = nullptr;
    CURL* h = make_handle(req, &hdrs);
    if (!h) {
        r.error = "curl init failed";
        return r;
    }
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_string);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &r.body);
    CURLcode rc = curl_easy_perform(h);
    if (rc != CURLE_OK) r.error = curl_easy_strerror(rc);
    else curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &r.status);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(h);
    return r;
}

HttpResponse CurlHttpClient::post(const HttpRequest& req0, const std::string& body,
                                  const std::string& content_type) {
    HttpRequest req = req0;
    req.headers.emplace_back("Content-Type", content_type);
    HttpResponse r;
    curl_slist* hdrs = nullptr;
    CURL* h = make_handle(req, &hdrs);
    if (!h) {
        r.error = "curl init failed";
        return r;
    }
    curl_easy_setopt(h, CURLOPT_POST, 1L);
    curl_easy_setopt(h, CURLOPT_POSTFIELDS, body.data());
    curl_easy_setopt(h, CURLOPT_POSTFIELDSIZE, long(body.size()));
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_string);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, &r.body);
    CURLcode rc = curl_easy_perform(h);
    if (rc != CURLE_OK) r.error = curl_easy_strerror(rc);
    else curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &r.status);
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(h);
    return r;
}

HttpResponse CurlHttpClient::download(const HttpRequest& req, const std::string& path,
                                      ProgressFn progress, const std::atomic<bool>* cancel) {
    HttpResponse r;
    FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) {
        r.error = "cannot write " + path;
        return r;
    }
    curl_slist* hdrs = nullptr;
    CURL* h = make_handle(req, &hdrs);
    if (!h) {
        std::fclose(f);
        r.error = "curl init failed";
        return r;
    }
    ProgressCtx ctx{std::move(progress), cancel};
    curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, write_file);
    curl_easy_setopt(h, CURLOPT_WRITEDATA, f);
    curl_easy_setopt(h, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(h, CURLOPT_XFERINFOFUNCTION, xferinfo);
    curl_easy_setopt(h, CURLOPT_XFERINFODATA, &ctx);
    curl_easy_setopt(h, CURLOPT_FAILONERROR, 1L);
    CURLcode rc = curl_easy_perform(h);
    curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &r.status);
    if (rc == CURLE_ABORTED_BY_CALLBACK) r.error = "cancelled", r.status = 0;
    else if (rc != CURLE_OK) r.error = curl_easy_strerror(rc);
    if (rc != CURLE_OK && r.status >= 200 && r.status < 300) r.status = 0;
    curl_slist_free_all(hdrs);
    curl_easy_cleanup(h);
    std::fclose(f);
    if (!r.ok()) std::remove(path.c_str());
    return r;
}

std::string url_escape(const std::string& s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : s) {
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') out += char(c);
        else {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 15];
        }
    }
    return out;
}

}  // namespace tz
