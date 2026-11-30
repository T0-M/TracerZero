#include "store/cache.hpp"

#include <sqlite3.h>

#include <nlohmann/json.hpp>

namespace tz {

namespace {
struct Stmt {
    sqlite3_stmt* s = nullptr;
    Stmt(sqlite3* db, const char* sql) { sqlite3_prepare_v2(db, sql, -1, &s, nullptr); }
    ~Stmt() { sqlite3_finalize(s); }
    explicit operator bool() const { return s != nullptr; }
};
}  // namespace

Cache::~Cache() { close(); }

bool Cache::exec(const char* sql) const {
    char* msg = nullptr;
    int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &msg);
    sqlite3_free(msg);
    return rc == SQLITE_OK;
}

bool Cache::open(const std::string& path, std::string* err) {
    std::lock_guard<std::mutex> lk(mu_);
    if (db_) sqlite3_close(db_);
    db_ = nullptr;
    if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
        if (err) *err = db_ ? sqlite3_errmsg(db_) : "sqlite open failed";
        if (db_) sqlite3_close(db_);
        db_ = nullptr;
        return false;
    }
    sqlite3_busy_timeout(db_, 2000);
    exec("PRAGMA journal_mode=WAL;");  // best effort
    bool ok = exec(
        "CREATE TABLE IF NOT EXISTS vt (kind TEXT NOT NULL, key TEXT NOT NULL, json TEXT NOT NULL,"
        " fetched_at INTEGER NOT NULL, PRIMARY KEY(kind, key));"
        "CREATE TABLE IF NOT EXISTS geo (ip TEXT PRIMARY KEY, json TEXT NOT NULL, fetched_at INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS usage (day INTEGER PRIMARY KEY, count INTEGER NOT NULL);"
        "CREATE TABLE IF NOT EXISTS recents (target TEXT PRIMARY KEY, hops INTEGER, last_ms REAL,"
        " at INTEGER NOT NULL);");
    if (!ok) {
        if (err) *err = sqlite3_errmsg(db_);
        sqlite3_close(db_);
        db_ = nullptr;
    }
    return ok;
}

void Cache::close() {
    std::lock_guard<std::mutex> lk(mu_);
    if (db_) sqlite3_close(db_);
    db_ = nullptr;
}

std::optional<VtVerdict> Cache::get_verdict(IntelKind kind, const std::string& key, int64_t max_age_s,
                                            int64_t now_s) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return std::nullopt;
    Stmt st(db_, "SELECT json, fetched_at FROM vt WHERE kind=? AND key=?");
    if (!st) return std::nullopt;
    sqlite3_bind_text(st.s, 1, to_string(kind), -1, SQLITE_STATIC);
    sqlite3_bind_text(st.s, 2, key.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) return std::nullopt;
    int64_t fetched = sqlite3_column_int64(st.s, 1);
    if (max_age_s > 0 && now_s - fetched > max_age_s) return std::nullopt;
    try {
        auto j = nlohmann::json::parse(reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0)));
        return verdict_from_json(j);
    } catch (...) {
        return std::nullopt;
    }
}

void Cache::put_verdict(const VtVerdict& v) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_ || !v.cacheable()) return;
    Stmt st(db_, "INSERT OR REPLACE INTO vt(kind, key, json, fetched_at) VALUES(?,?,?,?)");
    if (!st) return;
    std::string js = verdict_to_json(v).dump();
    sqlite3_bind_text(st.s, 1, to_string(v.kind), -1, SQLITE_STATIC);
    sqlite3_bind_text(st.s, 2, v.key.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 3, js.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 4, v.fetched_at);
    sqlite3_step(st.s);
}

void Cache::clear_verdicts() {
    std::lock_guard<std::mutex> lk(mu_);
    if (db_) exec("DELETE FROM vt;");
}

std::optional<std::string> Cache::get_geo(const std::string& ip, int64_t max_age_s, int64_t now_s) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return std::nullopt;
    Stmt st(db_, "SELECT json, fetched_at FROM geo WHERE ip=?");
    if (!st) return std::nullopt;
    sqlite3_bind_text(st.s, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st.s) != SQLITE_ROW) return std::nullopt;
    if (max_age_s > 0 && now_s - sqlite3_column_int64(st.s, 1) > max_age_s) return std::nullopt;
    return std::string(reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0)));
}

void Cache::put_geo(const std::string& ip, const std::string& json, int64_t fetched_at) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return;
    Stmt st(db_, "INSERT OR REPLACE INTO geo(ip, json, fetched_at) VALUES(?,?,?)");
    if (!st) return;
    sqlite3_bind_text(st.s, 1, ip.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st.s, 2, json.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st.s, 3, fetched_at);
    sqlite3_step(st.s);
}

int Cache::get_usage(int64_t day) const {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return 0;
    Stmt st(db_, "SELECT count FROM usage WHERE day=?");
    if (!st) return 0;
    sqlite3_bind_int64(st.s, 1, day);
    return sqlite3_step(st.s) == SQLITE_ROW ? sqlite3_column_int(st.s, 0) : 0;
}

void Cache::set_usage(int64_t day, int count) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return;
    Stmt st(db_, "INSERT OR REPLACE INTO usage(day, count) VALUES(?,?)");
    if (!st) return;
    sqlite3_bind_int64(st.s, 1, day);
    sqlite3_bind_int(st.s, 2, count);
    sqlite3_step(st.s);
    exec("DELETE FROM usage WHERE day < (SELECT MAX(day) FROM usage) - 7;");
}

void Cache::add_recent(const RecentTarget& r, size_t keep) {
    std::lock_guard<std::mutex> lk(mu_);
    if (!db_) return;
    {
        Stmt st(db_, "INSERT OR REPLACE INTO recents(target, hops, last_ms, at) VALUES(?,?,?,?)");
        if (!st) return;
        sqlite3_bind_text(st.s, 1, r.target.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st.s, 2, r.hops);
        sqlite3_bind_double(st.s, 3, r.last_ms);
        sqlite3_bind_int64(st.s, 4, r.at);
        sqlite3_step(st.s);
    }
    Stmt del(db_, "DELETE FROM recents WHERE target NOT IN (SELECT target FROM recents ORDER BY at DESC LIMIT ?)");
    if (del) {
        sqlite3_bind_int(del.s, 1, int(keep));
        sqlite3_step(del.s);
    }
}

std::vector<RecentTarget> Cache::recents(size_t limit) const {
    std::lock_guard<std::mutex> lk(mu_);
    std::vector<RecentTarget> out;
    if (!db_) return out;
    Stmt st(db_, "SELECT target, hops, last_ms, at FROM recents ORDER BY at DESC LIMIT ?");
    if (!st) return out;
    sqlite3_bind_int(st.s, 1, int(limit));
    while (sqlite3_step(st.s) == SQLITE_ROW) {
        RecentTarget r;
        r.target = reinterpret_cast<const char*>(sqlite3_column_text(st.s, 0));
        r.hops = sqlite3_column_int(st.s, 1);
        r.last_ms = sqlite3_column_double(st.s, 2);
        r.at = sqlite3_column_int64(st.s, 3);
        out.push_back(r);
    }
    return out;
}

}  // namespace tz
