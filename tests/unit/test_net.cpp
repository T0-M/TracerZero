#include <fstream>

#include "net/gunzip.hpp"
#include "net/interfaces.hpp"
#include "net/ipclass.hpp"
#include "net/tar.hpp"
#include "probe/probe_socket.hpp"
#include "tz_test.hpp"

using namespace tz;

static IpClass cls(const char* s) { return classify(*IpAddr::parse(s)); }

TEST(ipaddr_parse_and_format) {
    auto a = IpAddr::parse("192.0.2.7");
    REQUIRE(a.has_value());
    CHECK(a->is_v4());
    CHECK_EQ(a->str(), std::string("192.0.2.7"));
    auto b = IpAddr::parse("2001:db8::1");
    REQUIRE(b.has_value());
    CHECK(b->is_v6());
    CHECK_EQ(b->str(), std::string("2001:db8::1"));
    CHECK(!IpAddr::parse("example.com").has_value());
    CHECK(!IpAddr::parse("300.1.1.1").has_value());
    CHECK(*IpAddr::parse("10.0.0.1") == *IpAddr::parse("10.0.0.1"));
    CHECK(*IpAddr::parse("10.0.0.1") != *IpAddr::parse("10.0.0.2"));
}

TEST(ip_classification) {
    CHECK(cls("8.8.8.8") == IpClass::Public);
    CHECK(cls("192.168.1.1") == IpClass::Private);
    CHECK(cls("10.1.2.3") == IpClass::Private);
    CHECK(cls("172.16.0.1") == IpClass::Private);
    CHECK(cls("172.31.255.1") == IpClass::Private);
    CHECK(cls("172.32.0.1") == IpClass::Public);
    CHECK(cls("100.64.0.1") == IpClass::Cgnat);
    CHECK(cls("100.127.255.254") == IpClass::Cgnat);
    CHECK(cls("100.128.0.1") == IpClass::Public);
    CHECK(cls("127.0.0.1") == IpClass::Loopback);
    CHECK(cls("169.254.10.10") == IpClass::LinkLocal);
    CHECK(cls("224.0.0.1") == IpClass::Multicast);
    CHECK(cls("203.0.113.9") == IpClass::Reserved);
    CHECK(cls("::1") == IpClass::Loopback);
    CHECK(cls("fe80::1") == IpClass::LinkLocal);
    CHECK(cls("fd00::1") == IpClass::Private);
    CHECK(cls("2606:4700::1111") == IpClass::Public);
    CHECK(cls("::ffff:192.168.0.1") == IpClass::Private);
    CHECK(is_local_scope(IpClass::Cgnat));
    CHECK(!is_local_scope(IpClass::Public));
}

TEST(interfaces_include_loopback_last) {
    auto all = list_interfaces();
    REQUIRE(!all.empty());
    CHECK(all.back().loopback);
    const NetInterface* lo = nullptr;
    for (auto& i : all)
        if (i.loopback) lo = &i;
    REQUIRE(lo != nullptr);
    CHECK(source_address(*lo, AF_INET).valid());
    CHECK(find_interface(all, lo->name) != nullptr);
    CHECK(find_interface(all, "no-such-if0") == nullptr);
    CHECK(lo->label().find(lo->name) == 0);
}

TEST(protocol_parsing) {
    CHECK(parse_protocol("ICMP") == Protocol::Icmp);
    CHECK(parse_protocol("udp") == Protocol::Udp);
    CHECK(parse_protocol("tcp") == Protocol::Tcp);
    CHECK(!parse_protocol("sctp").has_value());
    CHECK_EQ(default_port(Protocol::Udp), uint16_t(33434));
    CHECK_EQ(default_port(Protocol::Tcp), uint16_t(443));
}

static std::string slurp(const std::string& p) {
    std::ifstream f(p, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(f), {});
}

TEST(gunzip_matches_original) {
    std::string out = std::string(TZ_TEST_DATA) + "/out-gunzip.mmdb";
    std::string err;
    REQUIRE(gunzip_file(std::string(TZ_TEST_DATA) + "/test-city.mmdb.gz", out, &err));
    CHECK(slurp(out) == slurp(std::string(TZ_TEST_DATA) + "/test-city.mmdb"));
    CHECK(!gunzip_file("/nonexistent.gz", out + "2", &err));
}

TEST(tar_extracts_mmdb_from_maxmind_archive) {
    std::string out = std::string(TZ_TEST_DATA) + "/out-tar.mmdb";
    std::string err;
    REQUIRE(tar_extract_suffix(std::string(TZ_TEST_DATA) + "/test-city.tar.gz", ".mmdb", out, &err));
    CHECK(slurp(out) == slurp(std::string(TZ_TEST_DATA) + "/test-city.mmdb"));
    CHECK(!tar_extract_suffix(std::string(TZ_TEST_DATA) + "/test-city.tar.gz", ".csv", out + "2", &err));
    CHECK(err.find(".csv") != std::string::npos);
}
