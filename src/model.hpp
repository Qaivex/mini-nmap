#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

using Port = std::uint16_t;

class LocalAddress {
public:
    LocalAddress() = default;
    explicit LocalAddress(std::string_view text);

    bool isIPv4() const;
    std::uint32_t ipv4NetworkOrder() const;
    std::string toString() const;
    bool operator==(const LocalAddress&) const = default;

private:
    // Пустое значение соответствует единственному допустимому адресу IPv6, ::1.
    std::optional<std::uint32_t> ipv4HostOrder_ = 0x7f000001u;
};

enum class PortState {
    open,
    closed,
    timeout,
    error
};

std::string_view stateName(PortState state);
PortState parseState(std::string_view text);

struct PortResult {
    Port port = 0;
    PortState state = PortState::error;
    std::int64_t elapsedUs = 0;
    int errorNumber = 0;
};

struct ScanOptions {
    LocalAddress address;
    std::vector<Port> ports;
    std::chrono::milliseconds timeout{500};
    unsigned int workers = 4;
};

class ScanReport {
public:
    ScanReport(LocalAddress address, std::int64_t timestampMs,
               std::vector<PortResult> results);

    LocalAddress address() const;
    std::int64_t timestampMs() const;
    const std::vector<PortResult>& results() const;

private:
    LocalAddress address_;
    std::int64_t timestampMs_;
    std::vector<PortResult> results_;
};
