#include "model.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <stdexcept>
#include <utility>

LocalAddress::LocalAddress(std::string_view text)
{
    if (text == "localhost") {
        return;
    }
    if (text == "::1") {
        ipv4HostOrder_.reset();
        return;
    }

    in_addr address{};
    if (text.size() >= INET_ADDRSTRLEN || text.find('\0') != std::string_view::npos ||
        ::inet_pton(AF_INET, std::string(text).c_str(), &address) != 1) {
        throw std::invalid_argument("expected a 127.x.x.x address, localhost or ::1");
    }

    const auto hostOrder = ntohl(address.s_addr);
    if ((hostOrder >> 24) != 127) {
        throw std::invalid_argument("only loopback addresses (127.0.0.0/8 or ::1) are allowed");
    }
    ipv4HostOrder_ = hostOrder;
}

bool LocalAddress::isIPv4() const
{
    return ipv4HostOrder_.has_value();
}

std::uint32_t LocalAddress::ipv4NetworkOrder() const
{
    return htonl(ipv4HostOrder_.value());
}

std::string LocalAddress::toString() const
{
    if (!isIPv4()) {
        return "::1";
    }

    const in_addr address{ipv4NetworkOrder()};
    char buffer[INET_ADDRSTRLEN]{};
    if (::inet_ntop(AF_INET, &address, buffer, sizeof(buffer)) == nullptr) {
        throw std::runtime_error("cannot format the loopback address");
    }
    return buffer;
}

std::string_view stateName(PortState state)
{
    switch (state) {
    case PortState::open:
        return "open";
    case PortState::closed:
        return "closed";
    case PortState::timeout:
        return "timeout";
    case PortState::error:
        return "error";
    }
    throw std::logic_error("unknown port state");
}

PortState parseState(std::string_view text)
{
    for (PortState state : {PortState::open, PortState::closed,
                            PortState::timeout, PortState::error}) {
        if (stateName(state) == text) {
            return state;
        }
    }
    throw std::invalid_argument("unknown port state");
}

ScanReport::ScanReport(LocalAddress address, std::int64_t timestampMs,
                       std::vector<PortResult> results)
    : address_(address), timestampMs_(timestampMs), results_(std::move(results))
{
    if (timestampMs_ < 0 || results_.empty()) {
        throw std::invalid_argument("invalid report timestamp or empty result list");
    }

    std::ranges::sort(results_, {}, &PortResult::port);
    Port previous = 0;

    for (const PortResult& result : results_) {
        if (result.port == previous || result.elapsedUs < 0 || result.errorNumber < 0) {
            throw std::invalid_argument("invalid or duplicate port result");
        }
        if ((result.state == PortState::error) != (result.errorNumber > 0)) {
            throw std::invalid_argument("error_number does not match the port state");
        }
        previous = result.port;
    }
}

LocalAddress ScanReport::address() const
{
    return address_;
}

std::int64_t ScanReport::timestampMs() const
{
    return timestampMs_;
}

const std::vector<PortResult>& ScanReport::results() const
{
    return results_;
}
