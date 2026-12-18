#pragma once

#include "model.hpp"

#include <iosfwd>

class TcpSocket {
public:
    explicit TcpSocket(LocalAddress address);
    ~TcpSocket();

    TcpSocket(const TcpSocket&) = delete;
    TcpSocket& operator=(const TcpSocket&) = delete;

    PortResult check(Port port, std::chrono::milliseconds timeout) const;

private:
    LocalAddress address_;
    int descriptor_;
    int creationError_;

    int connectTo(Port port) const;
    int waitForConnection(std::chrono::steady_clock::time_point deadline) const;
    int checkLocalEndpoint(Port destinationPort) const;
};

class PortScanner {
public:
    ScanReport run(const ScanOptions& options, std::ostream* progress = nullptr) const;
};
