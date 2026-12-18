#include "scanner.hpp"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <exception>
#include <mutex>
#include <netinet/in.h>
#include <ostream>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <utility>

namespace {

using Clock = std::chrono::steady_clock;
using namespace std::chrono;

PortResult makeResult(Port port, int errorNumber, Clock::time_point start)
{
    const auto elapsed = duration_cast<microseconds>(Clock::now() - start).count();

    switch (errorNumber) {
    case 0:
        return {port, PortState::open, elapsed, 0};
    case ECONNREFUSED:
        return {port, PortState::closed, elapsed, 0};
    case ETIMEDOUT:
        return {port, PortState::timeout, elapsed, 0};
    default:
        return {port, PortState::error, elapsed, errorNumber};
    }
}

class ScanProgress {
public:
    ScanProgress(std::ostream* output, std::size_t total)
        : output_(output), total_(total)
    {
    }

    void advance()
    {
        if (output_ == nullptr) {
            return;
        }

        // Один поток за раз обновляет счётчик и выводит строку.
        std::lock_guard lock(mutex_);
        ++completed_;
        const auto percent = completed_ * 100 / total_;
        if (percent >= lastPercent_ + 10 || completed_ == total_) {
            *output_ << "Progress: " << completed_ << '/' << total_
                     << " (" << percent << "%)\n";
            lastPercent_ = percent;
        }
    }

private:
    std::ostream* output_;
    std::size_t total_;
    std::size_t completed_ = 0;
    std::size_t lastPercent_ = 0;
    std::mutex mutex_;
};

} // namespace

TcpSocket::TcpSocket(LocalAddress address)
    : address_(address),
      descriptor_(::socket(address.isIPv4() ? AF_INET : AF_INET6,
                           SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)),
      creationError_(descriptor_ == -1 ? errno : 0)
{
}

TcpSocket::~TcpSocket()
{
    if (descriptor_ != -1) {
        ::close(descriptor_);
    }
}

int TcpSocket::connectTo(Port port) const
{
    if (address_.isIPv4()) {
        sockaddr_in endpoint{};
        endpoint.sin_family = AF_INET;
        endpoint.sin_port = htons(port);
        endpoint.sin_addr.s_addr = address_.ipv4NetworkOrder();
        return ::connect(descriptor_, reinterpret_cast<const sockaddr*>(&endpoint),
                         sizeof(endpoint));
    }

    sockaddr_in6 endpoint{};
    endpoint.sin6_family = AF_INET6;
    endpoint.sin6_port = htons(port);
    endpoint.sin6_addr = in6addr_loopback;
    return ::connect(descriptor_, reinterpret_cast<const sockaddr*>(&endpoint),
                     sizeof(endpoint));
}

int TcpSocket::waitForConnection(Clock::time_point deadline) const
{
    pollfd event{descriptor_, POLLOUT, 0};

    while (true) {
        const auto timeLeft = ceil<milliseconds>(deadline - Clock::now());
        if (timeLeft <= milliseconds::zero()) {
            return ETIMEDOUT;
        }

        const int ready = ::poll(&event, 1, static_cast<int>(timeLeft.count()));
        if (ready == 0) {
            return ETIMEDOUT;
        }
        if (ready == -1) {
            const int errorNumber = errno;
            if (errorNumber == EINTR) {
                continue;
            }
            return errorNumber;
        }

        // Готовность сокета означает, что connect завершился. Итог хранится в SO_ERROR.
        int connectionError = 0;
        socklen_t size = sizeof(connectionError);
        if (::getsockopt(descriptor_, SOL_SOCKET, SO_ERROR, &connectionError, &size) == -1) {
            return errno;
        }
        return connectionError;
    }
}

int TcpSocket::checkLocalEndpoint(Port destinationPort) const
{
    Port sourcePort;
    if (address_.isIPv4()) {
        sockaddr_in local{};
        socklen_t size = sizeof(local);
        if (::getsockname(descriptor_, reinterpret_cast<sockaddr*>(&local), &size) == -1) {
            return errno;
        }
        // При разных адресах совпадение номеров портов допустимо.
        if (local.sin_addr.s_addr != address_.ipv4NetworkOrder()) {
            return 0;
        }
        sourcePort = ntohs(local.sin_port);
    } else {
        sockaddr_in6 local{};
        socklen_t size = sizeof(local);
        if (::getsockname(descriptor_, reinterpret_cast<sockaddr*>(&local), &size) == -1) {
            return errno;
        }
        sourcePort = ntohs(local.sin6_port);
    }

    // На loopback ядро может соединить сокет с ним самим при совпадении портов.
    return sourcePort == destinationPort ? ECONNREFUSED : 0;
}

PortResult TcpSocket::check(Port port, milliseconds timeout) const
{
    const auto start = Clock::now();
    if (descriptor_ == -1) {
        return makeResult(port, creationError_, start);
    }
    int errorNumber = 0;
    if (connectTo(port) == -1) {
        errorNumber = errno;
        if (errorNumber == EINPROGRESS || errorNumber == EINTR) {
            errorNumber = waitForConnection(start + timeout);
        }
    }
    if (errorNumber == 0) {
        errorNumber = checkLocalEndpoint(port);
    }
    return makeResult(port, errorNumber, start);
}

ScanReport PortScanner::run(const ScanOptions& options, std::ostream* progressOutput) const
{
    if (options.ports.empty() || options.workers == 0 || options.workers > 64 ||
        options.timeout < milliseconds(1) || options.timeout > milliseconds(10000)) {
        throw std::invalid_argument("invalid scan options");
    }
    if (std::ranges::find(options.ports, Port{0}) != options.ports.end()) {
        throw std::invalid_argument("port zero is outside the scan range");
    }

    const auto timestamp = duration_cast<milliseconds>(
        system_clock::now().time_since_epoch()).count();
    const auto workerCount = std::min<std::size_t>(options.workers, options.ports.size());
    std::vector<PortResult> results(options.ports.size());
    std::vector<std::exception_ptr> workerErrors(workerCount);
    ScanProgress progress(progressOutput, options.ports.size());
    std::atomic<std::size_t> nextIndex{0};

    {
        std::vector<std::jthread> workers;
        workers.reserve(workerCount);

        for (std::size_t worker = 0; worker < workerCount; ++worker) {
            workers.emplace_back([&, worker](std::stop_token stop) {
                try {
                    while (!stop.stop_requested()) {
                        const auto index = nextIndex.fetch_add(1, std::memory_order_relaxed);
                        if (index >= options.ports.size()) {
                            break;
                        }

                        // Индекс уникален, поэтому у каждого элемента results один писатель.
                        results[index] = TcpSocket(options.address).check(
                            options.ports[index], options.timeout);
                        progress.advance();
                    }
                } catch (...) {
                    workerErrors[worker] = std::current_exception();
                    nextIndex.store(options.ports.size(), std::memory_order_relaxed);
                }
            });
        }

        for (auto& worker : workers) {
            worker.join();
        }
    }

    for (const auto& error : workerErrors) {
        if (error) {
            std::rethrow_exception(error);
        }
    }
    return ScanReport(options.address, timestamp, std::move(results));
}
