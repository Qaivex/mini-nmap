#include "cli.hpp"

#include <algorithm>
#include <bitset>
#include <charconv>
#include <iomanip>
#include <limits>
#include <ostream>
#include <set>
#include <stdexcept>
#include <string>
#include <system_error>

namespace {

unsigned int parseNumber(std::string_view text, unsigned int maximum, std::string_view name)
{
    if (!text.empty()) {
        unsigned int value = 0;
        const char* end = text.data() + text.size();
        const auto conversion = std::from_chars(text.data(), end, value);
        if (conversion.ec == std::errc{} && conversion.ptr == end && value > 0 &&
            value <= maximum) {
            return value;
        }
    }

    throw std::invalid_argument(std::string(name) + " must be an integer from 1 to " +
                                std::to_string(maximum));
}

std::vector<Port> parsePorts(std::string_view specification)
{
    constexpr auto maxPort = std::numeric_limits<Port>::max();
    std::bitset<static_cast<std::size_t>(maxPort) + 1> selected;

    while (true) {
        const auto comma = specification.find(',');
        const auto item = specification.substr(0, comma);
        const auto dash = item.find('-');
        const auto firstPort = parseNumber(item.substr(0, dash), maxPort, "port");

        auto lastPort = firstPort;
        if (dash != std::string_view::npos) {
            lastPort = parseNumber(item.substr(dash + 1), maxPort, "port");
            if (firstPort > lastPort) {
                throw std::invalid_argument("port range is reversed: " + std::string(item));
            }
        }

        for (auto port = firstPort; port <= lastPort; ++port) {
            selected.set(port);
        }
        if (comma == std::string_view::npos) {
            break;
        }
        specification.remove_prefix(comma + 1);
    }

    std::vector<Port> ports;
    ports.reserve(selected.count());

    for (unsigned int port = 1; port <= maxPort; ++port) {
        if (selected.test(port)) {
            ports.push_back(static_cast<Port>(port));
        }
    }
    return ports;
}

ReportFormat parseFormat(std::string_view text)
{
    if (text == "json") {
        return ReportFormat::json;
    }
    if (text == "csv") {
        return ReportFormat::csv;
    }
    throw std::invalid_argument("format must be json or csv");
}

SortBy parseSort(std::string_view text)
{
    if (text == "port") {
        return SortBy::port;
    }
    if (text == "time") {
        return SortBy::time;
    }
    throw std::invalid_argument("sort must be port or time");
}

std::string_view readValue(int& index, int argc, char* argv[])
{
    const std::string_view option = argv[index];
    ++index;
    if (index >= argc) {
        throw std::invalid_argument("missing value for " + std::string(option));
    }

    const std::string_view value = argv[index];
    if (value.empty() || value.starts_with("--")) {
        throw std::invalid_argument("missing value for " + std::string(option));
    }
    return value;
}

std::string describeState(const std::optional<PortResult>& result)
{
    if (!result) {
        return "not checked";
    }
    if (result->state == PortState::error) {
        return "error (" + std::to_string(result->errorNumber) + ')';
    }
    return std::string(stateName(result->state));
}

struct ScanSummary {
    std::size_t open = 0;
    std::size_t closed = 0;
    std::size_t timeout = 0;
    std::size_t error = 0;

    void count(PortState state)
    {
        switch (state) {
        case PortState::open:
            ++open;
            break;
        case PortState::closed:
            ++closed;
            break;
        case PortState::timeout:
            ++timeout;
            break;
        case PortState::error:
            ++error;
            break;
        }
    }
};

} // namespace

Command CommandLine::parse(int argc, char* argv[]) const
{
    if (argc == 1) {
        return HelpCommand{};
    }

    const std::string_view mode = argv[1];
    if (mode == "--help" || mode == "-h") {
        if (argc != 2) {
            throw std::invalid_argument("usage: mini-nmap --help");
        }
        return HelpCommand{};
    }
    if (mode == "scan") {
        return parseScan(argc, argv);
    }
    if (mode == "diff") {
        return parseDiff(argc, argv);
    }
    throw std::invalid_argument("unknown command: " + std::string(mode));
}

ScanCommand CommandLine::parseScan(int argc, char* argv[]) const
{
    ScanCommand command;
    std::set<std::string_view> seen;

    for (int index = 2; index < argc; ++index) {
        const std::string_view option = argv[index];
        if (!seen.insert(option).second) {
            throw std::invalid_argument("duplicate option: " + std::string(option));
        }

        if (option == "--address") {
            command.options.address = LocalAddress(readValue(index, argc, argv));
        } else if (option == "--ports") {
            command.options.ports = parsePorts(readValue(index, argc, argv));
        } else if (option == "--timeout") {
            const auto time = parseNumber(readValue(index, argc, argv), 10000, "timeout");
            command.options.timeout = std::chrono::milliseconds(time);
        } else if (option == "--threads") {
            command.options.workers = parseNumber(readValue(index, argc, argv), 64, "threads");
        } else if (option == "--output") {
            command.outputPath = readValue(index, argc, argv);
        } else if (option == "--format") {
            command.format = parseFormat(readValue(index, argc, argv));
        } else if (option == "--sort") {
            command.sortBy = parseSort(readValue(index, argc, argv));
        } else if (option == "--open-only") {
            command.openOnly = true;
        } else if (option == "--progress") {
            command.progress = true;
        } else {
            throw std::invalid_argument("unknown scan option: " + std::string(option));
        }
    }

    if (command.options.ports.empty()) {
        throw std::invalid_argument("scan requires --ports");
    }
    if (seen.contains("--format") && command.outputPath.empty()) {
        throw std::invalid_argument("--format requires --output");
    }
    return command;
}

DiffCommand CommandLine::parseDiff(int argc, char* argv[]) const
{
    if (argc != 4 || std::string_view(argv[2]).empty() || std::string_view(argv[3]).empty()) {
        throw std::invalid_argument("usage: mini-nmap diff BEFORE.json AFTER.json");
    }
    return {argv[2], argv[3]};
}

void CommandLine::printHelp(std::ostream& output) const
{
    output << R"(Mini Nmap | Local TCP service inventory

Usage:
  mini-nmap scan --ports LIST [OPTIONS]
  mini-nmap diff BEFORE.json AFTER.json
  mini-nmap --help

Scan options:
  --ports LIST      Ports and ranges, for example 22,80,8000-8010
  --address HOST    One 127.x.x.x address, localhost (127.0.0.1), or ::1
                    Default: 127.0.0.1
  --timeout MS      Per-port timeout, 1..10000 (default: 500)
  --threads N       Worker count, 1..64 (default: 4)
  --output FILE     Save a complete report to FILE
  --format FORMAT   json (default) or csv, used with --output
  --sort MODE       port (default) or time, ascending in the terminal
  --open-only       Show only open ports in the terminal table
  --progress        Show progress on standard error

Diff compares two JSON reports for the same address.
)";
}

ConsoleView::ConsoleView(std::ostream& output)
    : output_(output)
{
}

void ConsoleView::showScan(const ScanReport& report, SortBy sortBy, bool openOnly) const
{
    ScanSummary summary;
    std::vector<const PortResult*> rows;
    rows.reserve(report.results().size());

    for (const PortResult& result : report.results()) {
        summary.count(result.state);
        if (!openOnly || result.state == PortState::open) {
            rows.push_back(&result);
        }
    }

    if (sortBy == SortBy::time) {
        std::ranges::stable_sort(rows, {}, &PortResult::elapsedUs);
    }

    output_ << "Address: " << report.address().toString() << '\n';
    output_ << std::left << std::setw(9) << "PORT" << std::setw(12) << "STATE"
            << std::setw(14) << "TIME (us)" << "DETAIL\n";

    for (const PortResult* result : rows) {
        output_ << std::setw(9) << result->port << std::setw(12) << stateName(result->state)
                << std::setw(14) << result->elapsedUs;
        if (result->state == PortState::error) {
            const std::error_code error(result->errorNumber, std::generic_category());
            output_ << error.message() << " (" << error.value() << ')';
        }
        output_ << '\n';
    }

    if (rows.empty()) {
        output_ << "No open ports in this scan.\n";
    }

    output_ << "\nChecked: " << report.results().size() << " | open: " << summary.open
            << " | closed: " << summary.closed << " | timeout: " << summary.timeout
            << " | error: " << summary.error << '\n';
}

void ConsoleView::showDiff(LocalAddress address, const std::vector<PortChange>& changes) const
{
    output_ << "Address: " << address.toString() << '\n';

    if (changes.empty()) {
        output_ << "No changes.\n";
        return;
    }

    output_ << std::left << std::setw(9) << "PORT" << std::setw(22) << "BEFORE"
            << "AFTER\n";

    for (const PortChange& change : changes) {
        output_ << std::setw(9) << change.port << std::setw(22) << describeState(change.before)
                << describeState(change.after) << '\n';
    }
    output_ << "\nChanged: " << changes.size() << '\n';
}
