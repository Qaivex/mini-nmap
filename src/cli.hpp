#pragma once

#include "report.hpp"

#include <filesystem>
#include <iosfwd>
#include <string_view>
#include <variant>

enum class ReportFormat {
    json,
    csv
};

enum class SortBy {
    port,
    time
};

struct ScanCommand {
    ScanOptions options;
    std::filesystem::path outputPath;
    ReportFormat format = ReportFormat::json;
    SortBy sortBy = SortBy::port;
    bool openOnly = false;
    bool progress = false;
};

struct DiffCommand {
    std::filesystem::path beforePath;
    std::filesystem::path afterPath;
};

struct HelpCommand {};

using Command = std::variant<ScanCommand, DiffCommand, HelpCommand>;

class CommandLine {
public:
    Command parse(int argc, char* argv[]) const;
    void printHelp(std::ostream& output) const;

private:
    ScanCommand parseScan(int argc, char* argv[]) const;
    DiffCommand parseDiff(int argc, char* argv[]) const;
};

class ConsoleView {
public:
    explicit ConsoleView(std::ostream& output);

    void showScan(const ScanReport& report, SortBy sortBy, bool openOnly) const;
    void showDiff(LocalAddress address, const std::vector<PortChange>& changes) const;

private:
    std::ostream& output_;
};
