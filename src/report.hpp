#pragma once

#include "model.hpp"

#include <filesystem>
#include <iosfwd>
#include <optional>

class ReportWriter {
public:
    virtual ~ReportWriter() = default;

    void save(const ScanReport& report, const std::filesystem::path& path) const;

private:
    virtual void write(const ScanReport& report, std::ostream& output) const = 0;
};

class JsonReportWriter final : public ReportWriter {
private:
    void write(const ScanReport& report, std::ostream& output) const override;
};

class CsvReportWriter final : public ReportWriter {
private:
    void write(const ScanReport& report, std::ostream& output) const override;
};

class JsonReportReader {
public:
    ScanReport load(const std::filesystem::path& path) const;
};

struct PortChange {
    Port port;
    std::optional<PortResult> before;
    std::optional<PortResult> after;
};

class ReportComparator {
public:
    std::vector<PortChange> compare(const ScanReport& before, const ScanReport& after) const;
};
