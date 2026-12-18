#include "cli.hpp"
#include "scanner.hpp"

#include <exception>
#include <iostream>
#include <memory>
#include <stdexcept>

namespace {

std::unique_ptr<ReportWriter> chooseWriter(ReportFormat format)
{
    if (format == ReportFormat::csv) {
        return std::make_unique<CsvReportWriter>();
    }
    return std::make_unique<JsonReportWriter>();
}

void runScan(const ScanCommand& command, const ConsoleView& view)
{
    PortScanner scanner;
    const auto report = scanner.run(command.options, command.progress ? &std::cerr : nullptr);

    view.showScan(report, command.sortBy, command.openOnly);
    if (!command.outputPath.empty()) {
        const auto writer = chooseWriter(command.format);
        writer->save(report, command.outputPath);
        std::cout << "Saved: " << command.outputPath << '\n';
    }
}

void runDiff(const DiffCommand& command, const ConsoleView& view)
{
    const JsonReportReader reader;
    const auto before = reader.load(command.beforePath);
    const auto after = reader.load(command.afterPath);
    const auto changes = ReportComparator{}.compare(before, after);
    view.showDiff(after.address(), changes);
}

} // namespace

int main(int argc, char* argv[])
{
    const CommandLine cli;
    Command command;

    try {
        command = cli.parse(argc, argv);
    } catch (const std::invalid_argument& error) {
        std::cerr << "Argument error: " << error.what() << "\nSee mini-nmap --help.\n";
        return 2;
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }

    try {
        const ConsoleView view(std::cout);

        if (const auto* scan = std::get_if<ScanCommand>(&command)) {
            runScan(*scan, view);
        } else if (const auto* diff = std::get_if<DiffCommand>(&command)) {
            runDiff(*diff, view);
        } else {
            cli.printHelp(std::cout);
        }
    } catch (const std::exception& error) {
        std::cerr << "Error: " << error.what() << '\n';
        return 1;
    }
    return 0;
}
