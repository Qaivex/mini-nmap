#include "report.hpp"

#include <array>
#include <cerrno>
#include <charconv>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <locale>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

namespace {

class TemporaryDirectory {
public:
    explicit TemporaryDirectory(const std::filesystem::path& parent)
    {
        path_ = (parent / ".mini-nmap-XXXXXX").string();
        if (::mkdtemp(path_.data()) == nullptr) {
            throw std::system_error(errno, std::generic_category(),
                                    "cannot create temporary report directory");
        }
    }

    ~TemporaryDirectory()
    {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    std::filesystem::path file() const
    {
        return std::filesystem::path(path_) / "report";
    }

private:
    std::string path_;
};

class JsonReportParser {
public:
    explicit JsonReportParser(std::string_view input)
        : input_(input)
    {
    }

    ScanReport parse()
    {
        std::optional<std::int64_t> version;
        std::optional<LocalAddress> address;
        std::optional<std::int64_t> timestamp;
        std::optional<std::vector<PortResult>> results;

        readObject([&](const std::string& field) {
            if (field == "version") {
                assignOnce(version, readInteger());
            } else if (field == "address") {
                assignOnce(address, LocalAddress(readString()));
            } else if (field == "timestamp_ms") {
                assignOnce(timestamp, readInteger());
            } else if (field == "results") {
                assignOnce(results, readResults());
            } else {
                fail("unknown report field");
            }
        });

        skipSpace();
        if (position_ != input_.size()) {
            fail("unexpected content after the report");
        }
        if (!version || !address || !timestamp || !results) {
            fail("missing report field");
        }
        if (*version != 1) {
            fail("unsupported report version");
        }
        return ScanReport(*address, *timestamp, std::move(*results));
    }

private:
    std::string_view input_;
    std::size_t position_ = 0;

    [[noreturn]] void fail(const char* message) const
    {
        throw std::runtime_error(std::string(message) + " at byte " +
                                 std::to_string(position_ + 1));
    }

    template <class T>
    void assignOnce(std::optional<T>& target, T value) const
    {
        if (target.has_value()) {
            fail("duplicate field");
        }
        target = std::move(value);
    }

    void skipSpace()
    {
        while (position_ < input_.size()) {
            const char ch = input_[position_];
            if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n') {
                break;
            }
            ++position_;
        }
    }

    bool take(char expected)
    {
        skipSpace();
        if (position_ < input_.size() && input_[position_] == expected) {
            ++position_;
            return true;
        }
        return false;
    }

    void expect(char expected)
    {
        if (!take(expected)) {
            fail("unexpected JSON token");
        }
    }

    template <class ReadField>
    void readObject(ReadField readField)
    {
        expect('{');
        if (take('}')) {
            return;
        }

        do {
            const auto field = readString();
            expect(':');
            readField(field);
        } while (take(','));

        expect('}');
    }

    std::string readString()
    {
        expect('"');
        std::string value;

        while (position_ < input_.size()) {
            const char ch = input_[position_++];
            if (ch == '"') {
                return value;
            }
            if (static_cast<unsigned char>(ch) < 0x20) {
                fail("control character in a string");
            }
            value.push_back(ch == '\\' ? readEscape() : ch);
        }
        fail("unterminated string");
    }

    char readEscape()
    {
        if (position_ == input_.size()) {
            fail("incomplete string escape");
        }

        const char escape = input_[position_++];
        switch (escape) {
        case '"':
        case '\\':
        case '/':
            return escape;
        case 'b':
            return '\b';
        case 'f':
            return '\f';
        case 'n':
            return '\n';
        case 'r':
            return '\r';
        case 't':
            return '\t';
        case 'u':
            return readAsciiEscape();
        default:
            fail("invalid string escape");
        }
    }

    char readAsciiEscape()
    {
        if (input_.size() - position_ < 4) {
            fail("incomplete Unicode escape");
        }
        const char* first = input_.data() + position_;
        const char* last = first + 4;
        unsigned int value = 0;
        const auto conversion = std::from_chars(first, last, value, 16);
        if (conversion.ec != std::errc{} || conversion.ptr != last || value > 0x7f) {
            fail("expected an ASCII escape");
        }
        position_ += 4;
        return static_cast<char>(value);
    }

    std::int64_t readInteger()
    {
        skipSpace();
        const char* first = input_.data() + position_;
        const char* last = input_.data() + input_.size();
        const char* firstDigit = first;
        if (firstDigit != last && *firstDigit == '-') {
            ++firstDigit;
        }

        std::int64_t value = 0;
        const auto conversion = std::from_chars(first, last, value);
        if (conversion.ec != std::errc{}) {
            fail("expected an integer");
        }
        if (*firstDigit == '0' && conversion.ptr - firstDigit > 1) {
            fail("integer has leading zeroes");
        }

        position_ = static_cast<std::size_t>(conversion.ptr - input_.data());
        return value;
    }

    std::vector<PortResult> readResults()
    {
        std::vector<PortResult> results;
        expect('[');

        if (take(']')) {
            return results;
        }
        do {
            if (results.size() == std::numeric_limits<Port>::max()) {
                fail("too many port results");
            }
            results.push_back(readResult());
        } while (take(','));

        expect(']');
        return results;
    }

    PortResult readResult()
    {
        std::optional<std::int64_t> port;
        std::optional<PortState> state;
        std::optional<std::int64_t> elapsed;
        std::optional<std::int64_t> error;

        readObject([&](const std::string& field) {
            if (field == "port") {
                assignOnce(port, readInteger());
            } else if (field == "state") {
                assignOnce(state, parseState(readString()));
            } else if (field == "elapsed_us") {
                assignOnce(elapsed, readInteger());
            } else if (field == "error_number") {
                assignOnce(error, readInteger());
            } else {
                fail("unknown port result field");
            }
        });

        if (!port || !state || !elapsed || !error) {
            fail("missing port result field");
        }
        if (*port < 1 || *port > std::numeric_limits<Port>::max() ||
            *error < 0 || *error > std::numeric_limits<int>::max()) {
            fail("port or error number is out of range");
        }
        return {static_cast<Port>(*port), *state, *elapsed, static_cast<int>(*error)};
    }
};

} // namespace

void ReportWriter::save(const ScanReport& report, const std::filesystem::path& path) const
{
    const TemporaryDirectory temporary(path.parent_path());
    const auto temporaryFile = temporary.file();

    std::ofstream output;
    output.imbue(std::locale::classic());
    output.exceptions(std::ios::badbit | std::ios::failbit);
    output.open(temporaryFile, std::ios::binary);
    write(report, output);
    output.close();

    // Отчёт появляется по конечному пути после завершения записи.
    std::filesystem::rename(temporaryFile, path);
}

void JsonReportWriter::write(const ScanReport& report, std::ostream& output) const
{
    output << "{\n"
           << "  \"version\": 1,\n"
           << "  \"address\": \"" << report.address().toString() << "\",\n"
           << "  \"timestamp_ms\": " << report.timestampMs() << ",\n"
           << "  \"results\": [\n";

    std::size_t index = 0;
    for (const PortResult& result : report.results()) {
        output << "    {\"port\": " << result.port
               << ", \"state\": \"" << stateName(result.state)
               << "\", \"elapsed_us\": " << result.elapsedUs
               << ", \"error_number\": " << result.errorNumber << '}';
        if (++index < report.results().size()) {
            output << ',';
        }
        output << '\n';
    }

    output << "  ]\n}\n";
}

void CsvReportWriter::write(const ScanReport& report, std::ostream& output) const
{
    output << "address,timestamp_ms,port,state,elapsed_us,error_number\n";

    for (const PortResult& result : report.results()) {
        output << report.address().toString() << ',' << report.timestampMs() << ','
               << result.port << ',' << stateName(result.state) << ','
               << result.elapsedUs << ',' << result.errorNumber << '\n';
    }
}

ScanReport JsonReportReader::load(const std::filesystem::path& path) const
{
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw std::runtime_error("cannot open report: " + path.string());
    }

    constexpr std::size_t maxReportSize = 16 * 1024 * 1024;
    std::array<char, 8192> block{};
    std::string contents;

    while (input) {
        input.read(block.data(), static_cast<std::streamsize>(block.size()));
        contents.append(block.data(), static_cast<std::size_t>(input.gcount()));
        if (contents.size() > maxReportSize) {
            throw std::runtime_error("report exceeds 16 MiB: " + path.string());
        }
    }
    if (input.bad() || !input.eof()) {
        throw std::runtime_error("cannot read report: " + path.string());
    }

    try {
        return JsonReportParser(contents).parse();
    } catch (const std::exception& error) {
        throw std::runtime_error(path.string() + ": " + error.what());
    }
}

std::vector<PortChange> ReportComparator::compare(const ScanReport& before,
                                                   const ScanReport& after) const
{
    if (before.address() != after.address()) {
        throw std::invalid_argument("reports must refer to the same loopback address");
    }

    // Оба отчёта отсортированы по порту. Сравнение проходит по ним за один проход.
    const auto& previous = before.results();
    const auto& current = after.results();
    auto oldPort = previous.begin();
    auto newPort = current.begin();
    std::vector<PortChange> changes;

    while (oldPort != previous.end() || newPort != current.end()) {
        if (newPort == current.end() ||
            (oldPort != previous.end() && oldPort->port < newPort->port)) {
            changes.push_back({oldPort->port, *oldPort, std::nullopt});
            ++oldPort;
        } else if (oldPort == previous.end() || newPort->port < oldPort->port) {
            changes.push_back({newPort->port, std::nullopt, *newPort});
            ++newPort;
        } else {
            if (oldPort->state != newPort->state || oldPort->errorNumber != newPort->errorNumber) {
                changes.push_back({oldPort->port, *oldPort, *newPort});
            }
            ++oldPort;
            ++newPort;
        }
    }

    return changes;
}
