#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#define NOMINMAX
#include <windows.h>
#include <process.h>
#define XHA_GETPID _getpid
#else
#include <fcntl.h>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>
#define XHA_GETPID getpid
#endif

using Literal = int;
using Clause = std::vector<Literal>;

static int neg(Literal lit) { return -lit; }

struct CnfModel {
    int max_var = 0;
    std::vector<Clause> clauses;

    int newVar() { return ++max_var; }

    void addClause(const Clause& clause) {
        clauses.push_back(clause);
    }

    void atMost(int k, const std::vector<Literal>& lits) {
        int n = static_cast<int>(lits.size());
        if (k < 0) {
            addClause({});
            return;
        }
        if (k >= n) return;
        if (k == 0) {
            for (Literal lit : lits) addClause({neg(lit)});
            return;
        }

        std::vector<std::vector<int>> s(n - 1, std::vector<int>(k, 0));
        for (int i = 0; i < n - 1; ++i)
            for (int j = 0; j < k; ++j)
                s[i][j] = newVar();

        addClause({neg(lits[0]), s[0][0]});
        for (int i = 1; i < n - 1; ++i) {
            addClause({neg(lits[i]), s[i][0]});
            addClause({neg(s[i - 1][0]), s[i][0]});

            for (int j = 1; j < k; ++j) {
                addClause({neg(lits[i]), neg(s[i - 1][j - 1]), s[i][j]});
                addClause({neg(s[i - 1][j]), s[i][j]});
            }
            addClause({neg(lits[i]), neg(s[i - 1][k - 1])});
        }
        addClause({neg(lits[n - 1]), neg(s[n - 2][k - 1])});
    }

    void atLeast(int k, const std::vector<Literal>& lits) {
        int n = static_cast<int>(lits.size());
        if (k <= 0) return;
        if (k > n) {
            addClause({});
            return;
        }

        // Direct sequential counter for "at least k". The complementary
        // encoding, atMost(n-k) over the negated literals, costs O(n*(n-k))
        // variables; for a 6-round window at cols=32 that is hundreds of
        // thousands of auxiliaries per window. This counter costs O(n*k) and
        // is bidirectional: s[i][j] is true exactly when at least j+1 of the
        // first i+1 literals are true.
        std::vector<std::vector<int>> s(n, std::vector<int>(k, 0));
        for (int i = 0; i < n; ++i)
            for (int j = 0; j < k; ++j)
                s[i][j] = newVar();

        // At most i+1 literals are available, so j > i is impossible.
        for (int i = 0; i < n; ++i)
            for (int j = i + 1; j < k; ++j)
                addClause({neg(s[i][j])});

        addClause({neg(lits[0]), s[0][0]});
        addClause({neg(s[0][0]), lits[0]});

        for (int i = 1; i < n; ++i) {
            addClause({neg(s[i - 1][0]), s[i][0]});
            addClause({neg(lits[i]), s[i][0]});
            addClause({neg(s[i][0]), s[i - 1][0], lits[i]});

            for (int j = 1; j < k; ++j) {
                addClause({neg(s[i - 1][j]), s[i][j]});
                addClause({neg(s[i - 1][j - 1]), neg(lits[i]), s[i][j]});
                addClause({neg(s[i][j]), s[i - 1][j], s[i - 1][j - 1]});
                addClause({neg(s[i][j]), s[i - 1][j], lits[i]});
            }
        }

        addClause({s[n - 1][k - 1]});
    }

    void atLeastWhen(Literal enabled, int k,
                     const std::vector<Literal>& lits) {
        int n = static_cast<int>(lits.size());
        if (k <= 0) return;
        if (k > n) {
            addClause({neg(enabled)});
            return;
        }

        std::vector<Literal> complements;
        complements.reserve(n);
        for (Literal lit : lits) complements.push_back(neg(lit));

        const std::size_t first_clause = clauses.size();
        atMost(n - k, complements);

        for (std::size_t i = first_clause; i < clauses.size(); ++i) {
            Clause conditional;
            conditional.reserve(clauses[i].size() + 1);
            conditional.push_back(neg(enabled));
            conditional.insert(conditional.end(),
                               clauses[i].begin(), clauses[i].end());
            clauses[i] = std::move(conditional);
        }
    }

    void writeDimacs(const std::string& path) const {
        std::ofstream out(path, std::ios::binary);
        if (!out) throw std::runtime_error("failed to write DIMACS file");
        out << "p cnf " << max_var << " " << clauses.size() << "\n";
        for (const Clause& clause : clauses) {
            for (Literal lit : clause) out << lit << " ";
            out << "0\n";
        }
    }
};

static std::string option(int argc, char** argv, const char* name,
                          const std::string& fallback) {
    std::string prefix = std::string(name) + "=";
    for (int i = 1; i < argc; ++i) {
        std::string arg(argv[i]);
        if (arg.rfind(prefix, 0) == 0) return arg.substr(prefix.size());
        if (arg == name && i + 1 < argc) return argv[i + 1];
    }
    return fallback;
}

static bool hasOption(int argc, char** argv, const char* name) {
    for (int i = 1; i < argc; ++i)
        if (std::strcmp(argv[i], name) == 0) return true;
    return false;
}

static std::string quoteShellArg(const std::string& arg) {
#if defined(_WIN32)
    std::string out = "\"";
    for (char ch : arg) {
        if (ch == '"') out.push_back('\\');
        out.push_back(ch);
    }
    out.push_back('"');
    return out;
#else
    std::string out = "'";
    for (char ch : arg) {
        if (ch == '\'') out += "'\\''";
        else out.push_back(ch);
    }
    out.push_back('\'');
    return out;
#endif
}

struct WindowBound {
    int length = 0;
    int value = 0;
};

static std::vector<WindowBound> parseWindowBounds(const std::string& text) {
    std::vector<WindowBound> out;
    if (text.empty()) return out;

    std::size_t start = 0;
    while (start <= text.size()) {
        std::size_t end = text.find(',', start);
        std::string item = text.substr(
            start, end == std::string::npos ? std::string::npos : end - start);
        if (!item.empty()) {
            std::size_t sep = item.find(':');
            if (sep == std::string::npos) sep = item.find('=');
            if (sep == std::string::npos)
                throw std::runtime_error(
                    "--window-bounds expects L:value pairs separated by commas");
            WindowBound bound;
            bound.length = std::stoi(item.substr(0, sep));
            bound.value = std::stoi(item.substr(sep + 1));
            if (bound.length < 1 || bound.value < 0)
                throw std::runtime_error(
                    "--window-bounds lengths must be positive and values non-negative");
            out.push_back(bound);
        }
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return out;
}

struct BuildResult {
    CnfModel model;
    std::vector<std::vector<Literal>> x;
};

static BuildResult buildBase(int cols, int rounds, bool sym_break,
                             int period,
                             const std::vector<WindowBound>& window_bounds) {
    CnfModel model;
    const int n = 4 * cols;
    std::vector<std::vector<Literal>> x(rounds + 1,
                                        std::vector<Literal>(n, 0));

    for (int r = 0; r <= rounds; ++r)
        for (int i = 0; i < n; ++i)
            x[r][i] = model.newVar();

    for (int r = 0; r < rounds; ++r) {
        for (int c = 0; c < cols; ++c) {
            Literal d = model.newVar();
            std::vector<Literal> a, b;
            for (int row = 0; row < 4; ++row) {
                int ac = (c + row) % cols;
                a.push_back(x[r][row * cols + ac]);
                b.push_back(x[r + 1][row * cols + c]);
            }

            for (Literal v : a) model.addClause({neg(v), d});
            for (Literal v : b) model.addClause({neg(v), d});

            std::vector<Literal> ab = a;
            ab.insert(ab.end(), b.begin(), b.end());
            model.atLeastWhen(d, 5, ab);
        }
    }

    Clause start;
    for (Literal v : x[0]) start.push_back(v);
    model.addClause(start);

    if (sym_break) {
        Clause columnZero;
        for (int row = 0; row < 4; ++row)
            columnZero.push_back(x[0][row * cols]);
        model.addClause(columnZero);
    }

    if (period > 0) {
        if (period < 1 || rounds % period != 0)
            throw std::runtime_error("period must divide rounds");
        for (int r = 0; r + period <= rounds; ++r) {
            for (int i = 0; i < n; ++i) {
                model.addClause({neg(x[r][i]), x[r + period][i]});
                model.addClause({neg(x[r + period][i]), x[r][i]});
            }
        }
    }

    // A proven global lower bound (`--min-active`) is deliberately not encoded
    // here. The caller starts the search from that value and the CNF stays
    // smaller; adding the same fact as a global cardinality constraint only
    // duplicates information the driver already uses.

    // Optional redundant window constraints. A window of L consecutive rounds
    // is itself a valid L-round trail, so it must contain at least the proven
    // L-round minimum. This is pruning only: it cannot change the true optimum.
    for (const WindowBound& bound : window_bounds) {
        if (bound.length >= rounds || bound.length < 1 || bound.value <= 0)
            continue;
        for (int s = 0; s + bound.length <= rounds; ++s) {
            std::vector<Literal> window;
            window.reserve(bound.length * n);
            for (int r = s; r < s + bound.length; ++r)
                window.insert(window.end(), x[r].begin(), x[r].end());
            model.atLeast(bound.value, window);
        }
    }

    return {std::move(model), std::move(x)};
}

static std::vector<Literal> objectiveVars(const std::vector<std::vector<Literal>>& x,
                                          int rounds, int n) {
    std::vector<Literal> objective;
    objective.reserve(rounds * n);
    for (int r = 0; r < rounds; ++r)
        objective.insert(objective.end(), x[r].begin(), x[r].end());
    return objective;
}

enum class SatStatus { Sat, Unsat, Unknown };

struct SatResult {
    SatStatus status = SatStatus::Unknown;
    std::vector<Literal> model;
    std::string raw;
};

static int countActive(const SatResult& result,
                       const std::vector<std::vector<Literal>>& x,
                       int rounds, int n) {
    int count = 0;
    if (result.status != SatStatus::Sat) return count;
    for (int r = 0; r < rounds; ++r) {
        for (int i = 0; i < n; ++i) {
            Literal lit = x[r][i];
            int var = lit > 0 ? lit : -lit;
            if (var > 0 && static_cast<int>(result.model.size()) >= var &&
                result.model[var - 1] == lit) {
                count++;
            }
        }
    }
    return count;
}

static std::vector<std::vector<int>> makeTrail(
    const SatResult& result,
    const std::vector<std::vector<Literal>>& x,
    int rounds,
    int n) {
    std::vector<std::vector<int>> trail;
    if (result.status != SatStatus::Sat) return trail;

    trail.reserve(rounds + 1);
    for (int r = 0; r <= rounds; ++r) {
        std::vector<int> active;
        for (int i = 0; i < n; ++i) {
            Literal lit = x[r][i];
            int var = lit > 0 ? lit : -lit;
            if (var > 0 &&
                static_cast<int>(result.model.size()) >= var &&
                result.model[var - 1] == lit) {
                active.push_back(i);
            }
        }
        trail.push_back(std::move(active));
    }
    return trail;
}

static void writeResultJson(
    const std::string& path,
    int cols,
    int rounds,
    const std::string& status,
    int active_sboxes,
    bool active_valid,
    int lower_bound,
    bool lower_valid,
    bool optimal,
    bool solved,
    bool target_pinned,
    bool complete,
    bool restricted,
    double seconds,
    const std::vector<std::vector<int>>& trail,
    const std::vector<std::string>& flags,
    bool pretty) {
    if (path.empty()) return;

    std::ofstream out(path, std::ios::binary);
    if (!out) throw std::runtime_error("failed to write result JSON");

    if (!pretty) {
        out << "{\"cols\":" << cols
            << ",\"rounds\":" << rounds
            << ",\"status\":\"" << status << "\""
            << ",\"active_sboxes\":";
        if (active_valid) out << active_sboxes;
        else out << "null";
        out << ",\"lower_bound\":";
        if (lower_valid) out << lower_bound;
        else out << "null";
        out << ",\"optimal\":" << (optimal ? "true" : "false")
            << ",\"solved\":" << (solved ? "true" : "false")
            << ",\"target_pinned\":" << (target_pinned ? "true" : "false")
            << ",\"complete\":" << (complete ? "true" : "false")
            << ",\"restricted\":" << (restricted ? "true" : "false")
            << ",\"seconds\":" << (static_cast<long long>(seconds * 1000.0 + 0.5) / 1000.0)
            << ",\"engine\":\"MiniSat\",\"flags\":[";
        for (std::size_t i = 0; i < flags.size(); ++i) {
            if (i) out << ",";
            out << "\"" << flags[i] << "\"";
        }
        out << "],\"trail\":";
        if (trail.empty()) {
            out << "null";
        } else {
            out << "[";
            for (std::size_t r = 0; r < trail.size(); ++r) {
                if (r) out << ",";
                out << "[";
                for (std::size_t i = 0; i < trail[r].size(); ++i) {
                    if (i) out << ",";
                    out << trail[r][i];
                }
                out << "]";
            }
            out << "]";
        }
        out << "}\n";
        return;
    }

    out << "{\n";
    out << "  \"cols\": " << cols << ",\n";
    out << "  \"rounds\": " << rounds << ",\n";
    out << "  \"status\": \"" << status << "\",\n";
    out << "  \"active_sboxes\": ";
    if (active_valid) out << active_sboxes;
    else out << "null";
    out << ",\n";
    out << "  \"lower_bound\": ";
    if (lower_valid) out << lower_bound;
    else out << "null";
    out << ",\n";
    out << "  \"optimal\": " << (optimal ? "true" : "false") << ",\n";
    out << "  \"solved\": " << (solved ? "true" : "false") << ",\n";
    out << "  \"target_pinned\": " << (target_pinned ? "true" : "false") << ",\n";
    out << "  \"complete\": " << (complete ? "true" : "false") << ",\n";
    out << "  \"restricted\": " << (restricted ? "true" : "false") << ",\n";
    out << "  \"seconds\": " << (static_cast<long long>(seconds * 1000.0 + 0.5) / 1000.0) << ",\n";
    out << "  \"engine\": \"MiniSat\",\n";
    out << "  \"flags\": [";
    for (std::size_t i = 0; i < flags.size(); ++i) {
        if (i) out << ", ";
        out << "\"" << flags[i] << "\"";
    }
    out << "],\n";
    out << "  \"trail\": ";
    if (trail.empty()) {
        out << "null";
    } else {
        out << "[";
        for (std::size_t r = 0; r < trail.size(); ++r) {
            if (r) out << ", ";
            out << "[";
            for (std::size_t i = 0; i < trail[r].size(); ++i) {
                if (i) out << ", ";
                out << trail[r][i];
            }
            out << "]";
        }
        out << "]";
    }
    out << "\n}\n";
}

static std::string uniquePath(const std::string& dir,
                              const std::string& stem,
                              const std::string& extension) {
    static unsigned long counter = 0;
    auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
    std::ostringstream name;
    name << stem << "-" << XHA_GETPID() << "-" << stamp << "-"
         << (++counter) << extension;
    return (std::filesystem::path(dir) / name.str()).string();
}

struct ProcessResult {
    int exit_code = -1;
    bool timed_out = false;
};

#if defined(_WIN32)
static ProcessResult runProcess(const std::string& command,
                                double timeout_seconds,
                                bool quiet) {
    HANDLE nul = INVALID_HANDLE_VALUE;
    if (quiet) {
        SECURITY_ATTRIBUTES sa;
        ZeroMemory(&sa, sizeof(sa));
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        nul = CreateFileA("NUL", GENERIC_WRITE,
                          FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    }

    STARTUPINFOA si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = quiet && nul != INVALID_HANDLE_VALUE
                        ? nul
                        : GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = quiet && nul != INVALID_HANDLE_VALUE
                       ? nul
                       : GetStdHandle(STD_ERROR_HANDLE);

    std::vector<char> cmd(command.begin(), command.end());
    cmd.push_back('\0');

    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    BOOL started = CreateProcessA(NULL, cmd.data(), NULL, NULL, TRUE,
                                  CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    if (nul != INVALID_HANDLE_VALUE) CloseHandle(nul);
    if (!started)
        throw std::runtime_error("failed to start MiniSat (CreateProcess)");

    DWORD wait_ms = INFINITE;
    if (timeout_seconds > 0.0) {
        double ms = timeout_seconds * 1000.0;
        wait_ms = ms >= 2147483647.0 ? INFINITE
                                     : static_cast<DWORD>(ms + 0.5);
        if (wait_ms == 0) wait_ms = 1;
    }

    ProcessResult out;
    DWORD wait = WaitForSingleObject(pi.hProcess, wait_ms);
    if (wait == WAIT_TIMEOUT) {
        out.timed_out = true;
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
    } else if (wait == WAIT_OBJECT_0) {
        DWORD code = 0;
        if (GetExitCodeProcess(pi.hProcess, &code)) out.exit_code = (int)code;
    } else {
        out.timed_out = true;
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
    }

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return out;
}
#else
static ProcessResult runProcess(const std::string& command,
                                double timeout_seconds,
                                bool quiet) {
    pid_t pid = fork();
    if (pid < 0) throw std::runtime_error("failed to fork MiniSat");
    if (pid == 0) {
        if (quiet) {
            int devnull = open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                dup2(devnull, STDOUT_FILENO);
                dup2(devnull, STDERR_FILENO);
                close(devnull);
            }
        }
        execl("/bin/sh", "sh", "-c", command.c_str(), (char*)NULL);
        _exit(127);
    }

    ProcessResult out;
    auto started = std::chrono::steady_clock::now();
    while (true) {
        int status = 0;
        pid_t done = waitpid(pid, &status, WNOHANG);
        if (done == pid) {
            out.exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : -1;
            return out;
        }
        if (done < 0) throw std::runtime_error("waitpid failed");

        double elapsed = std::chrono::duration<double>(
            std::chrono::steady_clock::now() - started).count();
        if (timeout_seconds > 0.0 && elapsed >= timeout_seconds) {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            out.timed_out = true;
            return out;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
}
#endif

static SatResult runMiniSat(const std::string& cnf_path,
                            const std::string& result_path,
                            const std::string& minisat,
                            double remaining,
                            bool verbose,
                            bool quiet) {
    std::error_code ec;
    std::filesystem::remove(result_path, ec);
    if (remaining <= 0.0) return {};

    // Do not pass -cpu-lim. This MiniSat build does not implement it on
    // Windows, so the parent process enforces a wall-clock deadline instead.
    std::string command =
        quoteShellArg(minisat) +
        " -verb=" + std::string(verbose ? "1" : "0") +
        " " + quoteShellArg(cnf_path) +
        " " + quoteShellArg(result_path);

    ProcessResult process = runProcess(command, remaining, quiet);

    std::ifstream result(result_path);
    if (!result) {
        SatResult out;
        out.raw = process.timed_out ? "TIMEOUT" : "NO_RESULT";
        return out;
    }

    SatResult out;
    std::string word;
    result >> word;
    out.raw = word;

    if (word == "SAT") {
        out.status = SatStatus::Sat;
        Literal lit;
        while (result >> lit) {
            if (lit == 0) break;
            int var = lit > 0 ? lit : -lit;
            if (static_cast<int>(out.model.size()) < var)
                out.model.resize(var, 0);
            out.model[var - 1] = lit;
        }
    } else if (word == "UNSAT") {
        out.status = SatStatus::Unsat;
    } else {
        // MiniSat writes INDET on a timeout or interrupt. Anything other than
        // an explicit SAT or UNSAT must never be treated as a proof.
        out.status = SatStatus::Unknown;
    }
    return out;
}

static std::string executableDirectory(const char* argv0) {
    std::filesystem::path executable = std::filesystem::absolute(argv0);
    std::string dir = executable.parent_path().string();
#if defined(_WIN32)
    for (char& ch : dir) {
        if (ch == '/') ch = '\\';
    }
#endif
    return dir;
}

int main(int argc, char** argv) {
    try {
        int cols = std::stoi(option(argc, argv, "--cols", "32"));
        int rounds = std::stoi(option(argc, argv, "--rounds", "4"));
        double time_limit = std::stod(option(argc, argv, "--time-limit", "120"));
        bool sym_break = !hasOption(argc, argv, "--no-sym-break");
        int min_active = std::stoi(option(argc, argv, "--min-active", "0"));

        std::string target_text = option(argc, argv, "--target", "");
        std::string period_text = option(argc, argv, "--period", "");
        std::string window_text = option(argc, argv, "--window-bounds", "");
        std::string json_path = option(argc, argv, "--json", "");
        std::string witness_path = option(argc, argv, "--witness", "");
        std::string minisat_override = option(argc, argv, "--minisat", "");
        std::string keep_cnf = option(argc, argv, "--keep-cnf", "");
        bool stats = hasOption(argc, argv, "--stats");
        int target = target_text.empty() ? -1 : std::stoi(target_text);
        int period = period_text.empty() ? 0 : std::stoi(period_text);
        auto window_bounds = parseWindowBounds(window_text);
        bool quiet = hasOption(argc, argv, "--quiet");
        bool verbose = hasOption(argc, argv, "--verbose");
        bool pretty = !hasOption(argc, argv, "--compact");

        std::vector<std::string> flags;
        if (quiet) flags.push_back("--quiet");
        if (verbose) flags.push_back("--verbose");
        if (hasOption(argc, argv, "--pretty")) flags.push_back("--pretty");
        if (!pretty) flags.push_back("--compact");
        if (target >= 0) flags.push_back("--target=" + std::to_string(target));
        if (period > 0) flags.push_back("--period=" + std::to_string(period));
        if (!window_text.empty()) flags.push_back("--window-bounds=" + window_text);
        if (!json_path.empty()) flags.push_back("--json");
        if (!witness_path.empty()) flags.push_back("--witness");

        if (cols != 4 && cols != 32 && cols != 64 && cols != 128)
            throw std::runtime_error("--cols must be one of 4, 32, 64, 128");
        if (rounds < 1) throw std::runtime_error("--rounds must be at least 1");
        if (min_active < 0) min_active = 0;

        std::string dir = executableDirectory(argv[0]);
#if defined(_WIN32)
        std::string minisat = dir + "\\minisat.exe";
#else
        std::string minisat = dir + "/minisat";
#endif
        if (!minisat_override.empty()) minisat = minisat_override;
        if (!std::filesystem::exists(minisat))
            throw std::runtime_error("MiniSat not found: " + minisat);

        const int n = 4 * cols;
        auto base = buildBase(cols, rounds, sym_break, period,
                              window_bounds);
        auto objective = objectiveVars(base.x, rounds, n);
        const int upper_limit = rounds * n;
        if (min_active > upper_limit)
            throw std::runtime_error("--min-active exceeds the number of state bytes");

        bool restricted = period > 0;
        auto started = std::chrono::steady_clock::now();
        auto deadline = started + std::chrono::duration_cast<
            std::chrono::steady_clock::duration>(
            std::chrono::duration<double>(time_limit > 0.0 ? time_limit : 1e9));
        auto remainingSeconds = [&]() {
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return 0.0;
            return std::chrono::duration<double>(deadline - now).count();
        };
        auto elapsedSeconds = [&]() {
            return std::chrono::duration<double>(
                std::chrono::steady_clock::now() - started).count();
        };

        auto runModel = [&](CnfModel model) {
            std::string cnf = keep_cnf.empty()
                                  ? uniquePath(dir, "active-sboxes", ".cnf")
                                  : keep_cnf;
            std::string result = uniquePath(dir, "active-sboxes-result", ".txt");
            model.writeDimacs(cnf);
            if (stats) {
                std::cerr << "cnf: vars=" << model.max_var
                          << " clauses=" << model.clauses.size() << "\n";
            }
            double remaining = remainingSeconds();
            SatResult sat = runMiniSat(cnf, result, minisat, remaining,
                                       verbose, quiet);
            std::error_code ec;
            if (keep_cnf.empty()) std::filesystem::remove(cnf, ec);
            std::filesystem::remove(result, ec);
            return sat;
        };

        if (target >= 0) {
            // A target query is a bounded witness search, not an equality. The
            // caller pairs it with a proven lower bound: if this returns a
            // trail with at most `target` active S-boxes and the caller already
            // knows the minimum is at least `target`, the two meet and the
            // value is exact. Encoding equality would add a huge atLeast
            // counter and is unnecessary.
            CnfModel model = base.model;
            model.atMost(target, objective);
            SatResult witness = runModel(std::move(model));
            double seconds = elapsedSeconds();

            if (witness.status == SatStatus::Sat) {
                int actual = countActive(witness, base.x, rounds, n);
                if (actual > target)
                    throw std::runtime_error(
                        "internal error: target witness exceeds the requested bound");
                auto target_trail = makeTrail(witness, base.x, rounds, n);
                if (!quiet) {
                    std::cout << "cols=" << cols << " rounds=" << rounds
                              << ": found a valid trail with " << actual
                              << " active S-boxes (<= " << target
                              << ", SATISFIABLE)\n";
                }
                writeResultJson(json_path, cols, rounds, "SATISFIABLE",
                                actual, true, 0, false, false, true, true,
                                true, restricted, seconds, target_trail, flags,
                                pretty);
                if (!witness_path.empty()) {
                    writeResultJson(witness_path, cols, rounds, "SATISFIABLE",
                                    actual, true, 0, false, false, true, true,
                                    true, restricted, seconds, target_trail,
                                    flags, pretty);
                    if (!quiet) std::cout << "  witness -> " << witness_path << "\n";
                }
                return 0;
            }

            if (witness.status == SatStatus::Unsat) {
                if (!quiet) {
                    std::cout << "cols=" << cols << " rounds=" << rounds
                              << ": target " << target
                              << " not satisfiable (UNSATISFIABLE)\n";
                }
                writeResultJson(json_path, cols, rounds, "UNSATISFIABLE",
                                0, false, 0, false, false, true, true,
                                true, restricted, seconds, {}, flags, pretty);
                if (!witness_path.empty()) {
                    writeResultJson(witness_path, cols, rounds, "UNSATISFIABLE",
                                    0, false, 0, false, false, true, true,
                                    true, restricted, seconds, {}, flags,
                                    pretty);
                }
                return 3;
            }

            if (!quiet) {
                std::cout << "cols=" << cols << " rounds=" << rounds
                          << ": target " << target
                          << " is UNKNOWN (solver limit reached)\n";
            }
            writeResultJson(json_path, cols, rounds, "UNKNOWN",
                            0, false, 0, false, false, false, true,
                            false, restricted, seconds, {}, flags, pretty);
            if (!witness_path.empty()) {
                writeResultJson(witness_path, cols, rounds, "UNKNOWN",
                                0, false, 0, false, false, false, true,
                                false, restricted, seconds, {}, flags,
                                pretty);
            }
            return 4;
        }

        int lower = min_active;
        int upper = upper_limit;
        SatResult witness;
        bool have_witness = false;
        bool complete = true;

        auto runAtMost = [&](int k) {
            CnfModel model = base.model;
            model.atMost(k, objective);
            return runModel(std::move(model));
        };

        while (lower < upper) {
            if (remainingSeconds() <= 0.0) {
                complete = false;
                break;
            }
            int mid = lower + (upper - lower) / 2;
            SatResult attempt = runAtMost(mid);

            if (attempt.status == SatStatus::Sat) {
                int actual = countActive(attempt, base.x, rounds, n);
                if (actual < lower) {
                    throw std::runtime_error(
                        "SAT witness violates the proven lower bound");
                }
                if (actual < upper) {
                    upper = actual;
                    witness = attempt;
                    have_witness = true;
                }
            } else if (attempt.status == SatStatus::Unsat) {
                lower = mid + 1;
            } else {
                complete = false;
                break;
            }
        }

        bool optimal = false;
        bool solved = false;
        std::string status;
        int active_sboxes = 0;
        bool active_valid = false;

        if (complete && lower == upper) {
            if (have_witness &&
                countActive(witness, base.x, rounds, n) == lower) {
                optimal = true;
                solved = true;
            } else {
                // `lower` is already a proven lower bound, so a witness with at
                // most `lower` active S-boxes must have exactly `lower`. This
                // avoids the expensive atLeast(lower) equality encoding.
                CnfModel model = base.model;
                model.atMost(lower, objective);
                SatResult exact = runModel(std::move(model));
                if (exact.status == SatStatus::Sat) {
                    int actual = countActive(exact, base.x, rounds, n);
                    if (actual != lower)
                        throw std::runtime_error(
                            "internal contradiction: witness below proven lower bound");
                    witness = exact;
                    have_witness = true;
                    optimal = true;
                    solved = true;
                } else if (exact.status == SatStatus::Unsat) {
                    throw std::runtime_error(
                        "internal contradiction: proven minimum is UNSAT");
                } else {
                    complete = false;
                }
            }
        }

        double seconds = elapsedSeconds();
        if (optimal) {
            status = "OPTIMAL";
            active_sboxes = lower;
            active_valid = true;
        } else if (have_witness) {
            status = "FEASIBLE";
            active_sboxes = upper;
            active_valid = true;
        } else {
            status = "UNKNOWN";
        }

        if (!quiet) {
            if (optimal) {
                std::cout << "cols=" << cols << " rounds=" << rounds
                          << ": active S-boxes = " << lower
                          << " (OPTIMAL, " << seconds << "s)\n";
            } else if (have_witness) {
                std::cout << "cols=" << cols << " rounds=" << rounds
                          << ": active S-boxes <= " << upper
                          << " (FEASIBLE, lower bound " << lower << ", "
                          << seconds << "s)\n";
            } else {
                std::cout << "cols=" << cols << " rounds=" << rounds
                          << ": UNKNOWN (lower bound " << lower << ", "
                          << seconds << "s)\n";
            }
        }

        auto result_trail = makeTrail(witness, base.x, rounds, n);
        if (!witness_path.empty()) {
            writeResultJson(witness_path, cols, rounds, status,
                            active_sboxes, active_valid, lower, true,
                            optimal, solved, false, complete, restricted,
                            seconds, result_trail, flags, pretty);
            if (!quiet) std::cout << "  witness -> " << witness_path << "\n";
        }
        if (!json_path.empty()) {
            writeResultJson(json_path, cols, rounds, status,
                            active_sboxes, active_valid, lower, true,
                            optimal, solved, false, complete, restricted,
                            seconds, result_trail, flags, pretty);
            if (!quiet) std::cout << "  json -> " << json_path << "\n";
        }

        if (optimal) return 0;
        if (have_witness) return 3;
        return 4;
    } catch (const std::exception& ex) {
        std::cerr << "error: " << ex.what() << "\n";
        return 2;
    }
}
