// MyPinTool_callgraph_main.cpp
// PIN tool: per-function instruction counts, call counts, call graph limited to main executable,
// and DOT output for Graphviz. Build with your PIN kit like other example tools.

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmaybe-uninitialized"
#pragma GCC diagnostic ignored "-Wuninitialized"
#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <unordered_map>
#include <map>
#include <mutex>
#include <algorithm>
#include "pin.H"
#pragma GCC diagnostic pop

using Addr = ADDRINT;
using CountT = UINT64;

struct FuncStats {
    std::string name;
    Addr address = 0;
    CountT call_count = 0;
    CountT ins_count = 0;
    std::map<Addr, CountT> callees; // callee_addr -> times called
};

static std::mutex stats_mutex;
static std::unordered_map<Addr, FuncStats> stats; // keyed by routine address
static TLS_KEY tls_key;
KNOB<std::string> KnobOutputFile(KNOB_MODE_WRITEONCE, "pintool", "o", "callgraph_main.out", "Output file");

// Per-thread call stack
struct ThreadData { std::vector<Addr> call_stack; };
static ThreadData* GetThreadData(THREADID tid) { return static_cast<ThreadData*>(PIN_GetThreadData(tls_key, tid)); }

static VOID CountInstruction(Addr raddr) {
    std::lock_guard<std::mutex> lock(stats_mutex);
    auto it = stats.find(raddr);
    if (it != stats.end()) it->second.ins_count++;
}

static VOID RoutineEntry(Addr raddr, THREADID tid) {
    std::lock_guard<std::mutex> lock(stats_mutex);
    auto &fs = stats[raddr];
    fs.call_count++;
    ThreadData* td = GetThreadData(tid);
    if (!td) return;
    if (!td->call_stack.empty()) {
        Addr caller = td->call_stack.back();
        stats[caller].callees[raddr] += 1;
    }
    td->call_stack.push_back(raddr);
}

static VOID RoutineExit(THREADID tid) {
    ThreadData* td = GetThreadData(tid);
    if (td && !td->call_stack.empty()) td->call_stack.pop_back();
}

static BOOL IsInMainExecutable(RTN rtn) {
    ADDRINT addr = RTN_Address(rtn);
    IMG img = IMG_FindByAddress(addr);
    return IMG_Valid(img) && IMG_IsMainExecutable(img);
}

static VOID Routine(RTN rtn, VOID* v) {
    // Instrument only routines from main executable
    if (!IsInMainExecutable(rtn)) return;

    RTN_Open(rtn);
    Addr raddr = RTN_Address(rtn);
    std::string rname = RTN_Name(rtn);

    {
        std::lock_guard<std::mutex> lock(stats_mutex);
        auto &fs = stats[raddr];
        if (fs.name.empty()) { fs.name = rname; fs.address = raddr; }
    }

    RTN_InsertCall(rtn, IPOINT_BEFORE, (AFUNPTR)RoutineEntry,
                   IARG_ADDRINT, raddr, IARG_THREAD_ID, IARG_END);
    RTN_InsertCall(rtn, IPOINT_AFTER, (AFUNPTR)RoutineExit, IARG_THREAD_ID, IARG_END);

    for (INS ins = RTN_InsHead(rtn); INS_Valid(ins); ins = INS_Next(ins)) {
        INS_InsertCall(ins, IPOINT_BEFORE, (AFUNPTR)CountInstruction, IARG_ADDRINT, raddr, IARG_END);
    }

    RTN_Close(rtn);
}

static VOID ThreadStart(THREADID tid, CONTEXT* c, INT32 f, VOID* v) {
    ThreadData* td = new ThreadData();
    PIN_SetThreadData(tls_key, td, tid);
}
static VOID ThreadFini(THREADID tid, const CONTEXT* c, INT32 code, VOID* v) {
    ThreadData* td = GetThreadData(tid);
    delete td;
    PIN_SetThreadData(tls_key, 0, tid);
}

static void PrintIndented(std::ofstream &out, int indent, const FuncStats &f, CountT total_ins) {
    for (int i=0;i<indent;i++) out << "  ";
    double pct = total_ins ? (100.0 * f.ins_count / total_ins) : 0.0;
    out << f.name << " @" << std::hex << f.address << std::dec
        << "  calls=" << f.call_count
        << "  ins=" << f.ins_count
        << "  %ins=" << pct << "\n";
}

static void DFS_print(std::ofstream &out, Addr a, std::unordered_map<Addr,bool> &vis, int indent, CountT total_ins) {
    if (vis[a]) return;
    vis[a] = true;
    const FuncStats &f = stats[a];
    PrintIndented(out, indent, f, total_ins);
    std::vector<std::pair<Addr, CountT>> cvec;
    for (auto &ce : f.callees) cvec.emplace_back(ce.first, ce.second);
    std::sort(cvec.begin(), cvec.end(), [&](auto &x, auto &y){
        CountT ix = stats.count(x.first) ? stats[x.first].ins_count : 0;
        CountT iy = stats.count(y.first) ? stats[y.first].ins_count : 0;
        if (ix != iy) return ix > iy;
        return x.second > y.second;
    });
    for (auto &p : cvec) {
        if (stats.count(p.first)) DFS_print(out, p.first, vis, indent+1, total_ins);
    }
}

static std::string SanitizeLabel(const std::string &s) {
    std::string out;
    for (char c : s) {
        if (c == '"' || c == '\\') out.push_back('\\');
        out.push_back(c);
    }
    return out;
}

static VOID Fini(INT32 code, VOID* v) {
    std::string base = KnobOutputFile.Value();
    std::ofstream out(base.c_str());
    std::ofstream dot((base + ".dot").c_str());
    if (!out.is_open() || !dot.is_open()) return;

    CountT total_ins = 0;
    {
        std::lock_guard<std::mutex> lock(stats_mutex);
        for (auto &kv : stats) total_ins += kv.second.ins_count;
    }

    out << "Total instructions recorded (main exe): " << total_ins << "\n\n";

    Addr root = 0;
    {
        std::lock_guard<std::mutex> lock(stats_mutex);
        for (auto &kv : stats) if (kv.second.name == "main") { root = kv.first; break; }
        if (!root) {
            Addr best = 0; CountT bestins = 0;
            for (auto &kv : stats) if (kv.second.ins_count > bestins) { best = kv.first; bestins = kv.second.ins_count; }
            root = best;
        }
    }

    out << "Call graph (root = " << (root ? stats[root].name : std::string("NONE")) << "):\n";
    std::unordered_map<Addr,bool> visited;
    if (root) DFS_print(out, root, visited, 0, total_ins);

    out << "\nTop functions by instruction count (main exe):\n";
    {
        std::vector<FuncStats> v;
        std::lock_guard<std::mutex> lock(stats_mutex);
        for (auto &kv : stats) v.push_back(kv.second);
        std::sort(v.begin(), v.end(), [](const FuncStats &a, const FuncStats &b){ return a.ins_count > b.ins_count; });
        int n = 0;
        for (auto &f : v) {
            out << ++n << ". " << f.name << " @" << std::hex << f.address << std::dec
                << " calls=" << f.call_count << " ins=" << f.ins_count << "\n";
            if (n >= 200) break;
        }
    }

    // DOT output
    dot << "digraph callgraph {\n";
    dot << "  node [shape=box, fontsize=10];\n";
    {
        std::lock_guard<std::mutex> lock(stats_mutex);
        // nodes
        for (const auto &kv : stats) {
            const FuncStats &f = kv.second;
            std::ostringstream lbl;
            lbl << SanitizeLabel(f.name) << "\\nins=" << f.ins_count << " calls=" << f.call_count;
            dot << "  \"" << std::hex << f.address << std::dec << "\""
                << " [label=\"" << lbl.str() << "\"];\n";
        }
        // edges
        for (const auto &kv : stats) {
            Addr caller = kv.first;
            for (const auto &ce : kv.second.callees) {
                Addr callee = ce.first;
                CountT cnt = ce.second;
                dot << "  \"" << std::hex << caller << std::dec << "\" -> \"" << std::hex << callee << std::dec << "\""
                    << " [label=\"" << cnt << "\"];\n";
            }
        }
    }
    dot << "}\n";

    out.close();
    dot.close();

    std::cout << "Wrote: " << base << " and " << (base + ".dot") << "\n";
    std::cout << "Render: dot -Tpng " << (base + ".dot") << " -o callgraph.png\n";
}

int main(int argc, char* argv[]) {
    PIN_InitSymbols();
    if (PIN_Init(argc, argv)) return 1;

    tls_key = PIN_CreateThreadDataKey(0);
    RTN_AddInstrumentFunction(Routine, 0);
    PIN_AddThreadStartFunction(ThreadStart, 0);
    PIN_AddThreadFiniFunction(ThreadFini, 0);
    PIN_AddFiniFunction(Fini, 0);

    PIN_StartProgram();
    return 0;
}
