// park-monitor: ETW-based CPU core parking monitor
// Requires Administrator privileges for ETW tracing

#define INITGUID
#define NOMINMAX
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <cstdio>
#include <cstring>
#include <vector>
#include <deque>
#include <atomic>
#include <thread>
#include <mutex>
#include <chrono>
#include <algorithm>

// ----------------------------------------------------------------------------
// ETW Provider: Microsoft-Windows-Kernel-Processor-Power
// {0F67E49F-FE51-4E9F-B490-6F2948CC6027}
// Event 14 = core parked, Event 15 = core unparked
// UserData layout: UINT64 PpmCheckTime, UINT16 Group, UINT8 Number
// ----------------------------------------------------------------------------
DEFINE_GUID(KERNEL_PROCESSOR_POWER_GUID,
    0x0f67e49f, 0xfe51, 0x4e9f,
    0xb4, 0x90, 0x6f, 0x29, 0x48, 0xcc, 0x60, 0x27);

static const WCHAR SESSION_NAME[] = L"park-monitor-session";
static const int MAX_HISTORY = 512; // max history entries to keep

using SteadyClock = std::chrono::steady_clock;
using TimePoint   = SteadyClock::time_point;

// ----------------------------------------------------------------------------
// Per-core state
// ----------------------------------------------------------------------------
struct CoreState
{
    WORD  group;
    BYTE  logicalIndex;
    BYTE  coreIndex;
    BYTE  efficiencyClass; // 0 = E-core (or uniform), 1+ = P-core
    bool  parked;
    TimePoint lastChange;

    // History tracking: each entry = fraction of 1 second spent active [0..1]
    std::deque<float> history;
    TimePoint  bucketStart;       // when current 1s bucket started
    double     activeMsInBucket;  // accumulated active ms in current bucket
    TimePoint  lastAccounted;     // last time we accounted active/parked time
};

static std::vector<CoreState>  g_cores;
static std::mutex              g_mutex;
static std::atomic<bool>       g_running{true};
static bool                    g_isHybrid = false;

// ETW handles
static TRACEHANDLE g_hSession = 0;
static TRACEHANDLE g_hTrace   = INVALID_PROCESSTRACE_HANDLE;

// Console
static HANDLE                  g_hConsole = INVALID_HANDLE_VALUE;
static HANDLE                  g_hConsoleIn = INVALID_HANDLE_VALUE;
static std::vector<CHAR_INFO>  g_chars;
static int                     g_conW = 0;
static int                     g_conH = 0;

// Refresh rate
static std::atomic<int>        g_refreshHz{2}; // default 2 Hz (500ms)
static const int               g_validHz[] = {2, 10, 20, 30};

// ----------------------------------------------------------------------------
// History helpers (caller must hold g_mutex)
// ----------------------------------------------------------------------------

// Account time from lastAccounted to 'now' in the current state,
// then finalize any completed 1-second buckets.
static void AccountTime(CoreState& core, TimePoint now)
{
    // Accumulate time in current state since last accounted
    double elapsedMs = std::chrono::duration<double, std::milli>(now - core.lastAccounted).count();
    if (elapsedMs > 0.0 && !core.parked)
        core.activeMsInBucket += elapsedMs;
    core.lastAccounted = now;

    // Finalize any completed 1-second buckets
    for (;;)
    {
        double bucketElapsedMs = std::chrono::duration<double, std::milli>(now - core.bucketStart).count();
        if (bucketElapsedMs < 1000.0)
            break;

        // Figure out how much of the bucket's last portion belongs to current state
        TimePoint bucketEnd = core.bucketStart + std::chrono::seconds(1);
        double overshootMs = std::chrono::duration<double, std::milli>(now - bucketEnd).count();

        // If core is active, some of activeMsInBucket belongs to the NEXT bucket
        double activeForThisBucket = core.activeMsInBucket;
        double activeForNextBucket = 0.0;
        if (!core.parked && overshootMs > 0.0)
        {
            activeForNextBucket = std::min(overshootMs, activeForThisBucket);
            activeForThisBucket -= activeForNextBucket;
        }

        float fraction = (float)std::clamp(activeForThisBucket / 1000.0, 0.0, 1.0);
        core.history.push_back(fraction);
        if ((int)core.history.size() > MAX_HISTORY)
            core.history.pop_front();

        core.bucketStart = bucketEnd;
        core.activeMsInBucket = activeForNextBucket;
    }
}

// ----------------------------------------------------------------------------
// Enumerate cores using GetSystemCpuSetInformation
// ----------------------------------------------------------------------------
static bool EnumerateCores()
{
    HANDLE hProc = GetCurrentProcess();
    ULONG bufSize = 0;
    GetSystemCpuSetInformation(nullptr, 0, &bufSize, hProc, 0);
    if (bufSize == 0) return false;

    auto buf = std::make_unique<BYTE[]>(bufSize);
    if (!GetSystemCpuSetInformation(
            reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(buf.get()),
            bufSize, &bufSize, hProc, 0))
        return false;

    BYTE maxEff = 0;
    auto now = SteadyClock::now();
    BYTE* ptr = buf.get();
    for (ULONG off = 0; off < bufSize; )
    {
        auto* info = reinterpret_cast<PSYSTEM_CPU_SET_INFORMATION>(ptr);
        if (info->Type == CpuSetInformation)
        {
            CoreState cs{};
            cs.group           = info->CpuSet.Group;
            cs.logicalIndex    = info->CpuSet.LogicalProcessorIndex;
            cs.coreIndex       = info->CpuSet.CoreIndex;
            cs.efficiencyClass = info->CpuSet.EfficiencyClass;
            cs.parked          = (info->CpuSet.Parked != 0);
            cs.lastChange      = now;
            cs.bucketStart     = now;
            cs.activeMsInBucket = 0.0;
            cs.lastAccounted   = now;
            g_cores.push_back(cs);
            if (cs.efficiencyClass > maxEff) maxEff = cs.efficiencyClass;
        }
        ptr += info->Size;
        off += info->Size;
    }

    g_isHybrid = (maxEff > 0);
    return !g_cores.empty();
}

// ----------------------------------------------------------------------------
// Find core index by (group, number)
// ----------------------------------------------------------------------------
static int FindCore(WORD group, BYTE number)
{
    for (int i = 0; i < (int)g_cores.size(); i++)
    {
        if (g_cores[i].group == group && g_cores[i].logicalIndex == number)
            return i;
    }
    return -1;
}

// ----------------------------------------------------------------------------
// ETW event callback
// ----------------------------------------------------------------------------
static void WINAPI EventRecordCallback(PEVENT_RECORD pEvent)
{
    USHORT id = pEvent->EventHeader.EventDescriptor.Id;
    if (id != 14 && id != 15) return;
    if (pEvent->UserDataLength < 11) return;

    BYTE* data = (BYTE*)pEvent->UserData;
    UINT16 group  = *(UINT16*)(data + 8);
    UINT8  number = *(UINT8*)(data + 10);
    bool   parked = (id == 14);

    std::lock_guard<std::mutex> lock(g_mutex);
    int idx = FindCore(group, number);
    if (idx >= 0)
    {
        auto now = SteadyClock::now();
        if (g_cores[idx].parked != parked)
        {
            // Account time in old state before switching
            AccountTime(g_cores[idx], now);
            g_cores[idx].parked = parked;
            g_cores[idx].lastChange = now;
        }
    }
}

// ----------------------------------------------------------------------------
// ETW session management
// ----------------------------------------------------------------------------
static EVENT_TRACE_PROPERTIES* AllocTraceProps()
{
    size_t nameBytes = (wcslen(SESSION_NAME) + 1) * sizeof(WCHAR);
    size_t totalSize = sizeof(EVENT_TRACE_PROPERTIES) + nameBytes;
    auto* p = (EVENT_TRACE_PROPERTIES*)calloc(1, totalSize);
    p->Wnode.BufferSize    = (ULONG)totalSize;
    p->Wnode.Flags         = WNODE_FLAG_TRACED_GUID;
    p->Wnode.ClientContext  = 1; // QPC
    p->LogFileMode          = EVENT_TRACE_REAL_TIME_MODE;
    p->LoggerNameOffset     = sizeof(EVENT_TRACE_PROPERTIES);
    return p;
}

static bool StartETWSession()
{
    auto* props = AllocTraceProps();
    ULONG status = StartTraceW(&g_hSession, SESSION_NAME, props);
    if (status == ERROR_ALREADY_EXISTS)
    {
        ControlTraceW(0, SESSION_NAME, props, EVENT_TRACE_CONTROL_STOP);
        free(props);
        props = AllocTraceProps();
        status = StartTraceW(&g_hSession, SESSION_NAME, props);
    }
    free(props);

    if (status != ERROR_SUCCESS)
    {
        fprintf(stderr, "StartTrace failed: %lu (run as Administrator)\n", status);
        return false;
    }

    status = EnableTraceEx2(
        g_hSession,
        &KERNEL_PROCESSOR_POWER_GUID,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_INFORMATION,
        0x3,  // MatchAnyKeyword: Perf | Diag
        0, 0, NULL);
    if (status != ERROR_SUCCESS)
    {
        fprintf(stderr, "EnableTraceEx2 failed: %lu\n", status);
        return false;
    }

    EVENT_TRACE_LOGFILEW logFile = {};
    logFile.LoggerName         = (LPWSTR)SESSION_NAME;
    logFile.ProcessTraceMode   = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logFile.EventRecordCallback = EventRecordCallback;

    g_hTrace = OpenTraceW(&logFile);
    if (g_hTrace == INVALID_PROCESSTRACE_HANDLE)
    {
        fprintf(stderr, "OpenTrace failed: %lu\n", GetLastError());
        return false;
    }

    return true;
}

static void StopETWSession()
{
    if (g_hTrace != INVALID_PROCESSTRACE_HANDLE)
    {
        CloseTrace(g_hTrace);
        g_hTrace = INVALID_PROCESSTRACE_HANDLE;
    }
    if (g_hSession != 0)
    {
        auto* props = AllocTraceProps();
        EnableTraceEx2(g_hSession, &KERNEL_PROCESSOR_POWER_GUID,
                       EVENT_CONTROL_CODE_DISABLE_PROVIDER, 0, 0, 0, 0, NULL);
        ControlTraceW(g_hSession, NULL, props, EVENT_TRACE_CONTROL_STOP);
        free(props);
        g_hSession = 0;
    }
}

// ETW processing thread entry
static void ETWThread()
{
    ULONG status = ProcessTrace(&g_hTrace, 1, NULL, NULL);
    (void)status;
}

// ----------------------------------------------------------------------------
// Console rendering
// ----------------------------------------------------------------------------
static void GetConsoleSize(int& w, int& h)
{
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(g_hConsole, &csbi))
    {
        w = csbi.srWindow.Right - csbi.srWindow.Left + 1;
        h = csbi.srWindow.Bottom - csbi.srWindow.Top + 1;
    }
}

static void PutChar(int x, int y, char c, WORD attr)
{
    if (x < 0 || x >= g_conW || y < 0 || y >= g_conH) return;
    int idx = y * g_conW + x;
    g_chars[idx].Char.AsciiChar = c;
    g_chars[idx].Attributes     = attr;
}

static void PutString(int x, int y, const char* s, WORD attr)
{
    while (*s && x < g_conW)
    {
        PutChar(x++, y, *s++, attr);
    }
}

// Color constants
static const WORD CLR_HEADER    = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY;
static const WORD CLR_PCORE     = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_INTENSITY; // bright yellow
static const WORD CLR_ECORE     = FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY; // bright cyan
static const WORD CLR_UNIFORM   = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE | FOREGROUND_INTENSITY;
static const WORD CLR_ACTIVE    = FOREGROUND_GREEN | FOREGROUND_INTENSITY;
static const WORD CLR_PARKED    = FOREGROUND_RED | FOREGROUND_INTENSITY;
static const WORD CLR_TIME      = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
static const WORD CLR_DIM       = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;

// Map activity fraction [0..1] to a CP437 shade character
static char ActivityChar(float fraction)
{
    if (fraction <= 0.0f)  return ' ';       // fully parked
    if (fraction <  0.25f) return (char)176;  // ░ light shade
    if (fraction <  0.50f) return (char)177;  // ▒ medium shade
    if (fraction <  0.75f) return (char)178;  // ▓ dark shade
    return (char)219;                          // █ full block
}

// Map activity fraction to a color (green gradient for active, red for parked)
static WORD ActivityColor(float fraction)
{
    if (fraction <= 0.0f)
        return FOREGROUND_RED;
    if (fraction < 0.50f)
        return FOREGROUND_RED | FOREGROUND_GREEN;  // dark yellow
    if (fraction < 1.0f)
        return FOREGROUND_GREEN;                   // dark green
    return FOREGROUND_GREEN | FOREGROUND_INTENSITY; // bright green
}

static void Render()
{
    int newW = 0, newH = 0;
    GetConsoleSize(newW, newH);
    if (newW != g_conW || newH != g_conH)
    {
        g_conW = newW;
        g_conH = newH;
        g_chars.resize(g_conW * g_conH);
    }

    // Clear buffer
    for (auto& c : g_chars)
    {
        c.Char.AsciiChar = ' ';
        c.Attributes = 0;
    }

    auto now = SteadyClock::now();

    // Header
    char header[256];
    int hz = g_refreshHz.load();
    snprintf(header, sizeof(header), " park-monitor : CPU Core Parking Monitor  [%d cores%s]  %d Hz  [+/-] to change  [Esc] to exit",
             (int)g_cores.size(), g_isHybrid ? ", hybrid" : "", hz);
    PutString(0, 0, header, CLR_HEADER);

    // Column headers
    int row = 2;
    int histCol; // column where history graph starts
    if (g_isHybrid)
    {
        PutString(1, row, "CORE  TYPE   STATE    TIME  HISTORY", CLR_DIM);
        histCol = 33;
    }
    else
    {
        PutString(1, row, "CORE  STATE    TIME  HISTORY", CLR_DIM);
        histCol = 26;
    }
    row++;

    // Separator
    int sepLen = g_conW - 1;
    for (int x = 1; x < sepLen && x < g_conW; x++)
        PutChar(x, row, '-', CLR_DIM);
    row++;

    // Per-core rows
    std::lock_guard<std::mutex> lock(g_mutex);
    int activeCount = 0;
    int parkedCount = 0;

    // Available width for history graph
    int histWidth = g_conW - histCol - 1;
    if (histWidth < 0) histWidth = 0;

    for (int i = 0; i < (int)g_cores.size() && row < g_conH - 2; i++)
    {
        auto& core = g_cores[i];

        // Finalize any completed history buckets up to now
        AccountTime(core, now);

        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - core.lastChange).count();
        double secs = elapsed / 1000.0;

        if (core.parked) parkedCount++; else activeCount++;

        // Core number - colored by type
        char numBuf[16];
        snprintf(numBuf, sizeof(numBuf), " %3d  ", i);

        WORD numColor;
        if (g_isHybrid)
            numColor = (core.efficiencyClass == 0) ? CLR_ECORE : CLR_PCORE;
        else
            numColor = CLR_UNIFORM;

        PutString(0, row, numBuf, numColor);
        int col = (int)strlen(numBuf);

        // Core type (only for hybrid)
        if (g_isHybrid)
        {
            const char* typeStr = (core.efficiencyClass == 0) ? "E      " : "P      ";
            WORD typeColor = (core.efficiencyClass == 0) ? CLR_ECORE : CLR_PCORE;
            PutString(col, row, typeStr, typeColor);
            col += 7;
        }

        // State
        if (core.parked)
            PutString(col, row, "PARKED   ", CLR_PARKED);
        else
            PutString(col, row, "ACTIVE   ", CLR_ACTIVE);
        col += 9;

        // Time in state
        char timeBuf[32];
        if (secs < 60.0)
            snprintf(timeBuf, sizeof(timeBuf), "%5.1fs", secs);
        else if (secs < 3600.0)
            snprintf(timeBuf, sizeof(timeBuf), "%3.0fm%02.0fs", secs / 60.0, fmod(secs, 60.0));
        else
            snprintf(timeBuf, sizeof(timeBuf), "%2.0fh%02.0fm", secs / 3600.0, fmod(secs / 60.0, 60.0));
        PutString(col, row, timeBuf, CLR_TIME);

        // History graph: most recent on the right
        if (histWidth > 0 && !core.history.empty())
        {
            int count = std::min(histWidth, (int)core.history.size());
            int startIdx = (int)core.history.size() - count;
            for (int j = 0; j < count; j++)
            {
                float f = core.history[startIdx + j];
                PutChar(histCol + (histWidth - count) + j, row, ActivityChar(f), ActivityColor(f));
            }
        }

        row++;
    }

    // Summary line
    row++;
    if (row < g_conH)
    {
        char summary[128];
        snprintf(summary, sizeof(summary), " Active: %d  Parked: %d  Total: %d",
                 activeCount, parkedCount, (int)g_cores.size());
        PutString(0, row, summary, CLR_HEADER);
    }

    // Write to console
    SMALL_RECT rect = {0, 0, (SHORT)(g_conW - 1), (SHORT)(g_conH - 1)};
    WriteConsoleOutputA(g_hConsole, g_chars.data(),
        {(SHORT)g_conW, (SHORT)g_conH}, {0, 0}, &rect);
}

// ----------------------------------------------------------------------------
// Ctrl+C handler
// ----------------------------------------------------------------------------
static BOOL WINAPI ConsoleCtrlHandler(DWORD type)
{
    if (type == CTRL_C_EVENT || type == CTRL_CLOSE_EVENT)
    {
        g_running = false;
        return TRUE;
    }
    return FALSE;
}

// ----------------------------------------------------------------------------
// Input handling - cycle refresh rate with +/-
// ----------------------------------------------------------------------------
static void CycleHz(int direction)
{
    int cur = g_refreshHz.load();
    int count = sizeof(g_validHz) / sizeof(g_validHz[0]);
    int idx = 0;
    for (int i = 0; i < count; i++)
    {
        if (g_validHz[i] == cur) { idx = i; break; }
    }
    idx += direction;
    if (idx < 0) idx = 0;
    if (idx >= count) idx = count - 1;
    g_refreshHz.store(g_validHz[idx]);
}

static void ProcessInput()
{
    DWORD numEvents = 0;
    GetNumberOfConsoleInputEvents(g_hConsoleIn, &numEvents);
    if (numEvents == 0) return;

    INPUT_RECORD records[16];
    DWORD read = 0;
    ReadConsoleInputA(g_hConsoleIn, records, 16, &read);
    for (DWORD i = 0; i < read; i++)
    {
        if (records[i].EventType != KEY_EVENT) continue;
        if (!records[i].Event.KeyEvent.bKeyDown) continue;
        char ch = records[i].Event.KeyEvent.uChar.AsciiChar;
        WORD vk = records[i].Event.KeyEvent.wVirtualKeyCode;
        if (vk == VK_ESCAPE) { g_running = false; return; }
        if (ch == '+' || ch == '=') CycleHz(1);
        else if (ch == '-' || ch == '_') CycleHz(-1);
    }
}

// ----------------------------------------------------------------------------
// main
// ----------------------------------------------------------------------------
int main(int argc, char* argv[])
{
    // Check for admin
    {
        BOOL isAdmin = FALSE;
        PSID adminGroup = NULL;
        SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
        if (AllocateAndInitializeSid(&ntAuth, 2,
                SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                0, 0, 0, 0, 0, 0, &adminGroup))
        {
            CheckTokenMembership(NULL, adminGroup, &isAdmin);
            FreeSid(adminGroup);
        }
        if (!isAdmin)
        {
            fprintf(stderr, "Error: park-monitor requires Administrator privileges for ETW tracing.\n");
            fprintf(stderr, "Please run from an elevated command prompt.\n");
            return 1;
        }
    }

    // Parse -hz argument
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-hz") == 0 && i + 1 < argc)
        {
            int hz = atoi(argv[++i]);
            if (hz == 10 || hz == 20 || hz == 30)
                g_refreshHz.store(hz);
            else if (hz <= 2)
                g_refreshHz.store(2);
            else
            {
                fprintf(stderr, "Usage: park-monitor [-hz 2|10|20|30]\n");
                return 1;
            }
        }
    }

    // Get console handles
    g_hConsole = GetStdHandle(STD_OUTPUT_HANDLE);
    g_hConsoleIn = GetStdHandle(STD_INPUT_HANDLE);
    if (g_hConsole == INVALID_HANDLE_VALUE)
    {
        fprintf(stderr, "Error: Cannot get console output handle.\n");
        return 1;
    }

    // Hide cursor
    CONSOLE_CURSOR_INFO cci;
    GetConsoleCursorInfo(g_hConsole, &cci);
    cci.bVisible = FALSE;
    SetConsoleCursorInfo(g_hConsole, &cci);

    SetConsoleCtrlHandler(ConsoleCtrlHandler, TRUE);

    // Enumerate cores
    if (!EnumerateCores())
    {
        fprintf(stderr, "Error: Failed to enumerate CPU cores.\n");
        return 1;
    }

    printf("Detected %d logical cores%s\n", (int)g_cores.size(),
           g_isHybrid ? " (hybrid: E+P cores)" : "");
    printf("Starting ETW session...\n");

    // Start ETW
    if (!StartETWSession())
    {
        fprintf(stderr, "Failed to start ETW session.\n");
        return 1;
    }

    // Launch ETW processing thread
    std::thread etwThread(ETWThread);

    // Set console input mode to allow reading key events
    SetConsoleMode(g_hConsoleIn, ENABLE_EXTENDED_FLAGS);

    // Main render loop
    while (g_running)
    {
        ProcessInput();
        Render();
        int hz = g_refreshHz.load();
        int sleepMs = 1000 / hz;
        // Sleep in small increments so we can respond to Ctrl+C and input quickly
        int steps = sleepMs / 10;
        if (steps < 1) steps = 1;
        for (int i = 0; i < steps && g_running; i++)
            Sleep(10);
    }

    // Cleanup
    StopETWSession();
    if (etwThread.joinable())
        etwThread.join();

    // Clear screen and restore cursor
    {
        COORD origin = {0, 0};
        DWORD written = 0;
        int w = 0, h = 0;
        GetConsoleSize(w, h);
        DWORD total = (DWORD)(w * h);
        FillConsoleOutputCharacterA(g_hConsole, ' ', total, origin, &written);
        FillConsoleOutputAttribute(g_hConsole, FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE, total, origin, &written);
        SetConsoleCursorPosition(g_hConsole, origin);
    }
    cci.bVisible = TRUE;
    SetConsoleCursorInfo(g_hConsole, &cci);

    return 0;
}
