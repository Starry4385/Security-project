#include "DashboardEngine.h"

#include <Iphlpapi.h>
#include <TlHelp32.h>
#include <algorithm>
#include <cwchar>

namespace
{
    ULARGE_INTEGER AsInteger(const FILETIME& value) noexcept
    {
        ULARGE_INTEGER result{};
        result.LowPart = value.dwLowDateTime;
        result.HighPart = value.dwHighDateTime;
        return result;
    }
}

DashboardEngine::DashboardEngine() noexcept
{
    FILETIME idle{}, kernel{}, user{};
    if (GetSystemTimes(&idle, &kernel, &user))
    {
        previousIdle_ = AsInteger(idle);
        previousKernel_ = AsInteger(kernel);
        previousUser_ = AsInteger(user);
    }
    previousNetworkTick_ = GetTickCount64();
}

DashboardSnapshot DashboardEngine::Capture() noexcept
{
    DashboardSnapshot snapshot{};
    snapshot.cpuPercent = ReadCpuUsage();
    snapshot.memoryPercent = ReadMemoryUsage();
    snapshot.diskPercent = ReadDiskUsage();
    ReadNetwork(snapshot.networkUploadKbps, snapshot.networkDownloadKbps);
    snapshot.uptimeSeconds = GetTickCount64() / 1000ULL;
    snapshot.processCount = ReadProcessCount();
    snapshot.connectionCount = ReadConnectionCount();
    return snapshot;
}

double DashboardEngine::ReadCpuUsage() noexcept
{
    FILETIME idleTime{}, kernelTime{}, userTime{};
    if (!GetSystemTimes(&idleTime, &kernelTime, &userTime)) return 0;
    const auto idle = AsInteger(idleTime);
    const auto kernel = AsInteger(kernelTime);
    const auto user = AsInteger(userTime);
    const auto idleDelta = idle.QuadPart - previousIdle_.QuadPart;
    const auto totalDelta = (kernel.QuadPart - previousKernel_.QuadPart) + (user.QuadPart - previousUser_.QuadPart);
    previousIdle_ = idle; previousKernel_ = kernel; previousUser_ = user;
    if (totalDelta == 0) return 0;
    return std::clamp((1.0 - static_cast<double>(idleDelta) / static_cast<double>(totalDelta)) * 100.0, 0.0, 100.0);
}

double DashboardEngine::ReadMemoryUsage() noexcept
{
    MEMORYSTATUSEX memory{ sizeof(memory) };
    return GlobalMemoryStatusEx(&memory) ? static_cast<double>(memory.dwMemoryLoad) : 0;
}

double DashboardEngine::ReadDiskUsage() noexcept
{
    wchar_t windowsDirectory[MAX_PATH]{};
    if (!GetWindowsDirectoryW(windowsDirectory, MAX_PATH)) return 0;
    wchar_t root[] = L"C:\\";
    root[0] = windowsDirectory[0];
    ULARGE_INTEGER available{}, total{}, free{};
    if (!GetDiskFreeSpaceExW(root, &available, &total, &free) || total.QuadPart == 0) return 0;
    return (1.0 - static_cast<double>(free.QuadPart) / static_cast<double>(total.QuadPart)) * 100.0;
}

std::uint32_t DashboardEngine::ReadProcessCount() noexcept
{
    const HANDLE handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (handle == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W entry{ sizeof(entry) };
    std::uint32_t count = 0;
    if (Process32FirstW(handle, &entry))
        do { ++count; } while (Process32NextW(handle, &entry));
    CloseHandle(handle);
    return count;
}

std::uint32_t DashboardEngine::ReadConnectionCount() noexcept
{
    ULONG size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size == 0) return 0;
    auto* table = static_cast<MIB_TCPTABLE_OWNER_PID*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size));
    if (!table) return 0;
    const auto result = GetExtendedTcpTable(table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR ? table->dwNumEntries : 0;
    HeapFree(GetProcessHeap(), 0, table);
    return result;
}

void DashboardEngine::ReadNetwork(double& uploadKbps, double& downloadKbps) noexcept
{
    ULONG size = 0;
    GetIfTable(nullptr, &size, FALSE);
    if (size == 0) return;
    auto* table = static_cast<MIB_IFTABLE*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size));
    if (!table || GetIfTable(table, &size, FALSE) != NO_ERROR)
    {
        if (table) HeapFree(GetProcessHeap(), 0, table);
        return;
    }
    std::uint64_t received = 0, sent = 0;
    for (DWORD i = 0; i < table->dwNumEntries; ++i)
    {
        const auto& row = table->table[i];
        if (row.dwOperStatus == IF_OPER_STATUS_OPERATIONAL && row.dwType != IF_TYPE_SOFTWARE_LOOPBACK)
        {
            received += row.dwInOctets;
            sent += row.dwOutOctets;
        }
    }
    HeapFree(GetProcessHeap(), 0, table);
    const auto now = GetTickCount64();
    const auto elapsed = now - previousNetworkTick_;
    if (elapsed > 0 && previousNetworkTick_ != 0)
    {
        uploadKbps = static_cast<double>(sent - previousSentBytes_) * 1000.0 / elapsed / 1024.0;
        downloadKbps = static_cast<double>(received - previousReceivedBytes_) * 1000.0 / elapsed / 1024.0;
    }
    previousReceivedBytes_ = received;
    previousSentBytes_ = sent;
    previousNetworkTick_ = now;
}

int __cdecl StarShield_GetDashboardSnapshot(DashboardSnapshot* snapshot) noexcept
{
    if (!snapshot) return 1;
    static DashboardEngine engine;
    *snapshot = engine.Capture();
    return 0;
}
