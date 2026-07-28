#include "MonitoringEngine.h"

#include <Iphlpapi.h>
#include <TlHelp32.h>
#include <algorithm>
#include <array>
#include <cwchar>
#include <cwctype>

MonitoringEngine::MonitoringEngine() noexcept : processes_(CaptureProcesses())
{
}

void MonitoringEngine::SetActive(const bool active) noexcept
{
    const std::scoped_lock lock(mutex_);
    active_ = active;
}

void MonitoringEngine::SetCategory(const std::uint32_t index, const bool enabled) noexcept
{
    if (index >= 10) return;
    const std::scoped_lock lock(mutex_);
    const auto bit = 1u << index;
    categoryMask_ = enabled ? categoryMask_ | bit : categoryMask_ & ~bit;
    if (index == 1 && enabled) processes_ = CaptureProcesses();
}

int MonitoringEngine::Poll(MonitoringSnapshot& snapshot, MonitoringEvent& event) noexcept
{
    const std::scoped_lock lock(mutex_);
    event = {};
    if (active_ && (categoryMask_ & (1u << 1)) != 0)
    {
        auto current = CaptureProcesses();
        eventsAnalyzed_ += current.size();
        for (const auto& [processId, processName] : current)
        {
            if (processes_.contains(processId)) continue;
            event.hasEvent = 1;
            event.processId = processId;
            event.riskLevel = IsSuspicious(processName) ? 1 : 0;
            event.verdict = event.riskLevel == 0 ? 0 : 1;
            if (event.riskLevel != 0) ++suspiciousActivities_;

            SYSTEMTIME time{};
            GetLocalTime(&time);
            swprintf_s(event.timestamp, L"%02u:%02u:%02u", time.wHour, time.wMinute, time.wSecond);
            wcscpy_s(event.eventType, L"Process Creation");
            wcsncpy_s(event.source, processName.c_str(), _TRUNCATE);
            swprintf_s(event.target, L"PID %u", processId);
            break;
        }
        processes_ = std::move(current);
    }

    snapshot =
    {
        eventsAnalyzed_,
        0,
        0,
        suspiciousActivities_,
        eventsAnalyzed_ >= suspiciousActivities_ ? eventsAnalyzed_ - suspiciousActivities_ : 0,
        active_ && (categoryMask_ & (1u << 1)) != 0
            ? static_cast<std::uint32_t>(processes_.size()) : 0,
        active_ && (categoryMask_ & (1u << 3)) != 0 ? CountConnections() : 0,
        categoryMask_,
        active_ ? 1 : 0
    };
    return 0;
}

std::unordered_map<std::uint32_t, std::wstring> MonitoringEngine::CaptureProcesses() noexcept
{
    std::unordered_map<std::uint32_t, std::wstring> result;
    const auto handle = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (handle == INVALID_HANDLE_VALUE) return result;
    PROCESSENTRY32W entry{ sizeof(entry) };
    if (Process32FirstW(handle, &entry))
        do { result.emplace(entry.th32ProcessID, entry.szExeFile); }
        while (Process32NextW(handle, &entry));
    CloseHandle(handle);
    return result;
}

std::uint32_t MonitoringEngine::CountConnections() noexcept
{
    ULONG size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (size == 0) return 0;
    auto* table = static_cast<MIB_TCPTABLE_OWNER_PID*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size));
    if (!table) return 0;
    const auto count = GetExtendedTcpTable(table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR
        ? table->dwNumEntries : 0;
    HeapFree(GetProcessHeap(), 0, table);
    return count;
}

bool MonitoringEngine::IsSuspicious(const std::wstring& processName) noexcept
{
    auto lower = processName;
    std::transform(lower.begin(), lower.end(), lower.begin(), [](const wchar_t value) { return std::towlower(value); });
    constexpr std::array suspicious{ L"powershell.exe", L"pwsh.exe", L"wscript.exe", L"cscript.exe", L"mshta.exe" };
    return std::ranges::find(suspicious, lower) != suspicious.end();
}

namespace
{
    MonitoringEngine& Engine() noexcept
    {
        static MonitoringEngine engine;
        return engine;
    }
}

int __cdecl StarShield_MonitoringSetActive(const int active) noexcept
{
    Engine().SetActive(active != 0);
    return 0;
}

int __cdecl StarShield_MonitoringSetCategory(const std::uint32_t index, const int enabled) noexcept
{
    if (index >= 10) return 1;
    Engine().SetCategory(index, enabled != 0);
    return 0;
}

int __cdecl StarShield_MonitoringPoll(MonitoringSnapshot* snapshot, MonitoringEvent* event) noexcept
{
    if (!snapshot || !event) return 1;
    return Engine().Poll(*snapshot, *event);
}
