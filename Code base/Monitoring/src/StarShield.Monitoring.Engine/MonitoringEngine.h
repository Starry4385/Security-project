#pragma once

#include <Windows.h>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>

struct MonitoringSnapshot
{
    std::uint64_t eventsAnalyzed;
    std::uint64_t threatsDetected;
    std::uint64_t blockedActions;
    std::uint64_t suspiciousActivities;
    std::uint64_t allowedActions;
    std::uint32_t processCount;
    std::uint32_t connectionCount;
    std::uint32_t categoryMask;
    std::int32_t active;
};

struct MonitoringEvent
{
    std::int32_t hasEvent;
    std::int32_t riskLevel;
    std::int32_t verdict;
    std::uint32_t processId;
    wchar_t timestamp[16];
    wchar_t eventType[32];
    wchar_t source[64];
    wchar_t target[128];
};

class MonitoringEngine final
{
public:
    MonitoringEngine() noexcept;
    void SetActive(bool active) noexcept;
    void SetCategory(std::uint32_t index, bool enabled) noexcept;
    int Poll(MonitoringSnapshot& snapshot, MonitoringEvent& event) noexcept;

private:
    mutable std::mutex mutex_;
    bool active_{ true };
    std::uint32_t categoryMask_{ 0x3FF };
    std::unordered_map<std::uint32_t, std::wstring> processes_;
    std::uint64_t eventsAnalyzed_{};
    std::uint64_t suspiciousActivities_{};

    static std::unordered_map<std::uint32_t, std::wstring> CaptureProcesses() noexcept;
    static std::uint32_t CountConnections() noexcept;
    static bool IsSuspicious(const std::wstring& processName) noexcept;
};

extern "C"
{
    __declspec(dllexport) int __cdecl StarShield_MonitoringSetActive(int active) noexcept;
    __declspec(dllexport) int __cdecl StarShield_MonitoringSetCategory(std::uint32_t index, int enabled) noexcept;
    __declspec(dllexport) int __cdecl StarShield_MonitoringPoll(
        MonitoringSnapshot* snapshot, MonitoringEvent* event) noexcept;
}
