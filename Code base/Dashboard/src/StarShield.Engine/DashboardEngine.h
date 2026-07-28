#pragma once

#include <Windows.h>
#include <cstdint>

struct DashboardSnapshot
{
    double cpuPercent;
    double memoryPercent;
    double diskPercent;
    double networkUploadKbps;
    double networkDownloadKbps;
    std::uint64_t uptimeSeconds;
    std::uint32_t processCount;
    std::uint32_t connectionCount;
};

class DashboardEngine final
{
public:
    DashboardEngine() noexcept;
    [[nodiscard]] DashboardSnapshot Capture() noexcept;

private:
    ULARGE_INTEGER previousIdle_{};
    ULARGE_INTEGER previousKernel_{};
    ULARGE_INTEGER previousUser_{};
    std::uint64_t previousReceivedBytes_{};
    std::uint64_t previousSentBytes_{};
    ULONGLONG previousNetworkTick_{};

    [[nodiscard]] double ReadCpuUsage() noexcept;
    static double ReadMemoryUsage() noexcept;
    static double ReadDiskUsage() noexcept;
    static std::uint32_t ReadProcessCount() noexcept;
    static std::uint32_t ReadConnectionCount() noexcept;
    void ReadNetwork(double& uploadKbps, double& downloadKbps) noexcept;
};

extern "C" __declspec(dllexport)
int __cdecl StarShield_GetDashboardSnapshot(DashboardSnapshot* snapshot) noexcept;
