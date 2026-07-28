# StarShield Defense

Native Windows cyber-defence dashboard built with a C# WPF interface and a C++ telemetry engine.

## Build

1. Open `StarShield.sln` in Visual Studio 2026.
2. Select the `x64` platform.
3. Build the solution and set `StarShield.UI` as the startup project.

The UI targets .NET 10 Windows. Both native engines are copied beside the WPF executable after a solution build. If a native DLL is unavailable, the UI uses safe managed state/metrics fallbacks so designers can continue working.

## Current scope

- Dashboard shell and responsive dashboard layout
- Live CPU, memory, disk and network telemetry
- Native Windows process, uptime and memory metrics
- Navigation across all five implemented modules
- Interactive Advanced Defense Mode master switch and seven feature switches
- Native Allow/Prompt/Block risk classification and decision counters
- Dynamic protection-level calculation
- Real-time Monitoring workspace with event table, filters, category controls and analytic panels
- Native read-only Windows process observation and TCP-connection counts
- Live process-creation events with low/medium review classification
- Threat Intelligence incident-analysis workspace with IOC statistics, feed health and MITRE mapping
- Native local IOC cache supporting IP, domain, URL and hash analysis
- Interactive IOC lookup, cache refresh and incident report export
- Safe attack-simulation training workspace with four selectable scenarios
- Native timed simulation state machine with progress, detection and block metrics
- In-session simulation history and safety-focused result reports

No containment or system-changing action is performed yet. Defense Mode currently classifies risk and stores configuration in process memory. Simulation scenarios generate defensive telemetry only in memory; operating-system enforcement and isolated-lab scripts will be added only with explicit safeguards.
