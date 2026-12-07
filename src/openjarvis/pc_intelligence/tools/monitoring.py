"""PC Intelligence system monitoring tools."""

from __future__ import annotations

import platform
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil

from openjarvis.core.registry import ToolRegistry
from openjarvis.core.types import ToolResult
from openjarvis.pc_intelligence.config import SystemMonitoringConfig, load_pc_intelligence_config
from openjarvis.pc_intelligence.security.tool_guard import PolicyEnforcingTool
from openjarvis.tools._stubs import ToolSpec


_DEFAULT_CONFIG = load_pc_intelligence_config()


def _get_monitoring_config() -> SystemMonitoringConfig:
    try:
        from openjarvis.core.config import load_config
        main_config = load_config()
        if hasattr(main_config, 'pc_intelligence') and main_config.pc_intelligence:
            return main_config.pc_intelligence.monitoring
    except Exception:
        pass
    return _DEFAULT_CONFIG


def _format_bytes(bytes_val: int) -> str:
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_val < 1024:
            return f"{bytes_val:.1f} {unit}"
        bytes_val /= 1024
    return f"{bytes_val:.1f} PB"


def _format_time(seconds: float) -> str:
    """Format seconds as human-readable uptime."""
    days = int(seconds // 86400)
    hours = int((seconds % 86400) // 3600)
    minutes = int((seconds % 3600) // 60)
    parts = []
    if days > 0:
        parts.append(f"{days}d")
    if hours > 0:
        parts.append(f"{hours}h")
    if minutes > 0:
        parts.append(f"{minutes}m")
    return " ".join(parts) if parts else "< 1m"


def _get_cpu_info() -> Dict[str, Any]:
    """Get CPU information."""
    cpu_info = {}
    
    # CPU usage
    cpu_info["usage_percent"] = psutil.cpu_percent(interval=0.5)
    cpu_info["usage_per_core"] = psutil.cpu_percent(interval=0.5, percpu=True)
    
    # CPU times
    times = psutil.cpu_times()
    cpu_info["times"] = {
        "user": times.user,
        "system": times.system,
        "idle": times.idle,
    }
    if hasattr(times, 'iowait'):
        cpu_info["times"]["iowait"] = times.iowait
    
    # CPU stats
    cpu_info["count_logical"] = psutil.cpu_count(logical=True)
    cpu_info["count_physical"] = psutil.cpu_count(logical=False)
    
    # CPU frequency
    try:
        freq = psutil.cpu_freq()
        if freq:
            cpu_info["frequency"] = {
                "current": freq.current,
                "min": freq.min,
                "max": freq.max,
            }
    except Exception:
        pass
    
    return cpu_info


def _get_memory_info() -> Dict[str, Any]:
    """Get memory information."""
    mem = psutil.virtual_memory()
    swap = psutil.swap_memory()
    
    return {
        "total": mem.total,
        "available": mem.available,
        "used": mem.used,
        "free": mem.free,
        "percent": mem.percent,
        "total_human": _format_bytes(mem.total),
        "available_human": _format_bytes(mem.available),
        "used_human": _format_bytes(mem.used),
        "swap": {
            "total": swap.total,
            "used": swap.used,
            "free": swap.free,
            "percent": swap.percent,
        },
    }


def _get_disk_info() -> Dict[str, Any]:
    """Get disk information."""
    partitions = []
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
            partitions.append({
                "device": part.device,
                "mountpoint": part.mountpoint,
                "fstype": part.fstype,
                "total": usage.total,
                "used": usage.used,
                "free": usage.free,
                "percent": (usage.used / usage.total * 100) if usage.total > 0 else 0,
                "total_human": _format_bytes(usage.total),
                "used_human": _format_bytes(usage.used),
                "free_human": _format_bytes(usage.free),
            })
        except PermissionError:
            continue
    return {"partitions": partitions}


def _get_network_info() -> Dict[str, Any]:
    """Get network information."""
    interfaces = {}
    for name, addrs in psutil.net_if_addrs().items():
        interfaces[name] = []
        for addr in addrs:
            interfaces[name].append({
                "family": str(addr.family),
                "address": addr.address,
                "netmask": addr.netmask,
                "broadcast": addr.broadcast,
            })
    
    io_counters = psutil.net_io_counters()
    return {
        "interfaces": interfaces,
        "io": {
            "bytes_sent": io_counters.bytes_sent,
            "bytes_recv": io_counters.bytes_recv,
            "packets_sent": io_counters.packets_sent,
            "packets_recv": io_counters.packets_recv,
            "errin": io_counters.errin,
            "errout": io_counters.errout,
            "dropin": io_counters.dropin,
            "dropout": io_counters.dropout,
        },
    }


def _get_process_info(limit: int = 20) -> List[Dict[str, Any]]:
    """Get top processes by CPU and memory."""
    processes = []
    for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent', 'memory_info', 'status', 'create_time']):
        try:
            info = proc.info
            processes.append({
                "pid": info['pid'],
                "name": info['name'],
                "username": info['username'],
                "cpu_percent": info['cpu_percent'] or 0,
                "memory_percent": info['memory_percent'] or 0,
                "memory_rss": info['memory_info'].rss if info['memory_info'] else 0,
                "status": info['status'],
                "create_time": info['create_time'],
            })
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    
    # Sort by CPU usage
    processes.sort(key=lambda x: x['cpu_percent'], reverse=True)
    return processes[:limit]


def _get_battery_info() -> Optional[Dict[str, Any]]:
    """Get battery information if available."""
    try:
        battery = psutil.sensors_battery()
        if battery:
            return {
                "percent": battery.percent,
                "power_plugged": battery.power_plugged,
                "time_left": battery.secsleft if battery.secsleft != psutil.POWER_TIME_UNLIMITED else None,
            }
    except Exception:
        pass
    return None


def _get_os_info() -> Dict[str, Any]:
    """Get OS information."""
    return {
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "platform": platform.platform(),
        "python_version": sys.version.split()[0],
        "python_executable": sys.executable,
        "boot_time": psutil.boot_time(),
        "uptime_seconds": time.time() - psutil.boot_time(),
    }


# ============================================================================
# Tool: get_system_info
# ============================================================================

@ToolRegistry.register("get_system_info")
class GetSystemInfoTool(PolicyEnforcingTool):
    """Get comprehensive system information."""

    tool_id = "get_system_info"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_system_info",
            description=(
                "Get comprehensive system information including OS, CPU, memory, "
                "disk, network, battery, and uptime."
            ),
            parameters={
                "type": "object",
                "properties": {
                    "include_processes": {
                        "type": "boolean",
                        "description": "Include top processes (default: false)",
                    },
                    "process_limit": {
                        "type": "integer",
                        "description": "Number of top processes to show (default: 10)",
                    },
                },
                "required": [],
            },
            category="system_monitoring",
            timeout_seconds=10.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        include_processes = params.get("include_processes", False)
        process_limit = params.get("process_limit", 10)

        config = _get_monitoring_config()
        
        os_info = _get_os_info()
        cpu_info = _get_cpu_info()
        mem_info = _get_memory_info()
        disk_info = _get_disk_info()
        net_info = _get_network_info()
        battery_info = _get_battery_info()

        output_lines = [
            "=== SYSTEM INFORMATION ===",
            "",
            f"OS: {os_info['system']} {os_info['release']} ({os_info['version']})",
            f"Machine: {os_info['machine']} ({os_info['processor']})",
            f"Uptime: {_format_time(os_info['uptime_seconds'])}",
            f"Python: {os_info['python_version']}",
            "",
            "=== CPU ===",
            f"Usage: {cpu_info['usage_percent']:.1f}% (logical: {cpu_info['count_logical']}, physical: {cpu_info['count_physical']})",
            f"Per-core: {[f'{c:.1f}%' for c in cpu_info['usage_per_core']]}",
        ]
        
        if 'frequency' in cpu_info:
            output_lines.append(f"Frequency: {cpu_info['frequency']['current']:.0f} MHz (max: {cpu_info['frequency']['max']:.0f})")

        output_lines.extend([
            "",
            "=== MEMORY ===",
            f"Total: {mem_info['total_human']} | Used: {mem_info['used_human']} ({mem_info['percent']:.1f}%) | Available: {mem_info['available_human']}",
            f"Swap: {_format_bytes(mem_info['swap']['total'])} | Used: {_format_bytes(mem_info['swap']['used'])} ({mem_info['swap']['percent']:.1f}%)",
            "",
            "=== DISK ===",
        ])
        
        for part in disk_info['partitions']:
            output_lines.append(
                f"  {part['mountpoint']} ({part['device']}): "
                f"{part['used_human']} / {part['total_human']} ({part['percent']:.1f}% used)"
            )

        output_lines.extend([
            "",
            "=== NETWORK ===",
        ])
        
        for iface, addrs in net_info['interfaces'].items():
            for addr in addrs:
                if addr['family'] in ('AddressFamily.AF_INET', '2'):  # IPv4
                    output_lines.append(f"  {iface}: {addr['address']}")

        if battery_info:
            output_lines.extend([
                "",
                "=== BATTERY ===",
                f"Charge: {battery_info['percent']:.0f}% | Plugged: {'Yes' if battery_info['power_plugged'] else 'No'}",
            ])
            if battery_info['time_left']:
                output_lines.append(f"Time left: {_format_time(battery_info['time_left'])}")

        if include_processes:
            processes = _get_process_info(process_limit)
            output_lines.extend([
                "",
                f"=== TOP {len(processes)} PROCESSES (by CPU) ===",
            ])
            for p in processes:
                output_lines.append(
                    f"  PID {p['pid']:6d} | CPU: {p['cpu_percent']:5.1f}% | "
                    f"MEM: {p['memory_percent']:5.1f}% | {p['name']}"
                )

        return ToolResult(
            tool_name="get_system_info",
            content="\n".join(output_lines),
            success=True,
            metadata={
                "os": os_info,
                "cpu": cpu_info,
                "memory": mem_info,
                "disk": disk_info,
                "network": net_info,
                "battery": battery_info,
                "processes": _get_process_info(process_limit) if include_processes else [],
            },
        )


# ============================================================================
# Tool: get_cpu_usage
# ============================================================================

@ToolRegistry.register("get_cpu_usage")
class GetCpuUsageTool(PolicyEnforcingTool):
    """Get current CPU usage."""

    tool_id = "get_cpu_usage"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_cpu_usage",
            description="Get current CPU usage percentage overall and per core.",
            parameters={
                "type": "object",
                "properties": {
                    "interval": {
                        "type": "number",
                        "description": "Measurement interval in seconds (default: 0.5)",
                    },
                    "per_core": {
                        "type": "boolean",
                        "description": "Include per-core usage (default: true)",
                    },
                },
                "required": [],
            },
            category="system_monitoring",
            timeout_seconds=5.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        interval = params.get("interval", 0.5)
        per_core = params.get("per_core", True)

        overall = psutil.cpu_percent(interval=interval)
        cores = psutil.cpu_percent(interval=interval, percpu=True) if per_core else []

        output = [
            f"CPU Usage: {overall:.1f}%",
            f"Cores: {len(cores)}",
        ]
        if per_core:
            for i, c in enumerate(cores):
                output.append(f"  Core {i}: {c:.1f}%")

        return ToolResult(
            tool_name="get_cpu_usage",
            content="\n".join(output),
            success=True,
            metadata={
                "overall_percent": overall,
                "per_core": cores,
                "count": len(cores),
            },
        )


# ============================================================================
# Tool: get_memory_usage
# ============================================================================

@ToolRegistry.register("get_memory_usage")
class GetMemoryUsageTool(PolicyEnforcingTool):
    """Get current memory usage."""

    tool_id = "get_memory_usage"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_memory_usage",
            description="Get current memory (RAM and swap) usage.",
            parameters={
                "type": "object",
                "properties": {},
                "required": [],
            },
            category="system_monitoring",
            timeout_seconds=5.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        mem = psutil.virtual_memory()
        swap = psutil.swap_memory()

        output = [
            f"RAM: {_format_bytes(mem.used)} / {_format_bytes(mem.total)} ({mem.percent:.1f}%)",
            f"  Available: {_format_bytes(mem.available)}",
            f"  Free: {_format_bytes(mem.free)}",
            f"Swap: {_format_bytes(swap.used)} / {_format_bytes(swap.total)} ({swap.percent:.1f}%)",
        ]

        return ToolResult(
            tool_name="get_memory_usage",
            content="\n".join(output),
            success=True,
            metadata={
                "ram": {
                    "total": mem.total,
                    "used": mem.used,
                    "available": mem.available,
                    "free": mem.free,
                    "percent": mem.percent,
                },
                "swap": {
                    "total": swap.total,
                    "used": swap.used,
                    "free": swap.free,
                    "percent": swap.percent,
                },
            },
        )


# ============================================================================
# Tool: get_disk_usage
# ============================================================================

@ToolRegistry.register("get_disk_usage")
class GetDiskUsageTool(PolicyEnforcingTool):
    """Get disk usage for all partitions."""

    tool_id = "get_disk_usage"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_disk_usage",
            description="Get disk usage for all mounted partitions.",
            parameters={
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Specific path to check (default: all partitions)",
                    },
                },
                "required": [],
            },
            category="system_monitoring",
            timeout_seconds=5.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        path_str = params.get("path")

        if path_str:
            path = Path(path_str).expanduser().resolve()
            try:
                usage = psutil.disk_usage(str(path))
                output = [
                    f"Disk Usage: {path}",
                    f"  Total: {_format_bytes(usage.total)}",
                    f"  Used: {_format_bytes(usage.used)} ({(usage.used/usage.total*100):.1f}%)",
                    f"  Free: {_format_bytes(usage.free)}",
                ]
                return ToolResult(
                    tool_name="get_disk_usage",
                    content="\n".join(output),
                    success=True,
                    metadata={"path": str(path), "total": usage.total, "used": usage.used, "free": usage.free},
                )
            except Exception as e:
                return ToolResult(
                    tool_name="get_disk_usage",
                    content=f"Error: {e}",
                    success=False,
                )

        # All partitions
        output = ["Disk Usage:"]
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                output.append(
                    f"  {part.mountpoint} ({part.device}): "
                    f"{_format_bytes(usage.used)} / {_format_bytes(usage.total)} "
                    f"({(usage.used/usage.total*100):.1f}% used)"
                )
            except PermissionError:
                output.append(f"  {part.mountpoint}: Permission denied")

        return ToolResult(
            tool_name="get_disk_usage",
            content="\n".join(output),
            success=True,
            metadata={},
        )


# ============================================================================
# Tool: get_running_processes
# ============================================================================

@ToolRegistry.register("get_running_processes")
class GetRunningProcessesTool(PolicyEnforcingTool):
    """Get running processes sorted by CPU or memory usage."""

    tool_id = "get_running_processes"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_running_processes",
            description="Get list of running processes sorted by CPU or memory usage.",
            parameters={
                "type": "object",
                "properties": {
                    "sort_by": {
                        "type": "string",
                        "description": "Sort by: cpu, memory, name, pid (default: cpu)",
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Number of processes to return (default: 20)",
                    },
                    "filter_name": {
                        "type": "string",
                        "description": "Filter by process name (substring match)",
                    },
                },
                "required": [],
            },
            category="system_monitoring",
            timeout_seconds=10.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        sort_by = params.get("sort_by", "cpu")
        limit = params.get("limit", 20)
        filter_name = params.get("filter_name", "").lower()

        processes = []
        for proc in psutil.process_iter(['pid', 'name', 'username', 'cpu_percent', 'memory_percent', 'memory_info', 'status', 'create_time', 'cmdline']):
            try:
                info = proc.info
                if filter_name and filter_name not in (info['name'] or '').lower():
                    continue
                processes.append({
                    "pid": info['pid'],
                    "name": info['name'],
                    "username": info['username'],
                    "cpu_percent": info['cpu_percent'] or 0,
                    "memory_percent": info['memory_percent'] or 0,
                    "memory_rss": info['memory_info'].rss if info['memory_info'] else 0,
                    "status": info['status'],
                    "create_time": info['create_time'],
                    "cmdline": info['cmdline'][:3] if info['cmdline'] else [],
                })
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        # Sort
        if sort_by == "memory":
            processes.sort(key=lambda x: x['memory_percent'], reverse=True)
        elif sort_by == "name":
            processes.sort(key=lambda x: x['name'].lower())
        elif sort_by == "pid":
            processes.sort(key=lambda x: x['pid'])
        else:  # cpu
            processes.sort(key=lambda x: x['cpu_percent'], reverse=True)

        processes = processes[:limit]

        output = [f"Top {len(processes)} processes (sorted by {sort_by}):"]
        for p in processes:
            cmd = " ".join(p['cmdline']) if p['cmdline'] else ""
            output.append(
                f"  PID {p['pid']:6d} | CPU: {p['cpu_percent']:5.1f}% | "
                f"MEM: {p['memory_percent']:5.1f}% | {p['name']} | {cmd}"
            )

        return ToolResult(
            tool_name="get_running_processes",
            content="\n".join(output),
            success=True,
            metadata={"processes": processes, "count": len(processes)},
        )


# ============================================================================
# Tool: get_network_status
# ============================================================================

@ToolRegistry.register("get_network_status")
class GetNetworkStatusTool(PolicyEnforcingTool):
    """Get network interface status and I/O statistics."""

    tool_id = "get_network_status"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_network_status",
            description="Get network interface status and I/O statistics.",
            parameters={
                "type": "object",
                "properties": {},
                "required": [],
            },
            category="system_monitoring",
            timeout_seconds=5.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        interfaces = {}
        for name, addrs in psutil.net_if_addrs().items():
            interfaces[name] = []
            for addr in addrs:
                interfaces[name].append({
                    "family": str(addr.family),
                    "address": addr.address,
                    "netmask": addr.netmask,
                })

        io = psutil.net_io_counters()
        stats = psutil.net_if_stats()

        output = ["Network Interfaces:"]
        for name, addrs in interfaces.items():
            output.append(f"  {name}:")
            for addr in addrs:
                output.append(f"    {addr['family']}: {addr['address']} / {addr['netmask']}")
            if name in stats:
                s = stats[name]
                output.append(f"    Up: {'Yes' if s.isup else 'No'} | Speed: {s.speed} Mbps | MTU: {s.mtu}")

        output.append("\nI/O Statistics:")
        output.append(f"  Bytes sent: {_format_bytes(io.bytes_sent)}")
        output.append(f"  Bytes recv: {_format_bytes(io.bytes_recv)}")
        output.append(f"  Packets sent: {io.packets_sent}")
        output.append(f"  Packets recv: {io.packets_recv}")
        output.append(f"  Errors in: {io.errin} | out: {io.errout}")
        output.append(f"  Drops in: {io.dropin} | out: {io.dropout}")

        return ToolResult(
            tool_name="get_network_status",
            content="\n".join(output),
            success=True,
            metadata={"interfaces": interfaces, "io": io._asdict(), "stats": {k: v._asdict() for k, v in stats.items()}},
        )


# ============================================================================
# Tool: get_battery_status
# ============================================================================

@ToolRegistry.register("get_battery_status")
class GetBatteryStatusTool(PolicyEnforcingTool):
    """Get battery status (laptops only)."""

    tool_id = "get_battery_status"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_battery_status",
            description="Get battery status including charge level, power state, and time remaining.",
            parameters={
                "type": "object",
                "properties": {},
                "required": [],
            },
            category="system_monitoring",
            timeout_seconds=5.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        battery = _get_battery_info()
        if not battery:
            return ToolResult(
                tool_name="get_battery_status",
                content="No battery detected or information unavailable.",
                success=True,
                metadata={"available": False},
            )

        output = [
            f"Battery: {battery['percent']:.0f}%",
            f"Power: {'Plugged in' if battery['power_plugged'] else 'On battery'}",
        ]
        if battery['time_left']:
            output.append(f"Time remaining: {_format_time(battery['time_left'])}")

        return ToolResult(
            tool_name="get_battery_status",
            content="\n".join(output),
            success=True,
            metadata=battery,
        )


# ============================================================================
# Tool: get_system_health
# ============================================================================

@ToolRegistry.register("get_system_health")
class GetSystemHealthTool(PolicyEnforcingTool):
    """Get overall system health assessment."""

    tool_id = "get_system_health"

    @property
    def spec(self) -> ToolSpec:
        return ToolSpec(
            name="get_system_health",
            description="Get an overall system health assessment with warnings and recommendations.",
            parameters={
                "type": "object",
                "properties": {},
                "required": [],
            },
            category="system_monitoring",
            timeout_seconds=10.0,
        )

    def _execute(self, **params: Any) -> ToolResult:
        cpu = psutil.cpu_percent(interval=0.5)
        mem = psutil.virtual_memory()
        disk_warnings = []
        
        for part in psutil.disk_partitions(all=False):
            try:
                usage = psutil.disk_usage(part.mountpoint)
                pct = (usage.used / usage.total * 100) if usage.total > 0 else 0
                if pct > 90:
                    disk_warnings.append(f"CRITICAL: {part.mountpoint} at {pct:.0f}%")
                elif pct > 80:
                    disk_warnings.append(f"WARNING: {part.mountpoint} at {pct:.0f}%")
            except PermissionError:
                pass

        # Overall health
        health = "HEALTHY"
        warnings = []

        if cpu > 90:
            health = "CRITICAL"
            warnings.append(f"CPU usage very high: {cpu:.0f}%")
        elif cpu > 75:
            health = "WARNING" if health == "HEALTHY" else health
            warnings.append(f"CPU usage high: {cpu:.0f}%")

        if mem.percent > 90:
            health = "CRITICAL"
            warnings.append(f"Memory usage very high: {mem.percent:.0f}%")
        elif mem.percent > 80:
            health = "WARNING" if health == "HEALTHY" else health
            warnings.append(f"Memory usage high: {mem.percent:.0f}%")

        warnings.extend(disk_warnings)

        # Check swap
        swap = psutil.swap_memory()
        if swap.percent > 50:
            warnings.append(f"High swap usage: {swap.percent:.0f}%")

        output = [
            f"System Health: {health}",
            f"CPU: {cpu:.1f}% | RAM: {mem.percent:.1f}% | Swap: {swap.percent:.1f}%",
        ]
        
        if warnings:
            output.append("\nWarnings:")
            for w in warnings:
                output.append(f"  âš  {w}")
        else:
            output.append("\nNo warnings - system is healthy.")

        return ToolResult(
            tool_name="get_system_health",
            content="\n".join(output),
            success=True,
            metadata={
                "health": health,
                "cpu_percent": cpu,
                "memory_percent": mem.percent,
                "swap_percent": swap.percent,
                "warnings": warnings,
            },
        )


__all__ = [
    "GetSystemInfoTool",
    "GetCpuUsageTool",
    "GetMemoryUsageTool",
    "GetDiskUsageTool",
    "GetRunningProcessesTool",
    "GetNetworkStatusTool",
    "GetBatteryStatusTool",
    "GetSystemHealthTool",
]