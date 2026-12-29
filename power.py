"""Read-only, allowlisted macOS battery telemetry; no serials or raw ioreg output."""
import datetime
import json
import math
import plistlib
import re
import subprocess
import sys
from xml.parsers.expat import ExpatError


def timestamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def run(*args, timeout=5):
    try:
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=timeout, check=False)
        return p.stdout if p.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*%?\s*", value)
        if m:
            return float(m.group(1))
    return None


def percent(v):
    n = number(v)
    return n if n is not None and 0 <= n <= 100 else None


def signed64(value):
    n = number(value)
    if n is None:
        return None
    if isinstance(n, int) and 2**63 <= n < 2**64:
        n -= 2**64
    return n


def watts(value, signed=False):
    n = signed64(value) if signed else number(value)
    if n is None or not -300000 <= n <= 300000 or (not signed and n < 0):
        return None
    return round(n / 1000, 3)


def parse_battery(b, pmset="", health=None):
    health = health or {}
    p = b.get("PowerTelemetryData") or {}
    if not isinstance(p, dict):
        p = {}
    ad = b.get("AdapterDetails") or {}
    if not isinstance(ad, dict):
        ad = {}
    match = re.search(r"(\d{1,3})%", pmset)
    level = percent(match.group(1)) if match else percent(b.get("CurrentCapacity"))
    raw_full = number(b.get("AppleRawMaxCapacity"))
    raw_design = number(b.get("DesignCapacity"))
    result = {
        "timestamp_utc": timestamp(), "available": bool(b or match),
        "charge_percent": level,
        "cycle_count": number(b.get("CycleCount")) if number(b.get("CycleCount")) is not None else health.get("cycle_count"),
        "maximum_capacity_percent": health.get("maximum_capacity_percent"),
        "condition": health.get("condition"),
        "external_power": b.get("ExternalConnected") if isinstance(b.get("ExternalConnected"), bool) else
                          True if "AC Power" in pmset else False if "Battery Power" in pmset else None,
        "charging": b.get("IsCharging") if isinstance(b.get("IsCharging"), bool) else None,
        "raw_full_charge_capacity_mah": raw_full, "design_capacity_mah": raw_design,
        "raw_capacity_ratio_percent": round(100*raw_full/raw_design, 1) if raw_full is not None and raw_design and raw_full >= 0 else None,
        "adapter_rated_watts": number(ad.get("Watts")),
        "system_load_watts": watts(p.get("SystemLoad")),
        "system_input_watts": watts(p.get("SystemPowerIn")),
        "battery_power_watts": watts(p.get("BatteryPower"), True),
        "adapter_efficiency_loss_watts": watts(p.get("AdapterEfficiencyLoss"), True),
        "battery_voltage_mv": number(b.get("Voltage")),
        "telemetry_note": "PowerTelemetryData is undocumented and may be stale or absent; negative battery power convention indicates discharge when supported. Adapter rating is not measured draw.",
    }
    if result["charging"] is None:
        match = re.search(r"%;\s*([^;]+);", pmset)
        if match:
            status = match.group(1).strip().lower()
            if status in ("charging", "not charging", "discharging", "charged"):
                result["charging"] = status == "charging"
    return result


def profiler_health():
    raw = run("/usr/sbin/system_profiler", "SPPowerDataType", "-json", timeout=12)
    if not raw:
        return {}
    try:
        tree = json.loads(raw)
    except (ValueError, UnicodeError):
        return {}
    found = {}
    def walk(x):
        if isinstance(x, dict):
            for k, v in x.items():
                if k in ("sppower_cycle_count", "sppower_battery_cycle_count"):
                    found["cycle_count"] = number(v)
                elif k in ("sppower_max_capacity", "sppower_maximum_capacity", "sppower_battery_maximum_capacity", "sppower_battery_health_maximum_capacity"):
                    found["maximum_capacity_percent"] = percent(v)
                elif k in ("sppower_battery_health", "sppower_battery_condition", "sppower_battery_health_condition") and isinstance(v, str):
                    # Only known enumerated values; no arbitrary text or serial data.
                    found["condition"] = {"normal":"Normal", "good":"Normal", "service recommended":"Service recommended",
                                          "replace soon":"Replace soon", "replace now":"Replace now", "service battery":"Service battery"}.get(v.lower().replace("sppower_battery_health_", "").replace("sppower_", "").replace("_", " "))
                else:
                    walk(v)
        elif isinstance(x, list):
            for item in x:
                walk(item)
    walk(tree)
    return found


def collect(health=None):
    if sys.platform != "darwin":
        return {"timestamp_utc": timestamp(), "available": False, "reason": "macOS battery telemetry unavailable on this host"}
    if health is None:
        health = profiler_health()
    raw = run("/usr/sbin/ioreg", "-a", "-r", "-c", "AppleSmartBattery")
    battery = {}
    if raw:
        try:
            rows = plistlib.loads(raw)
            if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                battery = rows[0]
        except (ValueError, plistlib.InvalidFileException, ExpatError):
            pass
    pm = run("/usr/bin/pmset", "-g", "batt")
    return parse_battery(battery, pm.decode("utf-8", "replace") if pm else "", health)
