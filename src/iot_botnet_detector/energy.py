from __future__ import annotations

import os
import time
from dataclasses import dataclass

import psutil


@dataclass
class EnergySample:
    elapsed_seconds: float
    cpu_user_seconds: float
    cpu_system_seconds: float
    estimated_joules: float
    rows_processed: int

    @property
    def joules_per_1000_rows(self) -> float:
        if self.rows_processed <= 0:
            return 0.0
        return self.estimated_joules / self.rows_processed * 1000.0


class EnergyMeter:
    """Cross-platform CPU energy proxy for comparing models on one machine."""

    def __init__(self, average_cpu_watts: float | None = None) -> None:
        env_watts = os.getenv("IOTBOT_AVG_CPU_WATTS")
        self.average_cpu_watts = average_cpu_watts or float(env_watts or 15.0)
        self._process = psutil.Process()
        self._start_wall = 0.0
        self._start_cpu = self._process.cpu_times()

    def start(self) -> None:
        self._start_wall = time.perf_counter()
        self._start_cpu = self._process.cpu_times()

    def stop(self, rows_processed: int) -> EnergySample:
        end_cpu = self._process.cpu_times()
        elapsed = time.perf_counter() - self._start_wall
        user_delta = end_cpu.user - self._start_cpu.user
        system_delta = end_cpu.system - self._start_cpu.system
        cpu_seconds = max(user_delta + system_delta, 0.0)
        return EnergySample(
            elapsed_seconds=elapsed,
            cpu_user_seconds=user_delta,
            cpu_system_seconds=system_delta,
            estimated_joules=cpu_seconds * self.average_cpu_watts,
            rows_processed=rows_processed,
        )

