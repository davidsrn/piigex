from __future__ import annotations

import gc
import time
from collections.abc import Callable
from typing import Any


def cpu_per_call(call: Callable[..., object], *args: Any, at_least: float = 0.1) -> float:
    # thread_time ticks in 15.6 ms steps on Windows and ignores time spent preempted, so the
    # call repeats until the clock has moved at least `at_least` seconds.
    gc.collect()
    calls = 0
    start = time.thread_time()
    while True:
        call(*args)
        calls += 1
        spent = time.thread_time() - start
        if spent >= at_least:
            return spent / calls
