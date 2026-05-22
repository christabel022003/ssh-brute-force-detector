"""Real-time log file watcher for continuous monitoring."""

import time
import signal
import logging
from pathlib import Path
from typing import Callable

from .parser import parse_log_line

logger = logging.getLogger(__name__)


class LogWatcher:
    """Monitors a log file for new entries and triggers callbacks in real-time."""

    def __init__(self, log_path: Path, sleep_interval: float = 1.0):
        self.log_path = log_path
        self.sleep_interval = sleep_interval
        self.should_stop = False
        signal.signal(signal.SIGINT, self._signal_handler)

    def _signal_handler(self, signum, frame) -> None:
        print()
        logger.info("Shutdown signal received, stopping watcher...")
        self.should_stop = True

    def watch(self, on_new_attempt: Callable) -> None:
        """Watch the log file and invoke callback for each new failed login attempt."""
        if not self.log_path.exists():
            logger.error(f"Log file not found: {self.log_path}")
            return

        logger.info(f"Starting watch mode on {self.log_path}")
        logger.info(f"Polling interval: {self.sleep_interval}s")
        logger.info("Press Ctrl+C to stop watching")
        print()

        with open(self.log_path, 'r', encoding='utf-8', errors='ignore') as f:
            f.seek(0, 2)
            logger.info("Watching for new log entries...")

            while not self.should_stop:
                line = f.readline()
                if line:
                    attempt = parse_log_line(line)
                    if attempt:
                        on_new_attempt(attempt)
                else:
                    time.sleep(self.sleep_interval)

        logger.info("Watcher stopped gracefully")