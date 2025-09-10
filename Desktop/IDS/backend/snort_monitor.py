import time
import threading

class SnortMonitor:
    def __init__(self, log_path):
        self.log_path = log_path
        self.alerts = []
        self._last_position = 0
        self._lock = threading.Lock()

    def monitor(self):
        buffer = ''
        while True:
            try:
                with open(self.log_path, 'r') as f:
                    f.seek(self._last_position)
                    new_data = f.read()
                    self._last_position = f.tell()
                buffer += new_data

                # Split alerts by double newline (blank lines separate alerts)
                parts = buffer.split('\n\n')
                # Keep incomplete last part in buffer
                buffer = parts[-1]

                new_alerts = parts[:-1]

                with self._lock:
                    self.alerts.extend(new_alerts)

            except FileNotFoundError:
                pass
            time.sleep(2)

    def get_alerts(self):
        with self._lock:
            return list(self.alerts)
