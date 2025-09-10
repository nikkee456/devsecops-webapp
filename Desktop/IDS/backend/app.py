from flask import Flask
from flask_cors import CORS
from api import api
from snort_monitor import SnortMonitor
import threading
from api import utils

LOG_PATH = r'C:\Snort\log\alert.ids'  # Use your actual Snort alert log path here

app = Flask(__name__)
CORS(app)  # Enable Cross-Origin for frontend integration
app.register_blueprint(api, url_prefix='/api')

snort_monitor = SnortMonitor(LOG_PATH)

def start_snort_monitor():
    thread = threading.Thread(target=snort_monitor.monitor, daemon=True)
    thread.start()

if __name__ == '__main__':
    # Make snort_monitor available to api module
    from api import alerts
    alerts.snort_monitor = snort_monitor

    start_snort_monitor()
    app.run(debug=True, port=5000)
