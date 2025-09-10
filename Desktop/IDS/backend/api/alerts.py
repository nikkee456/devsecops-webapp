from flask import jsonify
from . import api
from snort_monitor import SnortMonitor
from .utils import parse_snort_alert_line

snort_monitor = None

@api.route('/alerts')
def get_alerts():
    if snort_monitor:
        raw_alerts = snort_monitor.get_alerts()
        parsed_alerts = [parse_snort_alert_line(alert) for alert in raw_alerts]
    else:
        parsed_alerts = []
    return jsonify(parsed_alerts)
