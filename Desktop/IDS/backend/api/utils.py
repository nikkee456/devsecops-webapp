import re

def split_ip_port(ipport: str):
    """
    Split IP and port from string like '192.168.1.1:80' or '[2001:db8::1]:443'
    """
    if ipport.startswith('['):  # IPv6 with brackets
        match = re.match(r'\[(.+)\]:(\d+)', ipport)
        if match:
            return match.group(1), match.group(2)
        else:
            return ipport, ''
    else:
        parts = ipport.rsplit(':', 1)
        if len(parts) == 2 and all(parts):
            return parts[0], parts[1]
        return ipport, ''

def parse_snort_alert_line(raw_alert: str):
    try:
        timestamp_match = re.search(r'(\d+\/\d+-\d+:\d+:\d+\.\d+)', raw_alert)
        timestamp = timestamp_match.group(1) if timestamp_match else ''

        alert_msg_match = re.search(r'\[\*\*\] \[\d+:\d+:\d+\] (.+?) \[\*\*\]', raw_alert, re.DOTALL)
        alert_msg = alert_msg_match.group(1) if alert_msg_match else ''

        classification_match = re.search(r'\[Classification:\s*(.+?)\]', raw_alert)
        classification = classification_match.group(1) if classification_match else ''

        priority_match = re.search(r'\[Priority:\s*(\d+)\]', raw_alert)
        priority = int(priority_match.group(1)) if priority_match else None

        protocol_match = re.search(r'\{(\w+)\}', raw_alert)
        protocol = protocol_match.group(1) if protocol_match else 'Unknown'

        ip_match = re.search(r'(\S+) -> (\S+)', raw_alert)
        src_raw = ip_match.group(1) if ip_match else ''
        dst_raw = ip_match.group(2) if ip_match else ''

        src_ip, src_port = split_ip_port(src_raw)
        dst_ip, dst_port = split_ip_port(dst_raw)

        return {
            'timestamp': timestamp,
            'alert_msg': alert_msg,
            'classification': classification,
            'priority': priority,
            'protocol': protocol,
            'src_ip': src_ip,
            'src_port': src_port,
            'dst_ip': dst_ip,
            'dst_port': dst_port
        }
    except Exception as e:
        return {'raw': raw_alert, 'error': str(e)}
