import re
import os
from flask import Flask, render_template

app = Flask(__name__)

LOG_FILE_PATH = 'logs/auth.txt'


def parse_logs():
    parsed_data = []
    # Регулярний вираз для пошуку дати, статусу та IP
    # Шукаємо "Accepted" або "Failed", а також IP-адресу (цифри через крапку)
    log_pattern = re.compile(
        r'(?P<date>\w+\s+\d+\s+\d+:\d+:\d+).*?(?P<status>Accepted|Failed).*?from\s+(?P<ip>\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})')

    if not os.path.exists(LOG_FILE_PATH):
        return []

    with open(LOG_FILE_PATH, 'r') as f:
        for line in f:
            match = log_pattern.search(line)
            if match:
                parsed_data.append({
                    "time": match.group('date'),
                    "status": "Успішно" if match.group('status') == 'Accepted' else "Помилка",
                    "ip": match.group('ip')
                })
    return parsed_data

def detect_attacks(logs):
    # Рахуємо кількість помилок для кожної IP-адреси
    ip_counts = {}
    for log in logs:
        if log['status'] == "Помилка":
            ip = log['ip']
            ip_counts[ip] = ip_counts.get(ip, 0) + 1

    # Визначаємо підозрілі IP (наприклад, більше 3 помилок)
    suspicious_ips = [ip for ip, count in ip_counts.items() if count >= 3]
    return suspicious_ips

@app.route('/')
@app.route('/')
def index():
    logs = parse_logs()
    total_count = len(logs)
    failed_count = sum(1 for log in logs if log['status'] == "Помилка")

    # Виклик детектора атак
    attacks = detect_attacks(logs)
    # Групування даних для графіка (по годинах)
    hourly_stats = {}
    for log in logs:
        # Витягуємо годину з формату "Apr 23 18:01:12" -> "18:00"
        hour = log['time'].split()[2].split(':')[0] + ":00"
        hourly_stats[hour] = hourly_stats.get(hour, 0) + 1

    # Сортуємо години для правильного відображення на графіку
    chart_labels = sorted(hourly_stats.keys())
    chart_values = [hourly_stats[h] for h in chart_labels]
    return render_template('index.html',
                           total_count=total_count,
                           failed_count=failed_count,
                           logs=logs,
                           attacks=attacks,
                           labels=chart_labels,
                           values=chart_values)


if __name__ == '__main__':
    app.run(debug=True)