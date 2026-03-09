import os
import json
import time
import requests
import pandas as pd
import matplotlib.pyplot as plt
from collections import Counter
from dotenv import load_dotenv

# Загрузка ключа из .env
load_dotenv()

# Конфигурация
API_KEY = os.getenv("VT_API_KEY")
if not API_KEY:
    raise ValueError("Не задан API ключ VirusTotal.")

LOG_FILE = "eve.json"
REPORT_CSV = 'report.csv'
CHART_PNG = "chart.png"
REQUEST_DELAY = 15      # пауза между запросами )
MAX_RETRIES = 3         # количество попыток

def extract_ips_from_log(log_path):
    """Извлекает все уникальные IP из полей src_ip и dest_ip лога Suricata"""
    ips = set()
    with open(log_path, 'r') as f:
        for line in f:
            try:
                entry = json.loads(line.strip())
                if 'src_ip' in entry:
                    ips.add(entry['src_ip'])
                if 'dest_ip' in entry:
                    ips.add(entry['dest_ip'])
            except json.JSONDecodeError:
                continue
    return list(ips)

def check_ip_virustotal(ip):
    """Проверяет IP через VirusTotal."""
    for attempt in range(MAX_RETRIES):
        try:
            url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
            headers = {"x-apikey": API_KEY}
            response = requests.get(url, headers=headers, timeout=30)

            if response.status_code == 200:
                data = response.json()
                stats = data['data']['attributes']['last_analysis_stats']
                malicious = stats.get('malicious', 0)
                suspicious = stats.get('suspicious', 0)
                return malicious, suspicious
            elif response.status_code == 404:
                return 0, 0
            elif response.status_code == 429:
                print(f"Превышен лимит запросов для {ip}. Попытка {attempt+1}/{MAX_RETRIES}. Ждём 60 сек.")
                time.sleep(60)
            else:
                print(f"Ошибка проверки IP {ip}: {response.status_code} (попытка {attempt+1}/{MAX_RETRIES})")
                time.sleep(REQUEST_DELAY * 2)
        except Exception as e:
            print(f"⚠Исключение при проверке IP {ip}: {e} (попытка {attempt+1}/{MAX_RETRIES})")
            time.sleep(REQUEST_DELAY * 2)

    print(f"Не удалось проверить IP {ip} после {MAX_RETRIES} попыток. Пропускаем.")
    return None, None

def simulate_notification(ip):
    print(f"УВЕДОМЛЕНИЕ! Отправка сообщения в Telegram: обнаружен подозрительный IP {ip}")

def main():
    print("Извлечение IP из логов...")
    ips = extract_ips_from_log(LOG_FILE)
    print(f"Найдено уникальных IP: {len(ips)}")

    results = []
    threats_found = []

    for i, ip in enumerate(ips, 1):
        print(f"Проверка {i}/{len(ips)}: {ip}")
        malicious, suspicious = check_ip_virustotal(ip)
        if malicious is None:
            continue
        is_threat = malicious > 0 or suspicious > 0
        results.append({
            'ip': ip,
            'malicious': malicious,
            'suspicious': suspicious,
            'is_threat': is_threat
        })
        if is_threat:
            threats_found.append(ip)
        time.sleep(REQUEST_DELAY)

    if not results:
        print("Нет данных для отчета.")
        return

    # Сохраняем отчёт
    df = pd.DataFrame(results)
    df.to_csv(REPORT_CSV, index=False)
    print(f"Отчёт сохранён в {REPORT_CSV}")

    # Реагирование
    if threats_found:
        print("\n Обнаружены угрозы:")
        for ip in threats_found:
            print(f" {ip} (имитация блокировки: добавление в чёрный список)")
            simulate_notification(ip)
    else:
        print("\n✓ Угроз не обнаружено.")

    # Подсчёт частоты IP в логах для графика

    ip_counter = Counter()
    with open(LOG_FILE, 'r') as f:
        for line in f:
            try:
                entry = json.loads(line.strip())
                if 'src_ip' in entry:
                    ip_counter[entry['src_ip']] += 1
                if 'dest_ip' in entry:
                    ip_counter[entry['dest_ip']] += 1
            except:
                continue

    #топ‑5 самых частых IP
    top_ips = ip_counter.most_common(5)
    if not top_ips:
        print("Нет данных для графика.")
        return

    ips_plot = [item[0] for item in top_ips]
    counts = [item[1] for item in top_ips]
    #Красный, если IP есть в списке угроз, иначе зелёный
    colors = ['red' if ip in threats_found else 'green' for ip in ips_plot]

    # Построение отчета , графика
    plt.figure(figsize=(6, 5))
    plt.bar(ips_plot, counts, color=colors)
    plt.xlabel('IP адрес', fontsize=12)
    plt.ylabel('Количество обращений', fontsize=12)
    plt.title('Топ-5 IP адресов по частоте в логах', fontsize=14)
    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()
    plt.savefig(CHART_PNG)
    print(f"График сохранён в {CHART_PNG}")

if __name__ == "__main__":
    main()