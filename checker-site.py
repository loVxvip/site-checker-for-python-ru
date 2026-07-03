#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import sys
import socket
import subprocess
import json
import urllib.request
import time
import whois
import ssl
import re
from urllib.parse import urlparse

# ============================================
#   ЛОГОТИП
# ============================================
LOGO = r"""
  ███████  ██ ████████ ███████      █████  ███    ██  █████  ██      ██  █████  ███████ ██████  
  ██      ██    ██    ██          ██   ██ ████   ██ ██   ██ ██      ██ ██   ██ ██      ██   ██ 
  █████   ██    ██    █████       ███████ ██ ██  ██ ███████ ██      ██ ███████ █████   ██████  
  ██      ██    ██    ██          ██   ██ ██  ██ ██ ██   ██ ██      ██ ██   ██ ██      ██   ██ 
  ██      ██    ██    ███████     ██   ██ ██   ████ ██   ██ ███████ ██ ██   ██ ███████ ██   ██ 
  =============================================================================================
  =                      SITE ANALYZER v2.0 (без API-ключей)                                 =
  =              Введи домен → выбери нужную информацию                                      =
  =============================================================================================
"""

# ============================================
#   УТИЛИТЫ
# ============================================
def clear():
    os.system('cls' if os.name == 'nt' else 'clear')

def http_get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = resp.read().decode('utf-8', errors='ignore')
            try:
                return json.loads(data)
            except:
                return data
    except Exception as e:
        return {"error": str(e)}

def resolve_domain(domain):
    """Возвращает список IP-адресов домена."""
    try:
        return list(set(socket.gethostbyname_ex(domain)[2]))
    except:
        try:
            return [socket.gethostbyname(domain)]
        except:
            return []

# ============================================
#   ФУНКЦИИ АНАЛИЗА
# ============================================

def get_whois(domain):
    """WHOIS-информация (дата создания, регистратор и т.д.)"""
    try:
        w = whois.whois(domain)
        result = {}
        if w.creation_date:
            if isinstance(w.creation_date, list):
                result['created'] = str(w.creation_date[0])
            else:
                result['created'] = str(w.creation_date)
        if w.expiration_date:
            if isinstance(w.expiration_date, list):
                result['expires'] = str(w.expiration_date[0])
            else:
                result['expires'] = str(w.expiration_date)
        if w.registrar:
            result['registrar'] = w.registrar
        if w.name_servers:
            result['name_servers'] = ', '.join(w.name_servers)
        if w.org:
            result['organization'] = w.org
        if w.country:
            result['country'] = w.country
        return result
    except Exception as e:
        return {"error": str(e)}

def geo_ip(ip):
    """Геолокация IP через ip-api.com"""
    url = f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,lat,lon,isp,org,as,timezone"
    data = http_get(url)
    if isinstance(data, dict) and data.get('status') == 'success':
        return {
            'ip': ip,
            'country': data.get('country'),
            'region': data.get('regionName'),
            'city': data.get('city'),
            'lat': data.get('lat'),
            'lon': data.get('lon'),
            'isp': data.get('isp'),
            'org': data.get('org'),
            'as': data.get('as'),
            'timezone': data.get('timezone')
        }
    return {"error": "Не удалось определить геолокацию"}

def trace_route(host):
    """Трассировка маршрута (системная утилита traceroute/tracert)"""
    try:
        if os.name == 'nt':
            cmd = ['tracert', '-d', '-h', '30', host]
        else:
            cmd = ['traceroute', '-n', '-m', '30', host]
        output = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=30, encoding='cp866' if os.name == 'nt' else 'utf-8')
        return output
    except Exception as e:
        return str(e)

def find_subdomains(domain):
    """Поиск субдоменов через crt.sh"""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    data = http_get(url)
    if isinstance(data, list):
        subs = set()
        for entry in data:
            name = entry.get('name_value')
            if name:
                for sub in name.split('\n'):
                    sub = sub.strip()
                    if sub and sub.endswith(domain):
                        subs.add(sub)
        return sorted(list(subs))
    return []

def check_leaks(domain):
    """Проверка утечек через leak-lookup (только для email) – здесь просто заглушка, т.к. leak-lookup требует email, а не домен."""
    return {"info": "Для поиска утечек по домену используйте сервисы типа Have I Been Pwned (email) или просто поищите домен в Google."}

def get_dns_records(domain):
    """Получение DNS-записей (A, MX, NS, TXT) через системные утилиты"""
    records = {}
    for record_type in ['A', 'MX', 'NS', 'TXT']:
        try:
            if os.name == 'nt':
                cmd = ['nslookup', '-type=' + record_type, domain]
            else:
                cmd = ['dig', record_type, domain, '+short']
            output = subprocess.check_output(cmd, stderr=subprocess.STDOUT, timeout=10, encoding='cp866' if os.name == 'nt' else 'utf-8')
            records[record_type] = output.strip()
        except:
            records[record_type] = "Не удалось получить"
    return records

# ============================================
#   МЕНЮ
# ============================================
def display_info(title, data):
    print(f"\n[+] {title}:")
    if isinstance(data, dict):
        for k, v in data.items():
            if v:
                print(f"    {k}: {v}")
    elif isinstance(data, list):
        for item in data:
            print(f"    - {item}")
    elif isinstance(data, str):
        print(data)
    else:
        print(data)

def main():
    clear()
    print(LOGO)

    domain = input("\n🌐 Введите домен (например, example.com): ").strip()
    if not domain:
        print("❌ Домен не введён.")
        sys.exit(1)

    # Убираем http:// и https://
    domain = re.sub(r'^https?://', '', domain)
    domain = domain.split('/')[0]

    ip_list = resolve_domain(domain)

    while True:
        clear()
        print(LOGO)
        print(f"\n🔹 Анализируемый домен: {domain}")
        if ip_list:
            print(f"🔹 IP-адреса: {', '.join(ip_list)}")
        else:
            print("🔹 IP-адреса: не найдены")

        print("\n  [1] WHOIS (дата создания, регистратор)")
        print("  [2] Геолокация серверов (по IP)")
        print("  [3] Трассировка маршрута (traceroute)")
        print("  [4] Поиск субдоменов (через crt.sh)")
        print("  [5] DNS-записи (A, MX, NS, TXT)")
        print("  [6] Проверка утечек (инструкция)")
        print("  [7] ВСЯ ИНФОРМАЦИЯ (все пункты)")
        print("  [8] Выход")
        print()
        choice = input("Выберите действие (1-8): ").strip()

        if choice == "1":
            print("\n⏳ Получение WHOIS...")
            data = get_whois(domain)
            display_info("WHOIS", data)
            input("\nНажмите Enter...")

        elif choice == "2":
            if not ip_list:
                print("❌ Не удалось получить IP-адреса.")
                input("Нажмите Enter...")
                continue
            print("\n⏳ Геолокация IP-адресов...")
            for ip in ip_list:
                geo = geo_ip(ip)
                display_info(f"Геолокация для {ip}", geo)
            input("\nНажмите Enter...")

        elif choice == "3":
            print("\n⏳ Выполняется трассировка маршрута (может занять время)...")
            trace = trace_route(domain)
            print("\n[+] Трассировка маршрута:")
            print(trace)
            input("\nНажмите Enter...")

        elif choice == "4":
            print("\n⏳ Поиск субдоменов...")
            subs = find_subdomains(domain)
            if subs:
                display_info(f"Найдено {len(subs)} субдоменов", subs)
            else:
                print("❌ Субдоменов не найдено.")
            input("\nНажмите Enter...")

        elif choice == "5":
            print("\n⏳ Получение DNS-записей...")
            dns = get_dns_records(domain)
            display_info("DNS-записи", dns)
            input("\nНажмите Enter...")

        elif choice == "6":
            print("\n📌 Для поиска утечек по домену:")
            print("   - Используйте сервисы: Have I Been Pwned (по email)")
            print("   - Поищите домен в Google / Shodan")
            print("   - Проверьте утечки через сайты типа leak-lookup.com")
            input("\nНажмите Enter...")

        elif choice == "7":
            print("\n⏳ Сбор всей информации (может занять время)...")
            print("\n" + "="*60)
            # WHOIS
            whois_data = get_whois(domain)
            display_info("WHOIS", whois_data)
            # Гео
            if ip_list:
                for ip in ip_list:
                    geo = geo_ip(ip)
                    display_info(f"Геолокация {ip}", geo)
            # Субдомены
            subs = find_subdomains(domain)
            if subs:
                display_info(f"Субдомены ({len(subs)})", subs)
            else:
                print("❌ Субдоменов не найдено.")
            # DNS
            dns = get_dns_records(domain)
            display_info("DNS-записи", dns)
            # Трассировка
            print("\n[+] Трассировка маршрута (первые 20 строк):")
            trace = trace_route(domain)
            trace_lines = trace.splitlines()
            for line in trace_lines[:20]:
                print(line)
            if len(trace_lines) > 20:
                print("... (обрезано)")
            print("="*60)
            input("\nНажмите Enter...")

        elif choice == "8":
            print("\nВыход...")
            sys.exit(0)

        else:
            print("❌ Неверный выбор.")
            time.sleep(1)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nПрервано пользователем. Выход...")
        sys.exit(0)