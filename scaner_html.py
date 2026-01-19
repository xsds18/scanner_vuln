 #!/usr/bin/env python3
"""
Network Vulnerability Scanner with GUI and Project Management
Полная версия с интеграцией всех модулей
"""


import sys
import os

# Принудительно добавляем путь к site-packages виртуального окружения
current_dir = os.path.dirname(os.path.abspath(__file__))
venv_path = os.path.join(current_dir, '.venv', 'Lib', 'site-packages')

if os.path.exists(venv_path):
    sys.path.insert(0, venv_path)


import json
import threading
import socket
import ipaddress
from typing import Dict, List, Any
import webbrowser
from pathlib import Path
import tkinter as tk
from tkinter import scrolledtext, messagebox, filedialog, simpledialog
from tkinter import font as tkfont
import tkinter.ttk as ttk
import datetime

from stats_manager import StatsManager

from project_manager import ProjectManager, Project, ScanResult, ProjectStatus
from protocol_scanners import (
    ProtocolScanner, SSHScanner, SMBScanner, HTTPScanner,
    FTPScanner, TelnetScanner, MySQLScanner, RDPScanner,
    Vulnerability, Severity, ServiceScanner
)
from report_generator import ReportGenerator


class NetworkScanner:
     """Сканер сети с поддержкой проверки уязвимостей"""

     def __init__(self, max_threads: int = 50):
         self.max_threads = max_threads
         self.scanning = False
         self.current_scan = None
         self.results_lock = threading.Lock()

     def _parse_target(self, target: str) -> List[str]:
         """Парсинг цели сканирования"""
         target = target.strip()

         # Локальный хост
         if target.lower() in ['localhost', 'local', '127.0.0.1', '::1']:
             return ['127.0.0.1']

         # Одиночный IP
         try:
             ipaddress.ip_address(target)
             return [target]
         except:
             pass

         # Диапазон IP (192.168.1.1-100)
         if '-' in target and target.count('.') == 3:
             try:
                 base_ip, range_part = target.split('-')
                 base_parts = base_ip.split('.')

                 if len(base_parts) == 4:
                     base = '.'.join(base_parts[:3])
                     start = int(base_parts[3])
                     end = int(range_part)

                     ip_list = []
                     for i in range(start, min(end, start + 50) + 1):  # Ограничиваем 50 IP
                         ip_list.append(f"{base}.{i}")
                     return ip_list
             except:
                 pass

         # CIDR нотация (192.168.1.0/24)
         if '/' in target:
             try:
                 network = ipaddress.ip_network(target, strict=False)

                 # Ограничиваем количество IP для сканирования
                 max_ips = 50
                 ip_list = []
                 for ip in network.hosts():
                     ip_list.append(str(ip))
                     if len(ip_list) >= max_ips:
                         break
                 return ip_list
             except:
                 pass

         # Попытка разрешения DNS имени
         try:
             ip = socket.gethostbyname(target)
             return [ip]
         except:
             pass

         # Если ничего не распознано, сканируем только этот адрес
         return [target]

     def scan_target(self, target: str, callback=None) -> Dict[str, Any]:
         """Сканирование цели"""
         self.scanning = True
         start_time = datetime.datetime.now()

         results = {
             'target': target,
             'start_time': start_time.strftime('%Y-%m-%d %H:%M:%S'),
             'hosts': [],
             'summary': {
                 'total_hosts': 0,
                 'alive_hosts': 0,
                 'os_detected': {},
                 'open_ports': 0,
                 'vulnerabilities': 0,
                 'critical_vulns': 0,
                 'high_vulns': 0,
                 'medium_vulns': 0,
                 'low_vulns': 0
             }
         }

         # Определяем список IP-адресов для сканирования
         ip_list = self._parse_target(target)

         if callback:
             callback(f"Начинаем сканирование {len(ip_list)} хостов...\n")

         # Используем ServiceScanner для сканирования каждого хоста
         scanner = ServiceScanner()
         alive_count = 0

         for i, ip in enumerate(ip_list):
             if not self.scanning:
                 if callback:
                     callback("\nСканирование остановлено пользователем\n")
                 break

             if callback:
                 progress = (i + 1) / len(ip_list) * 100
                 callback(f"Сканируем {ip} ({i + 1}/{len(ip_list)})...\n")

             try:
                 host_result = scanner.scan_host(ip)

                 # Считаем хост активным, если есть открытые порты
                 if host_result['open_ports']:
                     alive_count += 1

                     # Получаем информацию об ОС
                     os_info = host_result.get('os_info', {})
                     os_type = 'Не определено'

                     if isinstance(os_info, dict):
                         os_type = os_info.get('os_type', 'Не определено')
                         if os_type == 'Неизвестно':
                             # Пробуем определить по TTL
                             os_type = self._detect_os_by_ttl(ip)
                     else:
                         os_type = str(os_info)[:50]

                     # Преобразуем уязвимости в формат словаря
                     vulns = []
                     for vuln in host_result['vulnerabilities']:
                         vuln_dict = {
                             'cve_id': vuln.cve_id,
                             'service': vuln.service,
                             'description': vuln.description,
                             'severity': vuln.severity.value,
                             'port': vuln.port,
                             'evidence': vuln.evidence,
                             'remediation': vuln.remediation,
                             'cvss_score': vuln.cvss_score,
                             'exploit_available': vuln.exploit_available,
                             'risk_details': vuln.risk_details,
                             'os_info': os_type
                         }
                         vulns.append(vuln_dict)

                     # Определяем время ответа
                     response_time = self._get_response_time(ip, host_result['open_ports'])

                     # Формируем информацию о хосте
                     host_data = {
                         'ip': ip,
                         'alive': True,
                         'response_time': response_time,
                         'open_ports': host_result['open_ports'],
                         'services': host_result['services'],
                         'vulnerabilities': vulns,
                         'os_info': {
                             'os_type': os_type,
                             'detected_by': 'ServiceScanner' if isinstance(os_info, dict) else 'Unknown',
                             'details': os_info if isinstance(os_info, dict) else {}
                         }
                     }

                     with self.results_lock:
                         results['hosts'].append(host_data)
                         self._update_summary(results['summary'], host_data, os_type)

             except Exception as e:
                 if callback:
                     callback(f"Ошибка при сканировании {ip}: {str(e)[:100]}...\n")

         # Итоговая статистика
         duration = (datetime.datetime.now() - start_time).total_seconds()
         results['duration'] = duration
         results['summary']['total_hosts'] = len(ip_list)
         results['summary']['alive_hosts'] = alive_count

         self.current_scan = results
         self.scanning = False

         if callback:
             callback(f"\nСканирование завершено за {duration:.1f} секунд\n")
             callback(f"Найдено активных хостов: {alive_count}/{len(ip_list)}\n")

         return results

     def _detect_os_by_ttl(self, ip: str) -> str:
         """Определение ОС по TTL"""
         import platform
         import subprocess
         try:
             if platform.system().lower() == 'windows':
                 cmd = ['ping', '-n', '1', '-w', '1000', ip]
             else:
                 cmd = ['ping', '-c', '1', '-W', '1', ip]

             result = subprocess.run(cmd, capture_output=True, text=True, timeout=2)

             if 'TTL=' in result.stdout or 'ttl=' in result.stdout:
                 for line in result.stdout.split('\n'):
                     if 'TTL=' in line or 'ttl=' in line:
                         # Извлекаем TTL
                         ttl_str = line.lower().split('ttl=')[1].split()[0]
                         try:
                             ttl = int(ttl_str)

                             if ttl <= 64:
                                 return "Linux/Unix"
                             elif 65 <= ttl <= 128:
                                 return "Windows"
                             elif 129 <= ttl <= 255:
                                 return "Cisco/IOS"
                         except:
                             pass

             return "Не определено"

         except:
             return "Не определено"

     def _get_response_time(self, ip: str, open_ports: List[int]) -> float:
         """Получение времени ответа хоста"""
         try:
             import time
             # Пробуем порт 80 или первый открытый порт
             test_port = 80 if 80 in open_ports else (open_ports[0] if open_ports else 22)

             start_time = time.time()
             sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
             sock.settimeout(1)
             result = sock.connect_ex((ip, test_port))
             end_time = time.time()
             sock.close()

             if result == 0:
                 return (end_time - start_time) * 1000  # мс
             return 0
         except:
             return 0

     def _update_summary(self, summary: Dict, host_data: Dict, os_type: str):
         """Обновление сводки"""
         # Обновляем счетчики уязвимостей
         for vuln in host_data['vulnerabilities']:
             summary['vulnerabilities'] += 1

             severity = vuln['severity']
             if severity == 'КРИТИЧЕСКИЙ':
                 summary['critical_vulns'] += 1
             elif severity == 'ВЫСОКИЙ':
                 summary['high_vulns'] += 1
             elif severity == 'СРЕДНИЙ':
                 summary['medium_vulns'] += 1
             elif severity == 'НИЗКИЙ':
                 summary['low_vulns'] += 1

         # Обновляем информацию об ОС
         if os_type in summary['os_detected']:
             summary['os_detected'][os_type] += 1
         else:
             summary['os_detected'][os_type] = 1

         # Считаем открытые порты
         summary['open_ports'] += len(host_data['open_ports'])

     def stop_scan(self):
         """Остановка сканирования"""
         self.scanning = False


class ProjectDialog(tk.Toplevel):
    """Диалог создания/редактирования проекта"""

    def __init__(self, parent, project_manager, project=None):
        super().__init__(parent)

        self.project_manager = project_manager
        self.project = project
        self.result = None

        if project:
            self.title("Редактирование проекта")
        else:
            self.title("Создание нового проекта")

        self.geometry("500x400")
        self.resizable(False, False)
        self.configure(bg='#2b2b2b')

        # Центрирование окна
        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - (500 // 2)
        y = parent.winfo_y() + (parent.winfo_height() // 2) - (400 // 2)
        self.geometry(f"500x400+{x}+{y}")

        self.create_widgets()

        # Блокируем родительское окно
        self.transient(parent)
        self.grab_set()

    def create_widgets(self):
        """Создание виджетов диалога"""
        main_frame = ttk.Frame(self, padding="20")
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Заголовок
        if self.project:
            title_text = "Редактирование проекта"
        else:
            title_text = "Создание нового проекта"

        title_label = tk.Label(
            main_frame,
            text=title_text,
            font=tkfont.Font(family="Segoe UI", size=16, weight="bold"),
            fg="#007acc",
            bg="#2b2b2b"
        )
        title_label.pack(pady=(0, 20))

        # Форма
        form_frame = ttk.Frame(main_frame)
        form_frame.pack(fill=tk.X, pady=(0, 20))

        # Название проекта
        ttk.Label(form_frame, text="Название проекта:").grid(row=0, column=0, sticky=tk.W, pady=(0, 5))
        self.name_var = tk.StringVar()
        if self.project:
            self.name_var.set(self.project.name)

        name_entry = ttk.Entry(form_frame, textvariable=self.name_var, width=40)
        name_entry.grid(row=0, column=1, sticky=(tk.W, tk.E), pady=(0, 5), padx=(10, 0))

        # Описание
        ttk.Label(form_frame, text="Описание:").grid(row=1, column=0, sticky=tk.W, pady=(0, 5))

        self.desc_text = scrolledtext.ScrolledText(form_frame, width=40, height=6)
        self.desc_text.grid(row=1, column=1, sticky=(tk.W, tk.E), pady=(0, 5), padx=(10, 0))

        if self.project and self.project.description:
            self.desc_text.insert("1.0", self.project.description)

        # Теги
        ttk.Label(form_frame, text="Теги (через запятую):").grid(row=2, column=0, sticky=tk.W, pady=(0, 5))
        self.tags_var = tk.StringVar()
        if self.project and self.project.tags:
            self.tags_var.set(", ".join(self.project.tags))

        tags_entry = ttk.Entry(form_frame, textvariable=self.tags_var, width=40)
        tags_entry.grid(row=2, column=1, sticky=(tk.W, tk.E), pady=(0, 5), padx=(10, 0))

        # Статус (только для редактирования)
        if self.project:
            ttk.Label(form_frame, text="Статус:").grid(row=3, column=0, sticky=tk.W, pady=(0, 5))
            self.status_var = tk.StringVar(value=self.project.status.value)
            status_combo = ttk.Combobox(
                form_frame,
                textvariable=self.status_var,
                values=["active", "archived", "completed"],
                state="readonly",
                width=37
            )
            status_combo.grid(row=3, column=1, sticky=tk.W, pady=(0, 5), padx=(10, 0))

        # Кнопки
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X, pady=(20, 0))

        if self.project:
            ttk.Button(
                button_frame,
                text="Сохранить",
                command=self.save_project,
                style='Accent.TButton'
            ).pack(side=tk.LEFT, padx=(0, 10))

            ttk.Button(
                button_frame,
                text="Удалить",
                command=self.delete_project,
                style='Danger.TButton'
            ).pack(side=tk.LEFT, padx=(0, 10))
        else:
            ttk.Button(
                button_frame,
                text="Создать",
                command=self.create_project,
                style='Accent.TButton'
            ).pack(side=tk.LEFT, padx=(0, 10))

        ttk.Button(
            button_frame,
            text="Отмена",
            command=self.cancel
        ).pack(side=tk.LEFT)

        # Настройка веса колонок
        form_frame.columnconfigure(1, weight=1)

    def create_project(self):
        """Создание нового проекта"""
        name = self.name_var.get().strip()
        if not name:
            messagebox.showerror("Ошибка", "Введите название проекта")
            return

        description = self.desc_text.get("1.0", tk.END).strip()
        tags = [tag.strip() for tag in self.tags_var.get().split(",") if tag.strip()]

        try:
            project = self.project_manager.create_project(name, description, tags)
            self.result = project
            self.destroy()
        except ValueError as e:
            messagebox.showerror("Ошибка", str(e))

    def save_project(self):
        """Сохранение изменений проекта"""
        name = self.name_var.get().strip()
        if not name:
            messagebox.showerror("Ошибка", "Введите название проекта")
            return

        description = self.desc_text.get("1.0", tk.END).strip()
        tags = [tag.strip() for tag in self.tags_var.get().split(",") if tag.strip()]

        try:
            project = self.project_manager.update_project(
                self.project.id,
                name=name,
                description=description,
                tags=tags,
                status=self.status_var.get()
            )
            self.result = project
            self.destroy()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def delete_project(self):
        """Удаление проекта"""
        if messagebox.askyesno(
                "Подтверждение удаления",
                f"Вы уверены, что хотите удалить проект '{self.project.name}'?\n"
                "Все данные будут удалены безвозвратно."
        ):
            try:
                self.project_manager.delete_project(self.project.id)
                self.result = "deleted"
                self.destroy()
            except Exception as e:
                messagebox.showerror("Ошибка", str(e))

    def cancel(self):
        """Отмена"""
        self.destroy()


class ScanHistoryDialog:
     """Диалог истории сканирований проекта"""

     def __init__(self, parent, project_manager, project_id):
         self.parent = parent
         self.project_manager = project_manager
         self.project_id = project_id

         self.dialog = tk.Toplevel(parent)
         self.dialog.title("История сканирований")
         self.dialog.geometry("1000x700")
         self.dialog.transient(parent)
         self.dialog.grab_set()

         # Центрирование
         self.center_dialog(parent)

         # Получаем проект и сканирования
         self.project = self.project_manager.get_project(project_id)
         self.scans = self.project_manager.get_project_scans(project_id) if self.project else []

         print(f"[DEBUG] Found {len(self.scans)} scans for project {project_id}")

         self.create_widgets()

     def load_scan_from_file(self, file_path):
         """Загрузка данных сканирования из файла"""
         try:
             print(f"[DEBUG] Loading scan from file: {file_path}")

             if not os.path.exists(file_path):
                 print(f"[ERROR] File not found: {file_path}")
                 return None

             with open(file_path, 'r', encoding='utf-8') as f:
                 import json
                 data = json.load(f)

             print(f"[DEBUG] Successfully loaded scan data from file")
             print(f"[DEBUG] Data type: {type(data)}")
             print(f"[DEBUG] Data keys: {data.keys() if isinstance(data, dict) else 'Not a dict'}")

             return data

         except Exception as e:
             print(f"[ERROR] Error loading scan from file {file_path}: {e}")
             import traceback
             print(f"[ERROR] Traceback: {traceback.format_exc()}")
             return None

     def get_scan_data(self, scan):
         """Получение полных данных сканирования"""
         try:
             print(f"[DEBUG] Getting full scan data for scan ID: {scan.id}")

             # 1. Пробуем загрузить из файла (основной источник)
             file_path = getattr(scan, 'file_path', None)
             if file_path and os.path.exists(file_path):
                 print(f"[DEBUG] Loading from file path: {file_path}")
                 file_data = self.load_scan_from_file(file_path)
                 if file_data:
                     # Обогащаем данные метаинформацией
                     file_data['id'] = scan.id
                     file_data['name'] = getattr(scan, 'name', f'Сканирование {scan.id}')
                     file_data['target'] = getattr(scan, 'target', 'Неизвестно')
                     file_data['scan_time'] = getattr(scan, 'scan_time', 'Неизвестно')
                     file_data['duration'] = getattr(scan, 'duration', 0)
                     return file_data

             # 2. Если нет файла или не удалось загрузить, пробуем другие источники
             print(f"[DEBUG] File not found or could not load, trying alternatives...")

             # Пробуем получить данные из атрибутов объекта
             scan_data = {}

             # Основные атрибуты
             scan_data['id'] = scan.id
             scan_data['name'] = getattr(scan, 'name', f'Сканирование {scan.id}')
             scan_data['target'] = getattr(scan, 'target', 'Неизвестно')
             scan_data['scan_time'] = getattr(scan, 'scan_time', 'Неизвестно')
             scan_data['duration'] = getattr(scan, 'duration', 0)

             # Summary из атрибутов
             summary = getattr(scan, 'summary', {})
             if not summary:
                 summary = {
                     'total_hosts': getattr(scan, 'host_count', 0),
                     'alive_hosts': 0,
                     'open_ports': 0,
                     'vulnerabilities': getattr(scan, 'vulnerability_count', 0),
                     'critical_vulns': getattr(scan, 'critical_count', 0),
                     'high_vulns': 0,
                     'medium_vulns': 0,
                     'low_vulns': 0
                 }
             scan_data['summary'] = summary

             # Пустой список хостов (если не удалось загрузить)
             scan_data['hosts'] = []

             print(f"[DEBUG] Created basic scan data structure")
             return scan_data

         except Exception as e:
             print(f"[ERROR] Error in get_scan_data: {e}")
             import traceback
             traceback.print_exc()
             return None

     def center_dialog(self, parent):
         """Центрирование диалога"""
         self.dialog.update_idletasks()
         width = self.dialog.winfo_width()
         height = self.dialog.winfo_height()
         x = parent.winfo_x() + (parent.winfo_width() // 2) - (width // 2)
         y = parent.winfo_y() + (parent.winfo_height() // 2) - (height // 2)
         self.dialog.geometry(f"+{x}+{y}")

     def create_widgets(self):
         """Создание виджетов диалога"""
         # Основной контейнер
         main_frame = ttk.Frame(self.dialog, padding="10")
         main_frame.pack(fill=tk.BOTH, expand=True)

         # Заголовок
         if self.project:
             title_text = f"📋 История сканирований: {self.project.name}"
         else:
             title_text = "📋 История сканирований"

         title_label = tk.Label(
             main_frame,
             text=title_text,
             font=('Arial', 14, 'bold'),
             fg='#007acc',
             bg='#2b2b2b'
         )
         title_label.pack(pady=(0, 10))

         # Общая статистика
         if self.project:
             self.create_stats_section(main_frame)

         # Разделитель
         ttk.Separator(main_frame, orient='horizontal').pack(fill=tk.X, pady=10)

         # Список сканирований
         self.create_scans_list(main_frame)

         # Кнопки
         self.create_buttons(main_frame)

     def create_stats_section(self, parent):
         """Создание секции статистики"""
         stats_frame = ttk.LabelFrame(parent, text="Общая статистика проекта", padding="10")
         stats_frame.pack(fill=tk.X, pady=(0, 10))

         # Получаем статистику, но если None - используем данные из проекта
         stats = None
         if hasattr(self.project_manager, 'get_project_statistics'):
             stats = self.project_manager.get_project_statistics(self.project_id)

         if stats:
             # Используем статистику если она есть
             stats_data = [
                 ("Всего сканирований:", str(stats.get('total_scans', len(self.scans)))),
                 ("Уникальных хостов:", str(stats.get('total_hosts', getattr(self.project, 'host_count', 0)))),
                 ("Всего уязвимостей:",
                  str(stats.get('total_vulnerabilities', getattr(self.project, 'vulnerability_count', 0)))),
                 ("Критических уязвимостей:",
                  str(stats.get('critical_count', getattr(self.project, 'critical_count', 0)))),
             ]
         else:
             # Используем данные из проекта
             stats_data = [
                 ("Всего сканирований:", str(self.project.scan_count)),
                 ("Уникальных хостов:", str(getattr(self.project, 'host_count', 0))),
                 ("Всего уязвимостей:", str(getattr(self.project, 'vulnerability_count', 0))),
                 ("Критических уязвимостей:", str(getattr(self.project, 'critical_count', 0))),
             ]

         # Создаем сетку для статистики
         stats_grid = ttk.Frame(stats_frame)
         stats_grid.pack(fill=tk.X, padx=10, pady=10)

         for i, (label, value) in enumerate(stats_data):
             row = i % 2
             col = i // 2 * 2

             # Метка
             ttk.Label(
                 stats_grid,
                 text=label,
                 font=('Arial', 10, 'bold'),
                 foreground='#cccccc',
                 background='#2b2b2b'
             ).grid(row=row, column=col, sticky=tk.W, padx=(0, 10), pady=5)

             # Значение
             ttk.Label(
                 stats_grid,
                 text=value,
                 font=('Arial', 10),
                 foreground='#ffffff',
                 background='#2b2b2b'
             ).grid(row=row, column=col + 1, sticky=tk.W, pady=5)

     def create_scans_list(self, parent):
         """Создание списка сканирований"""
         # Фрейм для списка
         list_frame = ttk.Frame(parent)
         list_frame.pack(fill=tk.BOTH, expand=True)

         # Заголовок
         ttk.Label(
             list_frame,
             text="Список сканирований:",
             font=('Arial', 11, 'bold')
         ).pack(anchor=tk.W, pady=(0, 5))

         if not self.scans:
             # Нет сканирований
             ttk.Label(
                 list_frame,
                 text="Нет данных о сканированиях",
                 font=('Arial', 10),
                 foreground='#cccccc'
             ).pack(pady=20)
             return

         # Treeview для списка сканирований
         columns = ('ID', 'Имя', 'Дата', 'Цель', 'Хостов', 'Уязвимостей')
         self.scans_tree = ttk.Treeview(
             list_frame,
             columns=columns,
             show='headings',
             height=15
         )

         # Настройка колонок
         column_widths = {
             'ID': 50,
             'Имя': 150,
             'Дата': 150,
             'Цель': 120,
             'Хостов': 80,
             'Уязвимостей': 100
         }

         for col in columns:
             self.scans_tree.heading(col, text=col)
             self.scans_tree.column(col, width=column_widths.get(col, 100))

         # Полоса прокрутки
         scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.scans_tree.yview)
         self.scans_tree.configure(yscrollcommand=scrollbar.set)

         self.scans_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
         scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

         # Заполняем данными
         self.populate_scans_list()

         # Привязка событий
         self.scans_tree.bind('<Double-Button-1>', self.on_scan_double_click)

     def populate_scans_list(self):
         """Заполнение списка сканирований"""
         for scan in self.scans:
             try:
                 # Получаем данные сканирования
                 scan_data = self.get_scan_data(scan)

                 # Извлекаем информацию
                 scan_name = getattr(scan, 'name', f'Сканирование {scan.id}')
                 scan_date = str(getattr(scan, 'created_at', getattr(scan, 'scan_time', 'Неизвестно')))
                 target = getattr(scan, 'target', 'Неизвестно')

                 # Подсчитываем хосты и уязвимости
                 if scan_data:
                     if isinstance(scan_data, dict):
                         hosts_count = len(scan_data.get('hosts', []))
                         vulnerabilities_count = sum(
                             len(h.get('vulnerabilities', []))
                             for h in scan_data.get('hosts', [])
                         )
                     else:
                         hosts_count = 0
                         vulnerabilities_count = 0
                 else:
                     hosts_count = 0
                     vulnerabilities_count = 0

                 # Добавляем в дерево
                 self.scans_tree.insert(
                     '', 'end',
                     values=(
                         scan.id,
                         scan_name,
                         scan_date[:19],  # Обрезаем до секунд
                         target[:30],  # Обрезаем длинные цели
                         hosts_count,
                         vulnerabilities_count
                     )
                 )

             except Exception as e:
                 print(f"Ошибка обработки сканирования {scan.id}: {e}")
                 # Добавляем строку с ошибкой
                 self.scans_tree.insert(
                     '', 'end',
                     values=(
                         scan.id,
                         'Ошибка загрузки',
                         'Неизвестно',
                         'Ошибка',
                         0,
                         0
                     )
                 )

     def create_buttons(self, parent):
         """Создание кнопок"""
         button_frame = ttk.Frame(parent)
         button_frame.pack(pady=10)

         # Кнопка загрузки
         ttk.Button(
             button_frame,
             text="Загрузить выбранное сканирование",
             command=self.load_selected_scan,
             style='Accent.TButton'
         ).pack(side=tk.LEFT, padx=(0, 10))

         # Кнопка экспорта
         ttk.Button(
             button_frame,
             text="Экспорт истории",
             command=self.export_history
         ).pack(side=tk.LEFT, padx=(0, 10))

         # Кнопка закрытия
         ttk.Button(
             button_frame,
             text="Закрыть",
             command=self.dialog.destroy
         ).pack(side=tk.LEFT)

     def on_scan_double_click(self, event):
         """Обработка двойного клика по сканированию"""
         self.load_selected_scan()

     def load_selected_scan(self):
         """Загрузка выбранного сканирования"""
         selection = self.scans_tree.selection()
         if not selection:
             messagebox.showwarning("Внимание", "Выберите сканирование для загрузки")
             return

         item = self.scans_tree.item(selection[0])
         scan_id = item['values'][0]  # ID сканирования

         print(f"[DEBUG] Loading scan ID: {scan_id}")

         try:
             # Получаем объект сканирования
             scan = self.project_manager.get_scan_result(scan_id)
             if not scan:
                 messagebox.showerror("Ошибка", f"Сканирование {scan_id} не найдено")
                 return

             print(f"[DEBUG] Got scan object")

             # Получаем данные сканирования
             scan_data = self.get_scan_data(scan)

             if not scan_data:
                 messagebox.showerror("Ошибка", "Не удалось загрузить данные сканирования")
                 return

             print(f"[DEBUG] Successfully got scan data")

             # Закрываем диалог
             self.dialog.destroy()

             # Возвращаем данные в главное окно
             if self.parent and hasattr(self.parent, 'load_scan_from_history'):
                 print(f"[DEBUG] Calling parent.load_scan_from_history")
                 self.parent.load_scan_from_history(scan_data)
             else:
                 print(f"[ERROR] Parent or load_scan_from_history not found")
                 messagebox.showerror("Ошибка", "Не удалось загрузить сканирование в основной интерфейс")

         except Exception as e:
             print(f"[ERROR] Error loading scan: {e}")
             import traceback
             traceback.print_exc()
             messagebox.showerror("Ошибка", f"Ошибка загрузки сканирования:\n{str(e)}")

     def export_history(self):
         """Экспорт истории сканирований"""
         if not self.scans:
             messagebox.showinfo("Информация", "Нет данных для экспорта")
             return

         # Диалог выбора файла
         filename = filedialog.asksaveasfilename(
             defaultextension=".txt",
             filetypes=[("Text files", "*.txt"), ("JSON files", "*.json"), ("All files", "*.*")],
             initialfile=f"history_{self.project.name if self.project else 'project'}_{datetime.datetime.now().strftime('%Y%m%d')}"
         )

         if not filename:
             return

         try:
             if filename.endswith('.json'):
                 self.export_to_json(filename)
             else:
                 self.export_to_txt(filename)

             messagebox.showinfo("Успех", f"История экспортирована в:\n{filename}")

         except Exception as e:
             messagebox.showerror("Ошибка", f"Ошибка экспорта:\n{str(e)}")

     def export_to_txt(self, filename):
         """Экспорт в TXT формат"""
         with open(filename, 'w', encoding='utf-8') as f:
             f.write(f"История сканирований проекта\n")
             f.write(f"Проект: {self.project.name if self.project else 'Неизвестно'}\n")
             f.write(f"Дата экспорта: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
             f.write("=" * 60 + "\n\n")

             for scan in self.scans:
                 scan_name = getattr(scan, 'name', f'Сканирование {scan.id}')
                 scan_date = str(getattr(scan, 'created_at', getattr(scan, 'scan_time', 'Неизвестно')))
                 target = getattr(scan, 'target', 'Неизвестно')

                 f.write(f"ID: {scan.id}\n")
                 f.write(f"Имя: {scan_name}\n")
                 f.write(f"Дата: {scan_date}\n")
                 f.write(f"Цель: {target}\n")

                 # Получаем данные сканирования
                 scan_data = self.get_scan_data(scan)
                 if scan_data and isinstance(scan_data, dict):
                     hosts_count = len(scan_data.get('hosts', []))
                     vulnerabilities_count = sum(
                         len(h.get('vulnerabilities', []))
                         for h in scan_data.get('hosts', [])
                     )
                     f.write(f"Хостов: {hosts_count}\n")
                     f.write(f"Уязвимостей: {vulnerabilities_count}\n")

                 f.write("-" * 40 + "\n")

     def export_to_json(self, filename):
         """Экспорт в JSON формат"""
         export_data = {
             'export_date': datetime.datetime.now().isoformat(),
             'project': {
                 'id': self.project.id if self.project else None,
                 'name': self.project.name if self.project else None,
                 'scan_count': self.project.scan_count if self.project else 0
             },
             'scans': []
         }

         for scan in self.scans:
             scan_data = {
                 'id': scan.id,
                 'name': getattr(scan, 'name', f'Сканирование {scan.id}'),
                 'date': str(getattr(scan, 'created_at', getattr(scan, 'scan_time', 'Неизвестно'))),
                 'target': getattr(scan, 'target', 'Неизвестно')
             }

             # Базовые данные сканирования (без подробностей)
             scan_info = self.get_scan_data(scan)
             if scan_info and isinstance(scan_info, dict):
                 scan_data['summary'] = {
                     'hosts_count': len(scan_info.get('hosts', [])),
                     'vulnerabilities_count': sum(
                         len(h.get('vulnerabilities', []))
                         for h in scan_info.get('hosts', [])
                     )
                 }

             export_data['scans'].append(scan_data)

         with open(filename, 'w', encoding='utf-8') as f:
             json.dump(export_data, f, indent=2, ensure_ascii=False, default=str)

class ScannerGUI:
    """Графический интерфейс сканера с поддержкой проектов"""

    def __init__(self):
        self.root = tk.Tk()
        self.root.title("Network Vulnerability Scanner v3.0 - Project Manager")
        self.root.geometry("1400x900")

        # Менеджер проектов
        self.project_manager = ProjectManager()
        self.current_project = None
        self.current_scan = None

        self.stats_manager = StatsManager()

        # Сканер
        self.scanner = NetworkScanner(max_threads=50)

        # Стили
        self.setup_styles()

        # Создание интерфейса
        self.create_widgets()

        # Загрузка последнего проекта
        self.load_last_project()

        # Центрирование окна
        self.center_window()

    def show_statistics(self):
        """Показать статистику проекта"""
        if not self.current_project:
            messagebox.showwarning("Предупреждение",
                                   "Выберите проект для просмотра статистики")
            return

        # Получаем статистику проекта
        stats = self.stats_manager.get_project_statistics(self.current_project.id)

        if not stats:
            messagebox.showinfo("Информация", "Нет данных для отображения")
            return

        # Создаем окно статистики
        stats_window = tk.Toplevel(self.root)
        stats_window.title(f"📊 Статистика проекта: {stats.project_name}")
        stats_window.geometry("1000x800")
        stats_window.configure(bg=self.colors['bg'])

        # Основной фрейм с прокруткой
        main_frame = ttk.Frame(stats_window)
        main_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        canvas = tk.Canvas(main_frame, bg=self.colors['bg'])
        scrollbar = ttk.Scrollbar(main_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)

        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Заголовок
        header_label = tk.Label(
            scrollable_frame,
            text=f"📊 СТАТИСТИКА ПРОЕКТА: {stats.project_name}",
            font=('Arial', 18, 'bold'),
            fg=self.colors['accent'],
            bg=self.colors['bg']
        )
        header_label.pack(pady=(0, 20))

        # Общая статистика
        general_frame = ttk.LabelFrame(scrollable_frame, text="Общая статистика", padding="15")
        general_frame.pack(fill=tk.X, padx=5, pady=5)

        # Сетка для общей статистики
        general_grid = ttk.Frame(general_frame)
        general_grid.pack(fill=tk.X, padx=10, pady=10)

        general_stats = [
            ("Всего сканирований:", f"{stats.total_scans}"),
            ("Уникальных хостов:", f"{stats.total_hosts}"),
            ("Всего уязвимостей:", f"{stats.total_vulnerabilities}"),
            ("Последнее сканирование:", stats.last_scan_date),
        ]

        for i, (label, value) in enumerate(general_stats):
            row = i % 2
            col = i // 2 * 2

            # Метка
            tk.Label(
                general_grid,
                text=label,
                font=('Arial', 10, 'bold'),
                fg=self.colors['text'],
                bg=self.colors['bg']
            ).grid(row=row, column=col, sticky=tk.W, padx=(0, 10), pady=5)

            # Значение
            tk.Label(
                general_grid,
                text=value,
                font=('Arial', 10),
                fg=self.colors['fg'],
                bg=self.colors['bg']
            ).grid(row=row, column=col + 1, sticky=tk.W, pady=5)

        # Статистика уязвимостей
        vuln_frame = ttk.LabelFrame(scrollable_frame, text="Уязвимости по уровню риска", padding="15")
        vuln_frame.pack(fill=tk.X, padx=5, pady=10)

        vuln_grid = ttk.Frame(vuln_frame)
        vuln_grid.pack(fill=tk.X, padx=10, pady=10)

        # Критические
        crit_label = tk.Label(
            vuln_grid,
            text="🔴 Критические:",
            font=('Arial', 11, 'bold'),
            fg='#ff4444',
            bg=self.colors['bg']
        )
        crit_label.grid(row=0, column=0, sticky=tk.W, padx=(0, 10))

        crit_value = tk.Label(
            vuln_grid,
            text=str(stats.critical_count),
            font=('Arial', 14, 'bold'),
            fg='#ff4444',
            bg=self.colors['bg']
        )
        crit_value.grid(row=0, column=1, sticky=tk.W, padx=(0, 30))

        # Высокие
        high_label = tk.Label(
            vuln_grid,
            text="🟠 Высокие:",
            font=('Arial', 11, 'bold'),
            fg='#ff8800',
            bg=self.colors['bg']
        )
        high_label.grid(row=1, column=0, sticky=tk.W, padx=(0, 10), pady=5)

        high_value = tk.Label(
            vuln_grid,
            text=str(stats.high_count),
            font=('Arial', 12, 'bold'),
            fg='#ff8800',
            bg=self.colors['bg']
        )
        high_value.grid(row=1, column=1, sticky=tk.W, padx=(0, 30), pady=5)

        # Средние
        medium_label = tk.Label(
            vuln_grid,
            text="🟡 Средние:",
            font=('Arial', 11, 'bold'),
            fg='#ffcc00',
            bg=self.colors['bg']
        )
        medium_label.grid(row=2, column=0, sticky=tk.W, padx=(0, 10), pady=5)

        medium_value = tk.Label(
            vuln_grid,
            text=str(stats.medium_count),
            font=('Arial', 12, 'bold'),
            fg='#ffcc00',
            bg=self.colors['bg']
        )
        medium_value.grid(row=2, column=1, sticky=tk.W, padx=(0, 30), pady=5)

        # Низкие
        low_label = tk.Label(
            vuln_grid,
            text="🟢 Низкие:",
            font=('Arial', 11, 'bold'),
            fg='#44cc44',
            bg=self.colors['bg']
        )
        low_label.grid(row=3, column=0, sticky=tk.W, padx=(0, 10), pady=5)

        low_value = tk.Label(
            vuln_grid,
            text=str(stats.low_count),
            font=('Arial', 12, 'bold'),
            fg='#44cc44',
            bg=self.colors['bg']
        )
        low_value.grid(row=3, column=1, sticky=tk.W, padx=(0, 30), pady=5)

        # Частые порты
        if stats.common_ports:
            ports_frame = ttk.LabelFrame(scrollable_frame, text="Часто встречающиеся порты", padding="15")
            ports_frame.pack(fill=tk.X, padx=5, pady=10)

            ports_text = ", ".join([f"Port {port}" for port in stats.common_ports])
            ports_label = tk.Label(
                ports_frame,
                text=ports_text,
                font=('Arial', 10),
                fg=self.colors['fg'],
                bg=self.colors['bg'],
                wraplength=900
            )
            ports_label.pack(anchor=tk.W, padx=10, pady=5)

        # Обнаруженные ОС
        if stats.common_os:
            os_frame = ttk.LabelFrame(scrollable_frame, text="Обнаруженные операционные системы", padding="15")
            os_frame.pack(fill=tk.X, padx=5, pady=10)

            os_text = ", ".join(stats.common_os)
            os_label = tk.Label(
                os_frame,
                text=os_text,
                font=('Arial', 10),
                fg=self.colors['fg'],
                bg=self.colors['bg'],
                wraplength=900
            )
            os_label.pack(anchor=tk.W, padx=10, pady=5)

        # Самые уязвимые хосты
        if stats.top_vulnerable_hosts:
            hosts_frame = ttk.LabelFrame(scrollable_frame, text="Самые уязвимые хосты", padding="15")
            hosts_frame.pack(fill=tk.X, padx=5, pady=10)

            for i, host_info in enumerate(stats.top_vulnerable_hosts, 1):
                host_text = f"{i}. {host_info['host']} - {host_info['vulnerabilities']} уязвимостей"
                host_label = tk.Label(
                    hosts_frame,
                    text=host_text,
                    font=('Arial', 10),
                    fg=self.colors['danger'] if host_info['vulnerabilities'] > 5 else self.colors['warning'],
                    bg=self.colors['bg'],
                    justify=tk.LEFT
                )
                host_label.pack(anchor=tk.W, padx=10, pady=2)

        # Рекомендации
        rec_frame = ttk.LabelFrame(scrollable_frame, text="Рекомендации", padding="15")
        rec_frame.pack(fill=tk.X, padx=5, pady=10)

        recommendations = []

        if stats.critical_count > 0:
            recommendations.append(f"🔴 СРОЧНО исправьте {stats.critical_count} критических уязвимостей!")

        if stats.high_count > 0:
            recommendations.append(f"🟠 Приоритетно исправьте {stats.high_count} высокоуровневых уязвимостей")

        if stats.total_vulnerabilities > 0:
            recommendations.append("🛡️ Регулярно обновляйте ПО и патчи безопасности")
            recommendations.append("🔒 Настройте межсетевые экраны и ограничьте доступ")

        recommendations.append("📊 Продолжайте регулярное сканирование сети")
        recommendations.append("📚 Обучите персонал основам кибербезопасности")

        for i, rec in enumerate(recommendations, 1):
            rec_label = tk.Label(
                rec_frame,
                text=f"{i}. {rec}",
                font=('Arial', 10),
                fg=self.colors['fg'],
                bg=self.colors['bg'],
                justify=tk.LEFT
            )
            rec_label.pack(anchor=tk.W, padx=10, pady=2)

        # Кнопка закрытия
        button_frame = ttk.Frame(scrollable_frame)
        button_frame.pack(pady=20)

        ttk.Button(
            button_frame,
            text="Закрыть",
            command=stats_window.destroy,
            style='Accent.TButton'
        ).pack(pady=10)

        # Центрируем окно
        stats_window.update_idletasks()
        width = stats_window.winfo_width()
        height = stats_window.winfo_height()
        x = (stats_window.winfo_screenwidth() // 2) - (width // 2)
        y = (stats_window.winfo_screenheight() // 2) - (height // 2)
        stats_window.geometry(f'{width}x{height}+{x}+{y}')

    def setup_styles(self):
        """Настройка стилей"""
        self.colors = {
            'bg': '#2b2b2b',
            'fg': '#ffffff',
            'accent': '#007acc',
            'success': '#4caf50',
            'warning': '#ff9800',
            'danger': '#f44336',
            'panel': '#3c3c3c',
            'text': '#cccccc'
        }

        self.root.configure(bg=self.colors['bg'])

        style = ttk.Style()
        style.theme_use('clam')

        # Настройка стилей
        style.configure('TLabel', background=self.colors['bg'], foreground=self.colors['fg'])
        style.configure('TButton', background=self.colors['panel'], foreground=self.colors['fg'])
        style.configure('TEntry', fieldbackground=self.colors['panel'], foreground=self.colors['fg'])
        style.configure('TCombobox', fieldbackground=self.colors['panel'], foreground=self.colors['fg'])
        style.configure('TFrame', background=self.colors['bg'])
        style.configure('TLabelframe', background=self.colors['bg'], foreground=self.colors['fg'])
        style.configure('TLabelframe.Label', background=self.colors['bg'], foreground=self.colors['fg'])

        # Кастомные стили
        style.configure('Accent.TButton', background=self.colors['accent'], foreground='white')
        style.configure('Success.TButton', background=self.colors['success'], foreground='white')
        style.configure('Danger.TButton', background=self.colors['danger'], foreground='white')

    def center_window(self):
        """Центрирование окна на экране"""
        self.root.update_idletasks()
        width = self.root.winfo_width()
        height = self.root.winfo_height()
        x = (self.root.winfo_screenwidth() // 2) - (width // 2)
        y = (self.root.winfo_screenheight() // 2) - (height // 2)
        self.root.geometry(f'{width}x{height}+{x}+{y}')

    def create_widgets(self):
        """Создание всех виджетов интерфейса"""
        # Главный контейнер
        main_container = ttk.Frame(self.root, padding="10")
        main_container.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(0, weight=1)
        main_container.columnconfigure(1, weight=1)
        main_container.rowconfigure(1, weight=1)

        # Заголовок и панель проектов (верх)
        self.create_header(main_container)

        # Основная область (центр)
        center_frame = ttk.Frame(main_container)
        center_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(10, 0))
        center_frame.columnconfigure(1, weight=1)
        center_frame.rowconfigure(0, weight=1)

        # Панель проектов (слева)
        self.create_projects_panel(center_frame)

        # Панель сканирования и результатов (справа)
        self.create_scan_panel(center_frame)

        # Статус бар (низ)
        self.create_status_bar(main_container)

    def create_header(self, parent):
        """Создание заголовка и панели проектов"""
        header_frame = ttk.Frame(parent)
        header_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))

        # Заголовок
        title_label = tk.Label(
            header_frame,
            text="🔍 Network Vulnerability Scanner v3.0",
            font=tkfont.Font(family="Segoe UI", size=24, weight="bold"),
            fg=self.colors['accent'],
            bg=self.colors['bg']
        )
        title_label.pack(side=tk.LEFT)

        # Панель управления проектами
        project_toolbar = ttk.Frame(header_frame)
        project_toolbar.pack(side=tk.RIGHT)

        # Выбор проекта
        ttk.Label(project_toolbar, text="Проект:").pack(side=tk.LEFT, padx=(0, 5))

        self.project_var = tk.StringVar()
        self.project_combo = ttk.Combobox(
            project_toolbar,
            textvariable=self.project_var,
            values=self.get_project_names(),
            state="readonly",
            width=25
        )
        self.project_combo.pack(side=tk.LEFT, padx=(0, 10))
        self.project_combo.bind('<<ComboboxSelected>>', self.on_project_selected)

        # Кнопки управления проектами
        ttk.Button(
            project_toolbar,
            text="📁 Новый проект",
            command=self.create_new_project,
            style='Accent.TButton'
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            project_toolbar,
            text="✏️ Редактировать",
            command=self.edit_current_project
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            project_toolbar,
            text="📊 История",
            command=self.show_project_history
        ).pack(side=tk.LEFT)

    def create_projects_panel(self, parent):
        """Создание панели проектов"""
        projects_frame = ttk.LabelFrame(parent, text="Проекты", padding="10", width=250)
        projects_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=(0, 10))
        projects_frame.rowconfigure(1, weight=1)

        # Панель поиска
        search_frame = ttk.Frame(projects_frame)
        search_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 10))

        self.search_var = tk.StringVar()
        search_entry = ttk.Entry(search_frame, textvariable=self.search_var, width=20)
        search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))
        search_entry.bind('<KeyRelease>', self.on_search_changed)

        ttk.Button(
            search_frame,
            text="🔍",
            command=self.search_projects,
            width=3
        ).pack(side=tk.LEFT)

        # Список проектов
        list_frame = ttk.Frame(projects_frame)
        list_frame.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

        columns = ('Название', 'Сканирований', 'Статус')
        self.projects_tree = ttk.Treeview(
            list_frame,
            columns=columns,
            show='tree headings',
            height=20
        )

        self.projects_tree.heading('#0', text='ID')
        self.projects_tree.column('#0', width=40)

        for col in columns:
            self.projects_tree.heading(col, text=col)
            self.projects_tree.column(col, width=100)

        # Полоса прокрутки
        scrollbar = ttk.Scrollbar(list_frame, orient=tk.VERTICAL, command=self.projects_tree.yview)
        self.projects_tree.configure(yscrollcommand=scrollbar.set)

        self.projects_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Привязка событий
        self.projects_tree.bind('<<TreeviewSelect>>', self.on_project_tree_select)

        # Кнопки управления списком
        button_frame = ttk.Frame(projects_frame)
        button_frame.grid(row=2, column=0, sticky=(tk.W, tk.E), pady=(10, 0))

        ttk.Button(
            button_frame,
            text="Обновить список",
            command=self.load_projects_list
        ).pack(side=tk.LEFT, fill=tk.X, expand=True)

        # Загружаем список проектов
        self.load_projects_list()

    def create_scan_panel(self, parent):
        """Создание панели сканирования и результатов"""
        # Notebook для вкладок
        notebook = ttk.Notebook(parent)
        notebook.grid(row=0, column=1, sticky=(tk.W, tk.E, tk.N, tk.S))

        # Вкладка сканирования
        scan_tab = ttk.Frame(notebook)
        notebook.add(scan_tab, text="📡 Сканирование")
        scan_tab.columnconfigure(0, weight=1)
        scan_tab.rowconfigure(1, weight=1)

        # Вкладка результатов
        results_tab = ttk.Frame(notebook)
        notebook.add(results_tab, text="📊 Результаты")
        results_tab.columnconfigure(0, weight=1)
        results_tab.rowconfigure(0, weight=1)

        # Вкладка статистики
        stats_tab = ttk.Frame(notebook)
        notebook.add(stats_tab, text="📈 Статистика")
        stats_tab.columnconfigure(0, weight=1)
        stats_tab.rowconfigure(0, weight=1)

        # Создаем содержимое вкладок
        self.create_scan_tab(scan_tab)
        self.create_results_tab(results_tab)

        # НЕ вызываем create_stats_tab здесь, будем создавать контент динамически
        # Вместо этого создаем пустой контейнер
        stats_container = ttk.Frame(stats_tab)
        stats_container.pack(fill=tk.BOTH, expand=True)

        # Сохраняем ссылку на контейнер статистики
        self.stats_container = stats_container

        # Создаем начальное содержимое
        self.create_initial_stats_content(stats_container)

        return notebook

    def create_initial_stats_content(self, parent):
        """Создание начального содержимого вкладки статистики"""
        # Очищаем контейнер
        for widget in parent.winfo_children():
            widget.destroy()

        # Приветственное сообщение
        welcome_label = tk.Label(
            parent,
            text="📊 СИСТЕМА СТАТИСТИКИ\n\n"
                 "Для просмотра статистики:\n"
                 "1. Выберите проект из списка слева\n"
                 "2. Или создайте новый проект\n"
                 "3. Выполните сканирование хостов\n\n"
                 "Статистика будет отображаться автоматически",
            font=('Arial', 12),
            fg=self.colors['text'],
            bg=self.colors['bg'],
            justify=tk.CENTER
        )
        welcome_label.pack(pady=100)

    def create_scan_tab(self, parent):
        """Создание вкладки сканирования"""
        # Параметры сканирования
        params_frame = ttk.LabelFrame(parent, text="Параметры сканирования", padding="15")
        params_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), padx=5, pady=5)

        ttk.Label(params_frame, text="Цель сканирования:").grid(row=0, column=0, sticky=tk.W, pady=(0, 5))

        self.target_var = tk.StringVar(value="127.0.0.1")
        target_frame = ttk.Frame(params_frame)
        target_frame.grid(row=1, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))

        target_entry = ttk.Entry(target_frame, textvariable=self.target_var, width=40)
        target_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))

        # Быстрые цели
        quick_targets_frame = ttk.Frame(params_frame)
        quick_targets_frame.grid(row=2, column=0, columnspan=2, sticky=tk.W, pady=(0, 15))

        quick_targets = [
            ("localhost", "127.0.0.1"),
            ("Локальная сеть", "192.168.1.1-10"),
            ("Диапазон", "192.168.1.1-100"),
            ("Подсеть", "192.168.1.0/24")
        ]

        for i, (label, target) in enumerate(quick_targets):
            btn = ttk.Button(
                quick_targets_frame,
                text=label,
                command=lambda t=target: self.target_var.set(t),
                width=15
            )
            btn.grid(row=i // 2, column=i % 2, padx=2, pady=2)

        # Дополнительные параметры
        ttk.Label(params_frame, text="Диапазон портов:").grid(row=3, column=0, sticky=tk.W, pady=(0, 5))
        self.ports_var = tk.StringVar(value="1-1024")
        ttk.Entry(params_frame, textvariable=self.ports_var, width=20).grid(row=3, column=1, sticky=tk.W, pady=(0, 5))

        ttk.Label(params_frame, text="Таймаут (сек):").grid(row=4, column=0, sticky=tk.W, pady=(0, 5))
        self.timeout_var = tk.DoubleVar(value=2.0)
        ttk.Spinbox(
            params_frame,
            from_=0.5,
            to=10.0,
            increment=0.5,
            textvariable=self.timeout_var,
            width=10
        ).grid(row=4, column=1, sticky=tk.W, pady=(0, 5))

        ttk.Label(params_frame, text="Потоки:").grid(row=5, column=0, sticky=tk.W, pady=(0, 5))
        self.threads_var = tk.IntVar(value=50)
        ttk.Spinbox(
            params_frame,
            from_=1,
            to=200,
            increment=10,
            textvariable=self.threads_var,
            width=10
        ).grid(row=5, column=1, sticky=tk.W, pady=(0, 10))

        # Имя сканирования (только при наличии проекта)
        ttk.Label(params_frame, text="Название сканирования:").grid(row=6, column=0, sticky=tk.W, pady=(0, 5))
        self.scan_name_var = tk.StringVar()
        scan_name_entry = ttk.Entry(params_frame, textvariable=self.scan_name_var, width=30)
        scan_name_entry.grid(row=6, column=1, sticky=tk.W, pady=(0, 10))

        # Кнопки сканирования
        button_frame = ttk.Frame(params_frame)
        button_frame.grid(row=7, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))

        self.scan_button = ttk.Button(
            button_frame,
            text="▶ Начать сканирование",
            command=self.start_scan,
            style='Accent.TButton'
        )
        self.scan_button.pack(side=tk.LEFT, padx=(0, 10))

        self.stop_button = ttk.Button(
            button_frame,
            text="⏹ Остановить",
            command=self.stop_scan,
            state=tk.DISABLED
        )
        self.stop_button.pack(side=tk.LEFT)

        # Лог сканирования
        log_frame = ttk.LabelFrame(parent, text="Лог сканирования", padding="10")
        log_frame.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), padx=5, pady=5)
        log_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)

        self.log_text = scrolledtext.ScrolledText(
            log_frame,
            wrap=tk.WORD,
            font=('Consolas', 10),
            bg=self.colors['panel'],
            fg=self.colors['text'],
            insertbackground=self.colors['text']
        )
        self.log_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

        button_frame = ttk.Frame(params_frame)
        button_frame.grid(row=7, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))

        self.scan_button = ttk.Button(
            button_frame,
            text="▶ Начать сканирование",
            command=self.start_scan,
            style='Accent.TButton'
        )
        self.scan_button.pack(side=tk.LEFT, padx=(0, 10))

        self.stop_button = ttk.Button(
            button_frame,
            text="⏹ Остановить",
            command=self.stop_scan,
            state=tk.DISABLED
        )
        self.stop_button.pack(side=tk.LEFT, padx=(0, 10))

        # Кнопка сохранения результатов
        self.save_button = ttk.Button(
            button_frame,
            text="💾 Сохранить",
            command=self.save_results_manual,
            state=tk.DISABLED  # Изначально выключена
        )
        self.save_button.pack(side=tk.LEFT)

    def create_results_tab(self, parent):
        """Создание вкладки результатов"""
        # Notebook внутри вкладки результатов
        results_notebook = ttk.Notebook(parent)
        results_notebook.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))

        # Вкладка: Обнаруженные хосты
        hosts_tab = ttk.Frame(results_notebook)
        results_notebook.add(hosts_tab, text="Хосты")
        hosts_tab.columnconfigure(0, weight=1)
        hosts_tab.rowconfigure(0, weight=1)

        columns = ('IP', 'ОС', 'Статус', 'Время ответа', 'Порты', 'Уязвимости')
        self.hosts_tree = ttk.Treeview(hosts_tab, columns=columns, show='headings', height=20)

        column_widths = {'IP': 120, 'ОС': 150, 'Статус': 100, 'Время ответа': 100, 'Порты': 80, 'Уязвимости': 100}
        for col in columns:
            self.hosts_tree.heading(col, text=col)
            self.hosts_tree.column(col, width=column_widths.get(col, 100))

        scrollbar = ttk.Scrollbar(hosts_tab, orient=tk.VERTICAL, command=self.hosts_tree.yview)
        self.hosts_tree.configure(yscrollcommand=scrollbar.set)

        self.hosts_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))

        # Вкладка: Уязвимости
        vulns_tab = ttk.Frame(results_notebook)
        results_notebook.add(vulns_tab, text="Уязвимости")
        vulns_tab.columnconfigure(0, weight=1)
        vulns_tab.rowconfigure(0, weight=1)

        vuln_columns = ('CVE', 'Уровень', 'Хост:Порт', 'ОС', 'Служба', 'Описание')
        self.vulns_tree = ttk.Treeview(vulns_tab, columns=vuln_columns, show='headings', height=20)

        vuln_column_widths = {'CVE': 120, 'Уровень': 100, 'Хост:Порт': 120, 'ОС': 100, 'Служба': 100, 'Описание': 200}
        for col in vuln_columns:
            self.vulns_tree.heading(col, text=col)
            self.vulns_tree.column(col, width=vuln_column_widths.get(col, 120))

        vuln_scrollbar = ttk.Scrollbar(vulns_tab, orient=tk.VERTICAL, command=self.vulns_tree.yview)
        self.vulns_tree.configure(yscrollcommand=vuln_scrollbar.set)

        self.vulns_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        vuln_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))

        # Панель инструментов
        tools_frame = ttk.Frame(parent)
        tools_frame.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=(10, 0))

        ttk.Button(
            tools_frame,
            text="💾 Сохранить отчет (TXT)",
            command=lambda: self.save_report('txt')
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            tools_frame,
            text="💾 Сохранить отчет (JSON)",
            command=lambda: self.save_report('json')
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            tools_frame,
            text="💾 Сохранить отчет (HTML)",
            command=lambda: self.save_report('html')
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            tools_frame,
            text="🗑 Очистить результаты",
            command=self.clear_results
        ).pack(side=tk.LEFT)

        # Прогресс бар
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(
            parent,
            variable=self.progress_var,
            maximum=100,
            mode='indeterminate'
        )
        self.progress_bar.grid(row=2, column=0, sticky=(tk.W, tk.E), pady=(10, 0))

    def create_stats_tab(self, parent):
        """Создание вкладки статистики"""
        # Пока просто заглушка
        stats_frame = ttk.Frame(parent, padding="20")
        stats_frame.pack(fill=tk.BOTH, expand=True)

        if self.current_project:
            stats = self.project_manager.get_project_statistics(self.current_project.id)
            stats_text = f"""
            📊 Статистика проекта: {self.current_project.name}

            Всего сканирований: {stats['total_scans']}
            Уникальных хостов: {stats['unique_hosts']}
            Всего уязвимостей: {stats['total_vulnerabilities']}
            Критических уязвимостей: {stats['critical_vulnerabilities']}

            Распределение ОС:
            """

            for os_type, count in stats['os_distribution'].items():
                stats_text += f"  • {os_type}: {count}\n"

            if stats['top_vulnerable_hosts']:
                stats_text += "\nСамые уязвимые хосты:\n"
                for host_info in stats['top_vulnerable_hosts'][:5]:
                    stats_text += f"  • {host_info['host']}: {host_info['vulnerabilities']} уязвимостей\n"

            stats_label = tk.Label(
                stats_frame,
                text=stats_text,
                font=('Arial', 11),
                justify=tk.LEFT,
                bg=self.colors['bg'],
                fg=self.colors['fg']
            )
            stats_label.pack(anchor=tk.W)
        else:
            ttk.Label(
                stats_frame,
                text="Выберите проект для просмотра статистики",
                font=('Arial', 12)
            ).pack(pady=50)

    def create_status_bar(self, parent):
        """Создание статус бара"""
        self.status_var = tk.StringVar(value="Готов к работе")

        status_frame = ttk.Frame(parent)
        status_frame.grid(row=2, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(10, 0))

        # Текущий проект
        self.project_status_var = tk.StringVar(value="Проект: не выбран")
        ttk.Label(
            status_frame,
            textvariable=self.project_status_var,
            relief=tk.SUNKEN,
            anchor=tk.W
        ).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 5))

        # Общий статус
        ttk.Label(
            status_frame,
            textvariable=self.status_var,
            relief=tk.SUNKEN,
            anchor=tk.W,
            width=50
        ).pack(side=tk.LEFT)

    # Методы управления проектами

    def get_project_names(self):
        """Получение списка имен проектов"""
        projects = self.project_manager.get_all_projects()
        return [p.name for p in projects]

    def load_projects_list(self):
        """Загрузка списка проектов в дерево"""
        # Очищаем дерево
        for item in self.projects_tree.get_children():
            self.projects_tree.delete(item)

        # Загружаем проекты
        projects = self.project_manager.get_all_projects()

        for project in projects:
            status_text = {
                'active': '🟢 Активен',
                'archived': '⚪ Архив',
                'completed': '✅ Завершен'
            }.get(project.status.value, project.status.value)

            self.projects_tree.insert('', 'end',
                                      text=str(project.id),
                                      values=(project.name, project.scan_count, status_text)
                                      )

    def on_project_tree_select(self, event):
        """Обработка выбора проекта в дереве"""
        selection = self.projects_tree.selection()
        if not selection:
            return

        item = self.projects_tree.item(selection[0])
        project_id = int(item['text'])

        self.load_project(project_id)

    def on_project_selected(self, event):
        """Обработка выбора проекта в комбобоксе"""
        project_name = self.project_var.get()
        if not project_name:
            return

        project = self.project_manager.get_project_by_name(project_name)
        if project:
            self.load_project(project.id)

            # Обновляем вкладку статистики
            if hasattr(self, 'stats_container'):
                self.update_stats_display()

    def load_project(self, project_id):
        """Загрузка проекта"""
        project = self.project_manager.get_project(project_id)
        if not project:
            return

        self.current_project = project

        # Обновляем интерфейс
        self.project_var.set(project.name)
        self.project_status_var.set(f"Проект: {project.name} | Сканирований: {project.scan_count}")

        # Обновляем статус
        self.update_status(f"Загружен проект: {project.name}")

        # Обновляем поле имени сканирования
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        self.scan_name_var.set(f"scan_{timestamp}")

        # Обновляем вкладку статистики
        self.update_stats_display()

    def load_last_project(self):
        """Загрузка последнего активного проекта"""
        try:
            projects = self.project_manager.get_recent_projects(limit=1)
            if projects:
                self.load_project(projects[0].id)
        except:
            pass

    def create_new_project(self):
        """Создание нового проекта"""
        dialog = ProjectDialog(self.root, self.project_manager)
        self.root.wait_window(dialog)

        if dialog.result and dialog.result != "deleted":
            self.load_project(dialog.result.id)
            self.load_projects_list()

    def update_stats_display(self):
        """Отображение статистики проекта"""
        if not hasattr(self, 'stats_container'):
            return

        # Очищаем контейнер
        for widget in self.stats_container.winfo_children():
            widget.destroy()

        if not self.current_project:
            # Показываем сообщение о выборе проекта
            self._show_no_project_message()
            return

        try:
            # Создаем прокручиваемую область
            main_frame = ttk.Frame(self.stats_container)
            main_frame.pack(fill=tk.BOTH, expand=True)

            canvas = tk.Canvas(main_frame, bg=self.colors['bg'], highlightthickness=0)
            scrollbar = ttk.Scrollbar(main_frame, orient="vertical", command=canvas.yview)
            scrollable_frame = ttk.Frame(canvas)

            scrollable_frame.bind(
                "<Configure>",
                lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
            )

            canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
            canvas.configure(yscrollcommand=scrollbar.set)

            canvas.pack(side="left", fill="both", expand=True)
            scrollbar.pack(side="right", fill="y")

            # Заголовок
            header_label = tk.Label(
                scrollable_frame,
                text=f"📊 СТАТИСТИКА ПРОЕКТА: {self.current_project.name}",
                font=('Arial', 18, 'bold'),
                fg=self.colors['accent'],
                bg=self.colors['bg']
            )
            header_label.pack(pady=(10, 20))

            # Основная статистика
            self._display_basic_stats(scrollable_frame)

            # Последнее сканирование (если есть)
            if self.current_scan:
                self._display_last_scan_info(scrollable_frame)

            # Рекомендации
            self._display_recommendations(scrollable_frame)

        except Exception as e:
            print(f"[ERROR] Error displaying statistics: {e}")
            self._show_error_message(str(e))

    def _display_basic_stats(self, parent):
        """Отображение базовой статистики"""
        stats_frame = ttk.LabelFrame(parent, text="📋 ОСНОВНЫЕ ПОКАЗАТЕЛИ", padding="15")
        stats_frame.pack(fill=tk.X, padx=10, pady=5)

        stats_grid = ttk.Frame(stats_frame)
        stats_grid.pack(fill=tk.X, padx=10, pady=10)

        # Собираем данные
        project = self.current_project

        basic_stats = [
            ("ID проекта:", str(project.id)),
            ("Всего сканирований:", str(project.scan_count)),
            ("Обнаружено хостов:", str(getattr(project, 'host_count', 0))),
            ("Всего уязвимостей:", str(getattr(project, 'vulnerability_count', 0))),
            ("Критических:", str(getattr(project, 'critical_count', 0))),
            ("Высоких:", str(getattr(project, 'high_count', 0))),
            ("Средних:", str(getattr(project, 'medium_count', 0))),
            ("Низких:", str(getattr(project, 'low_count', 0))),
            ("Статус проекта:", str(getattr(project, 'status', 'active'))),
            ("Последнее сканирование:", str(getattr(project, 'last_scan', 'Никогда'))),
            ("Создан:", str(getattr(project, 'created_at', 'Неизвестно'))),
        ]

        for i, (label, value) in enumerate(basic_stats):
            row = i % 6
            col = i // 6 * 2

            # Метка
            tk.Label(
                stats_grid,
                text=label,
                font=('Arial', 10, 'bold'),
                fg=self.colors['text'],
                bg=self.colors['bg']
            ).grid(row=row, column=col, sticky=tk.W, padx=(0, 10), pady=5)

            # Значение
            value_color = self.colors['fg']
            if 'Критических' in label and int(value) > 0:
                value_color = self.colors['danger']
            elif 'Высоких' in label and int(value) > 0:
                value_color = self.colors['warning']

            tk.Label(
                stats_grid,
                text=value,
                font=('Arial', 10),
                fg=value_color,
                bg=self.colors['bg']
            ).grid(row=row, column=col + 1, sticky=tk.W, pady=5)

    def _display_last_scan_info(self, parent):
        """Отображение информации о последнем сканировании"""
        if not self.current_scan:
            return

        scan_frame = ttk.LabelFrame(parent, text="📡 ПОСЛЕДНЕЕ СКАНИРОВАНИЕ", padding="15")
        scan_frame.pack(fill=tk.X, padx=10, pady=10)

        scan_info = [
            ("Цель:", self.current_scan.get('target', 'Неизвестно')),
            ("Время начала:", self.current_scan.get('start_time', 'Неизвестно')),
            ("Длительность:", f"{self.current_scan.get('duration', 0):.1f} сек"),
            ("Обнаружено хостов:", str(len(self.current_scan.get('hosts', [])))),
            ("Активных хостов:", str(len([h for h in self.current_scan.get('hosts', []) if h.get('alive', False)]))),
            ("Открытых портов:", str(sum(len(h.get('open_ports', [])) for h in self.current_scan.get('hosts', [])))),
            ("Найдено уязвимостей:",
             str(sum(len(h.get('vulnerabilities', [])) for h in self.current_scan.get('hosts', [])))),
        ]

        for label, value in scan_info:
            info_label = tk.Label(
                scan_frame,
                text=f"{label} {value}",
                font=('Arial', 10),
                fg=self.colors['text'],
                bg=self.colors['bg'],
                justify=tk.LEFT
            )
            info_label.pack(anchor=tk.W, pady=2)

    def _display_recommendations(self, parent):
        """Отображение рекомендаций"""
        rec_frame = ttk.LabelFrame(parent, text="💡 РЕКОМЕНДАЦИИ", padding="15")
        rec_frame.pack(fill=tk.X, padx=10, pady=10)

        project = self.current_project
        recommendations = []

        critical_count = getattr(project, 'critical_count', 0)
        high_count = getattr(project, 'high_count', 0)
        total_vulns = getattr(project, 'vulnerability_count', 0)

        if critical_count > 0:
            recommendations.append(f"🔴 СРОЧНО исправьте {critical_count} критических уязвимостей!")

        if high_count > 0:
            recommendations.append(f"🟠 Приоритетно исправьте {high_count} высокоуровневых уязвимостей")

        if total_vulns > 0:
            recommendations.append("🛡️ Регулярно обновляйте ПО и патчи безопасности")
            recommendations.append("🔒 Настройте межсетевые экраны и ограничьте доступ")
            recommendations.append("📊 Продолжайте регулярное сканирование сети")
        else:
            recommendations.append("✅ Отличная работа! Уязвимостей не обнаружено")
            recommendations.append("🛡️ Продолжайте регулярные проверки безопасности")

        recommendations.append("📚 Обучите персонал основам кибербезопасности")

        for i, rec in enumerate(recommendations, 1):
            color = self.colors['fg']
            if '🔴' in rec:
                color = self.colors['danger']
            elif '🟠' in rec:
                color = self.colors['warning']
            elif '✅' in rec:
                color = '#44cc44'

            rec_label = tk.Label(
                rec_frame,
                text=f"{i}. {rec}",
                font=('Arial', 10),
                fg=color,
                bg=self.colors['bg'],
                justify=tk.LEFT
            )
            rec_label.pack(anchor=tk.W, pady=2)

    def _show_no_project_message(self):
        """Показать сообщение об отсутствии проекта"""
        message = tk.Label(
            self.stats_container,
            text="📁 Выберите проект для просмотра статистики\n\n"
                 "1. Выберите существующий проект из списка слева\n"
                 "2. Или создайте новый проект\n"
                 "3. Выполните сканирование хостов\n\n"
                 "Статистика будет отображаться здесь автоматически",
            font=('Arial', 12),
            fg=self.colors['text'],
            bg=self.colors['bg'],
            justify=tk.CENTER
        )
        message.pack(pady=100)

    def _show_error_message(self, error_text):
        """Показать сообщение об ошибке"""
        error_label = tk.Label(
            self.stats_container,
            text=f"❌ Ошибка загрузки статистики:\n{error_text[:100]}",
            font=('Arial', 12),
            fg=self.colors['danger'],
            bg=self.colors['bg'],
            justify=tk.CENTER
        )
        error_label.pack(pady=100)

    def display_project_stats_in_container(self, container, stats):
        """Отображение статистики в указанном контейнере"""
        # Создаем прокручиваемую область
        main_frame = ttk.Frame(container)
        main_frame.pack(fill=tk.BOTH, expand=True)

        canvas = tk.Canvas(main_frame, bg=self.colors['bg'], highlightthickness=0)
        scrollbar = ttk.Scrollbar(main_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas)

        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Отображаем статистику
        self.display_project_stats(scrollable_frame, stats)

    def edit_current_project(self):
        """Редактирование текущего проекта"""
        if not self.current_project:
            messagebox.showwarning("Внимание", "Сначала выберите проект")
            return

        dialog = ProjectDialog(self.root, self.project_manager, self.current_project)
        self.root.wait_window(dialog)

        if dialog.result == "deleted":
            # Проект удален
            self.current_project = None
            self.project_var.set('')
            self.project_status_var.set("Проект: не выбран")
            self.load_projects_list()
        elif dialog.result:
            # Проект обновлен
            self.load_project(dialog.result.id)
            self.load_projects_list()

    def show_project_history(self):
        """Показать историю сканирований проекта"""
        if not self.current_project:
            messagebox.showwarning("Внимание", "Сначала выберите проект")
            return

        try:
            print(f"[DEBUG] Opening history for project: {self.current_project.id}")
            print(f"[DEBUG] Parent type: {type(self)}")
            print(f"[DEBUG] Root type: {type(self.root)}")

            # Используем self.root как родителя, а не self.dialog
            dialog = ScanHistoryDialog(self.root, self.project_manager, self.current_project.id)

            # Устанавливаем родителя как self (ScannerGUI)
            dialog.parent = self

            # Ждем закрытия диалога
            self.root.wait_window(dialog.dialog)

        except Exception as e:
            print(f"[ERROR] Error opening history: {e}")
            import traceback
            print(f"[ERROR] Traceback: {traceback.format_exc()}")
            messagebox.showerror("Ошибка", f"Не удалось открыть историю сканирований:\n{str(e)}")

    def search_projects(self):
        """Поиск проектов"""
        query = self.search_var.get().strip()
        if not query:
            self.load_projects_list()
            return

        projects = self.project_manager.search_projects(query)

        # Очищаем дерево
        for item in self.projects_tree.get_children():
            self.projects_tree.delete(item)

        # Добавляем найденные проекты
        for project in projects:
            status_text = {
                'active': '🟢 Активен',
                'archived': '⚪ Архив',
                'completed': '✅ Завершен'
            }.get(project.status.value, project.status.value)

            self.projects_tree.insert('', 'end',
                                      text=str(project.id),
                                      values=(project.name, project.scan_count, status_text)
                                      )

    def on_search_changed(self, event):
        """Обработка изменения поискового запроса"""
        if self.search_var.get().strip() == "":
            self.load_projects_list()

    # Методы сканирования

    def start_scan(self):
        """Запуск сканирования"""
        # Проверяем, выбран ли проект
        if not self.current_project:
            if not messagebox.askyesno(
                    "Внимание",
                    "Проект не выбран. Создать новый проект для сохранения результатов?"
            ):
                return

            # Создаем новый проект
            project_name = simpledialog.askstring(
                "Новый проект",
                "Введите название для нового проекта:",
                parent=self.root
            )

            if not project_name:
                return

            try:
                project = self.project_manager.create_project(project_name)
                self.load_project(project.id)
                self.load_projects_list()
            except Exception as e:
                messagebox.showerror("Ошибка", str(e))
                return

        # Проверяем параметры сканирования
        target = self.target_var.get().strip()
        if not target:
            messagebox.showwarning("Предупреждение", "Введите цель для сканирования")
            return

        if ('/24' in target or '/16' in target or target == 'local') and \
                not messagebox.askyesno("Подтверждение",
                                        "Вы собираетесь сканировать большую сеть.\n"
                                        "Это может занять много время.\n"
                                        "Продолжить?"):
            return

        # Получаем имя сканирования
        scan_name = self.scan_name_var.get().strip()
        if not scan_name:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            scan_name = f"scan_{target}_{timestamp}"

        self.clear_results()

        self.scan_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self.progress_bar.start()

        self.update_status(f"Сканирование {target}...")
        self.log_message(f"Начало сканирования: {target}\n")
        self.log_message(f"Проект: {self.current_project.name}\n")
        self.log_message(f"Имя сканирования: {scan_name}\n")
        self.log_message(f"Время начала: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        self.log_message(f"Параметры: порты {self.ports_var.get()}, потоки: {self.threads_var.get()}\n")
        self.log_message("-" * 50 + "\n")

        # Запускаем сканирование в отдельном потоке
        scan_thread = threading.Thread(
            target=self.run_scan,
            args=(target, scan_name),
            daemon=True
        )
        scan_thread.start()

    def run_scan(self, target, scan_name):
        """Запуск сканирования в фоновом потоке"""
        try:
            self.scanner.max_threads = self.threads_var.get()

            # Выполняем сканирование
            self.current_scan = self.scanner.scan_target(
                target,
                callback=self.log_message
            )

            # Сохраняем результат
            if self.current_scan:
                # Добавляем целевую информацию в результаты сканирования
                self.current_scan['target'] = target
                self.current_scan['start_time'] = datetime.datetime.now().isoformat()

                # Автоматически сохраняем результаты
                save_success = self.save_scan(scan_name)

                if save_success:
                    self.log_message(f"\n✅ Результаты успешно сохранены\n")
                else:
                    self.log_message(f"\n⚠️  Результаты не были сохранены\n")

            # Обрабатываем результаты
            self.root.after(0, self.process_results)

        except Exception as e:
            self.log_message(f"\n❌ Ошибка при сканировании: {str(e)}\n")
            import traceback
            self.log_message(f"Подробности: {traceback.format_exc()}\n")

        finally:
            self.root.after(0, self.scan_complete)

    def save_results_manual(self):
        """Ручное сохранение результатов"""
        if not self.current_scan:
            messagebox.showinfo("Информация", "Нет результатов для сохранения")
            return

        # Запрашиваем имя сканирования
        scan_name = simpledialog.askstring(
            "Сохранение результатов",
            "Введите название для этого сканирования:",
            initialvalue=f"scan_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}",
            parent=self.root
        )

        if scan_name:
            success = self.save_scan(scan_name)
            if success:
                messagebox.showinfo("Успех", "Результаты успешно сохранены")

    def process_results(self):
        """Обработка и отображение результатов сканирования"""
        if not self.current_scan:
            print(f"[DEBUG] No current scan to process")
            return

        print(f"[DEBUG] Processing scan results")
        print(f"[DEBUG] Scan summary: {self.current_scan.get('summary', {})}")

        # Очищаем таблицы
        for item in self.hosts_tree.get_children():
            self.hosts_tree.delete(item)
        for item in self.vulns_tree.get_children():
            self.vulns_tree.delete(item)

        # Обрабатываем хосты
        hosts = self.current_scan.get('hosts', [])
        print(f"[DEBUG] Processing {len(hosts)} hosts")

        total_vulnerabilities = 0

        for host in hosts:
            try:
                if host.get('alive', False):
                    ip = host.get('ip', 'Unknown')

                    # Информация об ОС
                    os_info = host.get('os_info', {})
                    if isinstance(os_info, dict):
                        os_type = os_info.get('os_type', 'Не определено')
                        if os_type == 'Неизвестно':
                            os_type = os_info.get('detected_by', 'Не определено')
                    else:
                        os_type = str(os_info)[:50]

                    # Статус
                    status = "✅ Активен"
                    response_time = f"{host.get('response_time', 0):.1f} мс" if host.get('response_time') else "N/A"

                    # Порты
                    open_ports = host.get('open_ports', [])
                    ports_count = len(open_ports)

                    # Уязвимости
                    vulnerabilities = host.get('vulnerabilities', [])
                    vuln_count = len(vulnerabilities)
                    total_vulnerabilities += vuln_count

                    # Добавляем хост в таблицу
                    self.hosts_tree.insert(
                        '', 'end',
                        values=(
                            ip,
                            os_type[:30],  # Обрезаем длинные названия ОС
                            status,
                            response_time,
                            ports_count,
                            vuln_count
                        )
                    )

                    # Добавляем уязвимости
                    for vuln in vulnerabilities:
                        severity = vuln.get('severity', 'СРЕДНИЙ')

                        # Определяем теги для раскраски
                        tags = ()
                        if 'КРИТИЧЕСКИЙ' in severity:
                            tags = ('critical',)
                        elif 'ВЫСОКИЙ' in severity:
                            tags = ('high',)
                        elif 'СРЕДНИЙ' in severity:
                            tags = ('medium',)
                        else:
                            tags = ('low',)

                        port = vuln.get('port', '?')
                        service = vuln.get('service', 'Unknown')
                        description = vuln.get('description', '')

                        # Обрезаем длинные описания
                        if len(description) > 80:
                            description = description[:77] + "..."

                        self.vulns_tree.insert(
                            '', 'end',
                            values=(
                                vuln.get('cve_id', 'Без CVE'),
                                severity,
                                f"{ip}:{port}",
                                os_type[:20],
                                service[:20],
                                description
                            ),
                            tags=tags
                        )

            except Exception as e:
                print(f"[ERROR] Error processing host: {e}")
                continue

        # Настраиваем цвета для строк с уязвимостями
        self.vulns_tree.tag_configure('critical', background='#ffcccc')
        self.vulns_tree.tag_configure('high', background='#ffe6cc')
        self.vulns_tree.tag_configure('medium', background='#e8f4fc')
        self.vulns_tree.tag_configure('low', background='#d4edda')

        print(f"[DEBUG] Processed {len(hosts)} hosts, found {total_vulnerabilities} vulnerabilities")

        # Обновляем вкладку статистики
        if hasattr(self, 'update_stats_display'):
            self.update_stats_display()

    def update_stats_tab(self):
        """Обновление вкладки статистики"""
        if not self.current_scan:
            return

        # Ищем Notebook (вкладки) в основном окне
        try:
            # Получаем главный контейнер
            main_container = self.root.winfo_children()[0]

            # Ищем Notebook среди дочерних элементов
            notebook = None
            for child in main_container.winfo_children():
                if isinstance(child, ttk.Notebook):
                    notebook = child
                    break

            if notebook is None:
                # Пробуем другой способ найти notebook
                for widget in self.root.winfo_children():
                    if isinstance(widget, ttk.Notebook):
                        notebook = widget
                        break
                    # Ищем рекурсивно
                    for child in widget.winfo_children():
                        if isinstance(child, ttk.Notebook):
                            notebook = child
                            break
                    if notebook:
                        break

            if notebook:
                # Находим вкладку статистики
                for i in range(notebook.index("end")):
                    tab_text = notebook.tab(i, "text")
                    if tab_text == "📈 Статистика":
                        # Очищаем вкладку
                        tab_frame = notebook.nametowidget(notebook.winfo_children()[i])
                        for widget in tab_frame.winfo_children():
                            widget.destroy()

                        # Создаем новый контент
                        self.create_stats_content(tab_frame)
                        break

        except Exception as e:
            print(f"Ошибка обновления вкладки статистики: {e}")
            # Можно просто игнорировать эту ошибку, так как статистика
            # все равно доступна через отдельное окно
            pass

    def ensure_stats_tab_exists(self):
        """Убедиться, что вкладка статистики существует и имеет правильное содержимое"""
        try:
            # Находим notebook
            main_container = self.root.winfo_children()[0]
            notebook = None

            for widget in main_container.winfo_children():
                if isinstance(widget, ttk.Notebook):
                    notebook = widget
                    break

            if notebook:
                # Находим вкладку статистики
                stats_tab_index = -1
                for i in range(notebook.index("end")):
                    if notebook.tab(i, "text") == "📈 Статистика":
                        stats_tab_index = i
                        break

                if stats_tab_index >= 0:
                    # Получаем фрейм вкладки
                    tab_frame = notebook.nametowidget(notebook.winfo_children()[stats_tab_index])

                    # Очищаем содержимое
                    for widget in tab_frame.winfo_children():
                        widget.destroy()

                    # Создаем новое содержимое
                    self.create_stats_tab_content(tab_frame)

        except Exception as e:
            print(f"Ошибка создания вкладки статистики: {e}")

    def create_stats_tab_content(self, parent):
        """Создание содержимого вкладки статистики"""
        # Очищаем родительский контейнер
        for widget in parent.winfo_children():
            widget.destroy()

        # Основной фрейм с прокруткой
        main_frame = ttk.Frame(parent)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Canvas для прокрутки
        canvas = tk.Canvas(main_frame, bg=self.colors['bg'], highlightthickness=0)
        scrollbar = ttk.Scrollbar(main_frame, orient="vertical", command=canvas.yview)
        scrollable_frame = ttk.Frame(canvas, style='TFrame')

        scrollable_frame.bind(
            "<Configure>",
            lambda e: canvas.configure(scrollregion=canvas.bbox("all"))
        )

        canvas.create_window((0, 0), window=scrollable_frame, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)

        canvas.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Проверяем, есть ли проект
        if not self.current_project:
            no_project_label = tk.Label(
                scrollable_frame,
                text="📁 Выберите проект для просмотра статистики\n\n"
                     "1. Выберите существующий проект из списка\n"
                     "2. Или создайте новый проект",
                font=('Arial', 12),
                fg=self.colors['text'],
                bg=self.colors['bg'],
                justify=tk.CENTER
            )
            no_project_label.pack(pady=100)
            return

        # Получаем статистику проекта
        if hasattr(self, 'stats_manager'):
            stats = self.stats_manager.get_project_statistics(self.current_project.id)

            if not stats:
                no_stats_label = tk.Label(
                    scrollable_frame,
                    text=f"📊 Для проекта '{self.current_project.name}' нет данных статистики\n\n"
                         "Выполните сканирование, чтобы увидеть статистику",
                    font=('Arial', 12),
                    fg=self.colors['text'],
                    bg=self.colors['bg'],
                    justify=tk.CENTER
                )
                no_stats_label.pack(pady=100)
                return

            # Отображаем статистику
            self.display_project_stats(scrollable_frame, stats)
        else:
            no_stats_manager_label = tk.Label(
                scrollable_frame,
                text="Статистика недоступна\n\nМодуль статистики не загружен",
                font=('Arial', 12),
                fg=self.colors['text'],
                bg=self.colors['bg'],
                justify=tk.CENTER
            )
            no_stats_manager_label.pack(pady=100)

    def display_project_stats(self, parent, stats):
        """Отображение статистики проекта"""
        # Заголовок
        header_label = tk.Label(
            parent,
            text=f"📊 СТАТИСТИКА ПРОЕКТА: {stats.project_name}",
            font=('Arial', 18, 'bold'),
            fg=self.colors['accent'],
            bg=self.colors['bg']
        )
        header_label.pack(pady=(10, 20))

        # Общая статистика
        general_frame = ttk.LabelFrame(parent, text="📋 ОБЩАЯ СТАТИСТИКА", padding="15")
        general_frame.pack(fill=tk.X, padx=10, pady=5)

        general_grid = ttk.Frame(general_frame)
        general_grid.pack(fill=tk.X, padx=10, pady=10)

        # Данные для отображения
        general_data = [
            ("Всего сканирований:", f"{stats.total_scans}"),
            ("Уникальных хостов:", f"{stats.total_hosts}"),
            ("Всего уязвимостей:", f"{stats.total_vulnerabilities}"),
            ("Последнее сканирование:", stats.last_scan_date),
        ]

        for i, (label, value) in enumerate(general_data):
            row = i % 2
            col = i // 2 * 2

            # Метка
            tk.Label(
                general_grid,
                text=label,
                font=('Arial', 11, 'bold'),
                fg=self.colors['text'],
                bg=self.colors['bg']
            ).grid(row=row, column=col, sticky=tk.W, padx=(0, 10), pady=5)

            # Значение
            tk.Label(
                general_grid,
                text=value,
                font=('Arial', 11),
                fg=self.colors['fg'],
                bg=self.colors['bg']
            ).grid(row=row, column=col + 1, sticky=tk.W, pady=5)

        # Статистика уязвимостей
        vuln_frame = ttk.LabelFrame(parent, text="⚠️ УЯЗВИМОСТИ ПО УРОВНЮ РИСКА", padding="15")
        vuln_frame.pack(fill=tk.X, padx=10, pady=10)

        # Сетка для уязвимостей
        vuln_grid = ttk.Frame(vuln_frame)
        vuln_grid.pack(fill=tk.X, padx=10, pady=10)

        # Определяем цвета для разных уровней
        severity_data = [
            ("🔴 КРИТИЧЕСКИЕ:", stats.critical_count, '#ff4444'),
            ("🟠 ВЫСОКИЕ:", stats.high_count, '#ff8800'),
            ("🟡 СРЕДНИЕ:", stats.medium_count, '#ffcc00'),
            ("🟢 НИЗКИЕ:", stats.low_count, '#44cc44'),
        ]

        for i, (label, count, color) in enumerate(severity_data):
            # Метка
            tk.Label(
                vuln_grid,
                text=label,
                font=('Arial', 11, 'bold'),
                fg=color,
                bg=self.colors['bg']
            ).grid(row=i, column=0, sticky=tk.W, padx=(0, 10), pady=5)

            # Значение
            tk.Label(
                vuln_grid,
                text=str(count),
                font=('Arial', 12, 'bold'),
                fg=color,
                bg=self.colors['bg']
            ).grid(row=i, column=1, sticky=tk.W, padx=(0, 20), pady=5)

        # Частые порты
        if stats.common_ports:
            ports_frame = ttk.LabelFrame(parent, text="🔌 ЧАСТО ВСТРЕЧАЮЩИЕСЯ ПОРТЫ", padding="15")
            ports_frame.pack(fill=tk.X, padx=10, pady=10)

            ports_text = ", ".join([f"Port {port}" for port in stats.common_ports])
            tk.Label(
                ports_frame,
                text=ports_text,
                font=('Arial', 11),
                fg=self.colors['fg'],
                bg=self.colors['bg'],
                wraplength=800
            ).pack(anchor=tk.W, padx=10, pady=5)

        # Обнаруженные ОС
        if stats.common_os:
            os_frame = ttk.LabelFrame(parent, text="💻 ОБНАРУЖЕННЫЕ ОПЕРАЦИОННЫЕ СИСТЕМЫ", padding="15")
            os_frame.pack(fill=tk.X, padx=10, pady=10)

            os_text = ", ".join(stats.common_os)
            tk.Label(
                os_frame,
                text=os_text,
                font=('Arial', 11),
                fg=self.colors['fg'],
                bg=self.colors['bg'],
                wraplength=800
            ).pack(anchor=tk.W, padx=10, pady=5)

        # Самые уязвимые хосты
        if stats.top_vulnerable_hosts:
            hosts_frame = ttk.LabelFrame(parent, text="🎯 САМЫЕ УЯЗВИМЫЕ ХОСТЫ", padding="15")
            hosts_frame.pack(fill=tk.X, padx=10, pady=10)

            for i, host_info in enumerate(stats.top_vulnerable_hosts[:10], 1):
                vuln_count = host_info['vulnerabilities']
                if vuln_count > 10:
                    color = '#ff4444'
                elif vuln_count > 5:
                    color = '#ff8800'
                elif vuln_count > 0:
                    color = '#ffcc00'
                else:
                    color = '#44cc44'

                host_text = f"{i}. {host_info['host']} - {vuln_count} уязвимостей"
                tk.Label(
                    hosts_frame,
                    text=host_text,
                    font=('Arial', 10),
                    fg=color,
                    bg=self.colors['bg'],
                    justify=tk.LEFT
                ).pack(anchor=tk.W, padx=10, pady=2)

        # Рекомендации
        rec_frame = ttk.LabelFrame(parent, text="💡 РЕКОМЕНДАЦИИ ПО БЕЗОПАСНОСТИ", padding="15")
        rec_frame.pack(fill=tk.X, padx=10, pady=10)

        recommendations = []

        if stats.critical_count > 0:
            recommendations.append(f"🔴 СРОЧНО исправьте {stats.critical_count} критических уязвимостей!")

        if stats.high_count > 0:
            recommendations.append(f"🟠 Приоритетно исправьте {stats.high_count} высокоуровневых уязвимостей")

        if stats.total_vulnerabilities > 0:
            recommendations.append("🛡️ Регулярно обновляйте ПО и патчи безопасности")
            recommendations.append("🔒 Настройте межсетевые экраны и ограничьте доступ")
            recommendations.append("📊 Продолжайте регулярное сканирование сети")

        if not recommendations:
            recommendations.append("✅ Отличная работа! Уязвимостей не обнаружено")
            recommendations.append("🛡️ Продолжайте регулярные проверки безопасности")

        recommendations.append("📚 Обучите персонал основам кибербезопасности")

        for i, rec in enumerate(recommendations, 1):
            tk.Label(
                rec_frame,
                text=f"{i}. {rec}",
                font=('Arial', 10),
                fg=self.colors['fg'] if '✅' not in rec else '#44cc44',
                bg=self.colors['bg'],
                justify=tk.LEFT
            ).pack(anchor=tk.W, padx=10, pady=2)

    def create_stats_content(self, parent):
        """Создание содержимого вкладки статистики"""
        if not self.current_scan:
            return

        summary = self.current_scan.get('summary', {})

        # Основная статистика
        stats_frame = ttk.Frame(parent, padding="20")
        stats_frame.pack(fill=tk.BOTH, expand=True)

        # Заголовок
        tk.Label(
            stats_frame,
            text="📊 СТАТИСТИКА СКАНИРОВАНИЯ",
            font=('Arial', 16, 'bold'),
            fg=self.colors['accent'],
            bg=self.colors['bg']
        ).pack(pady=(0, 20))

        # Сетка для статистики
        grid_frame = ttk.Frame(stats_frame)
        grid_frame.pack(fill=tk.X, pady=(0, 20))

        stats_data = [
            ("Всего хостов:", f"{summary.get('total_hosts', 0)}"),
            ("Активных хостов:", f"{summary.get('alive_hosts', 0)}"),
            ("Открытых портов:", f"{summary.get('open_ports', 0)}"),
            ("Найдено уязвимостей:", f"{summary.get('vulnerabilities', 0)}"),
            ("Критических:", f"{summary.get('critical_vulns', 0)}"),
            ("Высоких:", f"{summary.get('high_vulns', 0)}"),
            ("Средних:", f"{summary.get('medium_vulns', 0)}"),
            ("Низких:", f"{summary.get('low_vulns', 0)}"),
        ]

        for i, (label, value) in enumerate(stats_data):
            row = i % 4
            col = i // 4 * 2

            # Метка
            tk.Label(
                grid_frame,
                text=label,
                font=('Arial', 10, 'bold'),
                fg=self.colors['text'],
                bg=self.colors['bg']
            ).grid(row=row, column=col, sticky=tk.W, padx=(0, 10), pady=5)

            # Значение
            value_color = self.colors['success']
            if 'Критических' in label and int(value) > 0:
                value_color = self.colors['danger']
            elif 'Высоких' in label and int(value) > 0:
                value_color = self.colors['warning']

            tk.Label(
                grid_frame,
                text=value,
                font=('Arial', 10, 'bold'),
                fg=value_color,
                bg=self.colors['bg']
            ).grid(row=row, column=col + 1, sticky=tk.W, pady=5)

        # Обнаруженные ОС
        os_detected = summary.get('os_detected', {})
        if os_detected:
            os_frame = ttk.LabelFrame(stats_frame, text="Обнаруженные операционные системы", padding="15")
            os_frame.pack(fill=tk.X, pady=(0, 20))

            os_text = ""
            for os_type, count in os_detected.items():
                percentage = (count / summary.get('alive_hosts', 1)) * 100
                os_text += f"  • {os_type}: {count} хостов ({percentage:.1f}%)\n"

            tk.Label(
                os_frame,
                text=os_text,
                font=('Arial', 10),
                fg=self.colors['text'],
                bg=self.colors['bg'],
                justify=tk.LEFT
            ).pack(anchor=tk.W)

        # Распределение портов
        port_distribution = self.calculate_port_distribution()
        if port_distribution:
            port_frame = ttk.LabelFrame(stats_frame, text="Наиболее частые порты", padding="15")
            port_frame.pack(fill=tk.X, pady=(0, 20))

            port_text = ""
            for i, (port, count) in enumerate(port_distribution[:10], 1):
                port_text += f"  {i:2}. Порт {port}: {count} хостов\n"

            tk.Label(
                port_frame,
                text=port_text,
                font=('Arial', 10),
                fg=self.colors['text'],
                bg=self.colors['bg'],
                justify=tk.LEFT
            ).pack(anchor=tk.W)

        # Рекомендации
        if summary.get('critical_vulns', 0) > 0:
            rec_frame = ttk.LabelFrame(stats_frame, text="⚠️ РЕКОМЕНДАЦИИ ПО БЕЗОПАСНОСТИ", padding="15")
            rec_frame.pack(fill=tk.X)

            recommendations = [
                f"1. СРОЧНО исправьте {summary.get('critical_vulns', 0)} критических уязвимостей",
                "2. Ограничьте доступ к уязвимым службам",
                "3. Обновите ПО на всех хостах",
                "4. Настройте межсетевые экраны",
                "5. Регулярно проводите сканирование"
            ]

            for rec in recommendations:
                tk.Label(
                    rec_frame,
                    text=rec,
                    font=('Arial', 10),
                    fg=self.colors['danger'] if 'СРОЧНО' in rec else self.colors['warning'],
                    bg=self.colors['bg'],
                    justify=tk.LEFT
                ).pack(anchor=tk.W, pady=2)

    def calculate_port_distribution(self):
        """Расчет распределения портов"""
        if not self.current_scan:
            return []

        port_count = {}

        for host in self.current_scan.get('hosts', []):
            for port in host.get('open_ports', []):
                port_count[port] = port_count.get(port, 0) + 1

        # Сортируем по частоте
        sorted_ports = sorted(port_count.items(), key=lambda x: x[1], reverse=True)
        return sorted_ports

    def scan_complete(self):
        """Завершение сканирования"""
        self.progress_bar.stop()
        self.scan_button.config(state=tk.NORMAL)
        self.stop_button.config(state=tk.DISABLED)

        # Активируем кнопку сохранения если есть результаты
        if self.current_scan:
            self.save_button.config(state=tk.NORMAL)
            duration = self.current_scan.get('duration', 0)
            self.update_status(f"Сканирование завершено за {duration:.1f} секунд")

            # Обновляем вкладку статистики
            if hasattr(self, 'stats_container'):
                self.root.after(100, self.update_stats_display)  # Обновляем с небольшой задержкой
        else:
            self.save_button.config(state=tk.DISABLED)
            self.update_status("Сканирование отменено")

    def clear_results(self):
        """Очистка результатов"""
        self.log_text.delete(1.0, tk.END)

        for item in self.hosts_tree.get_children():
            self.hosts_tree.delete(item)

        for item in self.vulns_tree.get_children():
            self.vulns_tree.delete(item)

        self.current_scan = None
        self.save_button.config(state=tk.DISABLED)  # Выключаем кнопку сохранения
        self.update_status("Готов к сканированию")

    def stop_scan(self):
        """Остановка сканирования"""
        self.scanner.stop_scan()
        self.log_message("\nСканирование остановлено пользователем\n")
        self.update_status("Сканирование остановлено")

    def clear_results(self):
        """Очистка результатов"""
        self.log_text.delete(1.0, tk.END)

        for item in self.hosts_tree.get_children():
            self.hosts_tree.delete(item)

        for item in self.vulns_tree.get_children():
            self.vulns_tree.delete(item)

        self.current_scan = None
        self.update_status("Готов к сканированию")

    def log_message(self, message):
        """Добавление сообщения в лог"""
        self.root.after(0, lambda: self._add_log_message(message))

    def _add_log_message(self, message):
        """Добавление сообщения в лог (вызывается из главного потока)"""
        self.log_text.insert(tk.END, message)
        self.log_text.see(tk.END)
        self.root.update_idletasks()

    def update_status(self, message):
        """Обновление статуса"""
        self.status_var.set(message)
        self.root.update_idletasks()

    def load_scan_from_history(self, scan_data):
        """Загрузка сканирования из истории с полными результатами"""
        print(f"[DEBUG] load_scan_from_history called")
        print(f"[DEBUG] Scan data type: {type(scan_data)}")
        print(f"[DEBUG] Scan data keys: {scan_data.keys() if isinstance(scan_data, dict) else 'Not a dict'}")

        if not scan_data:
            messagebox.showerror("Ошибка", "Нет данных для загрузки")
            return

        try:
            # Проверяем и нормализуем структуру данных
            normalized_data = self.normalize_scan_data(scan_data)

            # Устанавливаем текущее сканирование
            self.current_scan = normalized_data

            # Обновляем интерфейс
            self.clear_results()
            self.process_results()

            # Показываем вкладку результатов
            notebook = self.find_notebook()
            if notebook:
                notebook.select(1)  # Переключаемся на вкладку результатов

            # Обновляем лог
            self.log_message(f"\n" + "=" * 50 + "\n")
            self.log_message(f"✅ ЗАГРУЖЕНО СКАНИРОВАНИЕ ИЗ ИСТОРИИ\n")
            self.log_message(f"Имя: {normalized_data.get('name', 'Неизвестно')}\n")
            self.log_message(f"Цель: {normalized_data.get('target', 'Неизвестно')}\n")
            self.log_message(
                f"Время: {normalized_data.get('scan_time', normalized_data.get('start_time', 'Неизвестно'))}\n")
            self.log_message(f"Длительность: {normalized_data.get('duration', 0):.1f} сек\n")

            # Информация о результатах
            if 'summary' in normalized_data:
                summary = normalized_data['summary']
                self.log_message(f"Результаты:\n")
                self.log_message(f"  • Хостов: {summary.get('total_hosts', 0)}\n")
                self.log_message(f"  • Активных: {summary.get('alive_hosts', 0)}\n")
                self.log_message(f"  • Уязвимостей: {summary.get('vulnerabilities', 0)}\n")
                self.log_message(f"  • Критических: {summary.get('critical_vulns', 0)}\n")

            self.log_message(f"\n" + "=" * 50 + "\n")

            # Обновляем поле имени сканирования
            if 'name' in normalized_data:
                self.scan_name_var.set(normalized_data['name'])

            # Обновляем вкладку статистики
            if hasattr(self, 'update_stats_display'):
                self.update_stats_display()

        except Exception as e:
            print(f"[ERROR] Error in load_scan_from_history: {e}")
            import traceback
            traceback.print_exc()
            messagebox.showerror("Ошибка", f"Ошибка загрузки сканирования:\n{str(e)}")

    def normalize_scan_data(self, scan_data):
        """Нормализация структуры данных сканирования"""
        normalized = {}

        # Копируем все данные
        if isinstance(scan_data, dict):
            normalized.update(scan_data)

        # Гарантируем наличие обязательных полей
        if 'hosts' not in normalized:
            normalized['hosts'] = []

        if 'summary' not in normalized:
            normalized['summary'] = {
                'total_hosts': len(normalized.get('hosts', [])),
                'alive_hosts': len([h for h in normalized.get('hosts', []) if h.get('alive', False)]),
                'open_ports': sum(len(h.get('open_ports', [])) for h in normalized.get('hosts', [])),
                'vulnerabilities': sum(len(h.get('vulnerabilities', [])) for h in normalized.get('hosts', [])),
                'critical_vulns': 0,
                'high_vulns': 0,
                'medium_vulns': 0,
                'low_vulns': 0
            }

        # Подсчет уязвимостей по уровням
        critical = 0
        high = 0
        medium = 0
        low = 0

        for host in normalized.get('hosts', []):
            for vuln in host.get('vulnerabilities', []):
                severity = vuln.get('severity', '').upper()
                if 'КРИТИЧЕСКИЙ' in severity:
                    critical += 1
                elif 'ВЫСОКИЙ' in severity:
                    high += 1
                elif 'СРЕДНИЙ' in severity:
                    medium += 1
                elif 'НИЗКИЙ' in severity:
                    low += 1

        normalized['summary']['critical_vulns'] = critical
        normalized['summary']['high_vulns'] = high
        normalized['summary']['medium_vulns'] = medium
        normalized['summary']['low_vulns'] = low

        return normalized

    def load_scan_from_file(self, file_path):
        """Загрузка полных данных сканирования из файла"""
        try:
            print(f"[DEBUG] Loading scan from file: {file_path}")

            if not os.path.exists(file_path):
                print(f"[ERROR] File not found: {file_path}")
                return None

            with open(file_path, 'r', encoding='utf-8') as f:
                import json
                data = json.load(f)

            print(f"[DEBUG] Successfully loaded scan data from file")
            print(f"[DEBUG] Data keys: {data.keys()}")

            # Проверяем структуру данных
            if 'hosts' in data:
                print(f"[DEBUG] Found {len(data['hosts'])} hosts in file")
            else:
                print(f"[DEBUG] No hosts found in file")

            return data

        except Exception as e:
            print(f"[ERROR] Error loading scan from file {file_path}: {e}")
            import traceback
            print(f"[ERROR] Traceback: {traceback.format_exc()}")
            return None

    def find_notebook(self):
        """Поиск notebook в интерфейсе"""
        try:
            # Ищем notebook рекурсивно
            def find_in_widgets(widget):
                if isinstance(widget, ttk.Notebook):
                    return widget
                for child in widget.winfo_children():
                    result = find_in_widgets(child)
                    if result:
                        return result
                return None

            return find_in_widgets(self.root)
        except:
            return None

    def save_report(self, format_type):
        """Сохранение отчета"""
        if not self.current_scan:
            messagebox.showinfo("Информация", "Нет данных для сохранения")
            return

        # Определяем папку для сохранения
        if self.current_project:
            default_dir = Path("projects") / str(self.current_project.id) / "reports"
            default_dir.mkdir(parents=True, exist_ok=True)
            default_path = default_dir / f"report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"
        else:
            default_path = f"report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}"

        if format_type == 'txt':
            filetypes = [("Text files", "*.txt"), ("All files", "*.*")]
            default_ext = ".txt"
            default_path = str(default_path) + ".txt"
        elif format_type == 'json':
            filetypes = [("JSON files", "*.json"), ("All files", "*.*")]
            default_ext = ".json"
            default_path = str(default_path) + ".json"
        elif format_type == 'html':
            filetypes = [("HTML files", "*.html"), ("All files", "*.*")]
            default_ext = ".html"
            default_path = str(default_path) + ".html"
        else:
            return

        filename = filedialog.asksaveasfilename(
            defaultextension=default_ext,
            filetypes=filetypes,
            initialfile=os.path.basename(default_path)
        )

        if not filename:
            return

        try:
            if format_type == 'txt':
                self.save_txt_report(filename)
            elif format_type == 'json':
                self.save_json_report(filename)
            elif format_type == 'html':
                self.save_html_report(filename)

            messagebox.showinfo("Успех", f"Отчет сохранен в:\n{filename}")

            if messagebox.askyesno("Открыть файл", "Открыть сохраненный отчет?"):
                webbrowser.open(f"file://{os.path.abspath(filename)}")

        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось сохранить отчет:\n{str(e)}")

    def save_txt_report(self, filename):
        """Сохранение отчета в TXT формате"""
        report = ReportGenerator.generate_text_report(self.current_scan)
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(report)

    def save_json_report(self, filename):
        """Сохранение отчета в JSON формате"""
        report_data = {
            'report_version': '3.0',
            'generated_at': datetime.datetime.now().isoformat(),
            'project': self.current_project.to_dict() if self.current_project else None,
            'scan_data': self.current_scan
        }

        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(report_data, f, indent=2, ensure_ascii=False, default=str)

    def save_html_report(self, filename):
        """Сохранение отчета в HTML формате"""
        html = ReportGenerator.generate_html_report(self.current_scan)
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html)

    def run(self):
        """Запуск GUI"""
        self.root.mainloop()

    def save_scan(self, scan_name: str) -> bool:
        """Сохранение результатов сканирования в текущий проект"""
        if not self.current_scan:
            self.log_message("❌ Нет данных сканирования для сохранения\n")
            return False

        if not self.current_project:
            # Спрашиваем, создать ли новый проект
            response = messagebox.askyesno(
                "Сохранить результаты",
                "Текущий проект не выбран. Создать новый проект для сохранения результатов?"
            )

            if not response:
                self.log_message("❌ Результаты не сохранены: проект не выбран\n")
                return False

            # Создаем новый проект
            project_name = simpledialog.askstring(
                "Новый проект",
                "Введите название для нового проекта:",
                parent=self.root
            )

            if not project_name or not project_name.strip():
                self.log_message("❌ Результаты не сохранены: название проекта не указано\n")
                return False

            try:
                # Пробуем создать через ProjectManager если он есть
                if hasattr(self, 'project_manager'):
                    project = self.project_manager.create_project(project_name.strip())
                    self.current_project = project
                    self.log_message(f"✅ Создан новый проект через ProjectManager: {project.name}\n")
                else:
                    # Создаем через StatsManager
                    project_id = self.stats_manager.create_project(project_name.strip())

                    if project_id == -1:
                        self.log_message("❌ Ошибка создания проекта\n")
                        return False

                    # Получаем созданный проект
                    project_data = self.stats_manager.get_project(project_id)
                    if not project_data:
                        self.log_message("❌ Не удалось загрузить созданный проект\n")
                        return False

                    # Создаем объект проекта
                    self.current_project = type('Project', (), project_data)()
                    self.log_message(f"✅ Создан новый проект: {project_data['name']}\n")

                # Обновляем интерфейс
                self.load_projects_list()
                self.project_var.set(self.current_project.name)
                self.project_status_var.set(
                    f"Проект: {self.current_project.name} | Сканирований: {getattr(self.current_project, 'scan_count', 0)}"
                )

            except Exception as e:
                self.log_message(f"❌ Ошибка при создании проекта: {str(e)}\n")
                return False

        # Проверяем имя сканирования
        if not scan_name or not scan_name.strip():
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            target = self.current_scan.get('target', self.target_var.get().strip() or 'unknown')
            scan_name = f"scan_{target}_{timestamp}"
        else:
            scan_name = scan_name.strip()

        # Цель сканирования
        target = self.current_scan.get('target', self.target_var.get().strip())
        if not target:
            target = "unknown"

        try:
            success = False

            # Сохраняем через ProjectManager если он есть
            if hasattr(self, 'project_manager'):
                try:
                    scan_result = self.project_manager.add_scan_result(
                        self.current_project.id,
                        self.current_scan,
                        scan_name
                    )
                    success = True
                    self.log_message(f"✅ Результаты сохранены через ProjectManager\n")
                except Exception as e:
                    self.log_message(f"⚠️  Ошибка сохранения через ProjectManager: {str(e)}\n")
                    success = False

            # Сохраняем в StatsManager для статистики
            if hasattr(self, 'stats_manager'):
                stats_success = self.stats_manager.save_scan(
                    project_id=self.current_project.id,
                    name=scan_name,
                    target=target,
                    scan_data=self.current_scan
                )

                if stats_success:
                    success = True
                    self.log_message(f"✅ Результаты сохранены в статистике\n")
                else:
                    self.log_message(f"⚠️  Ошибка сохранения в статистике\n")

            if success:
                # Обновляем счетчик сканирований
                self.current_project.scan_count = getattr(self.current_project, 'scan_count', 0) + 1

                # Обновляем статус
                self.project_status_var.set(
                    f"Проект: {self.current_project.name} | Сканирований: {self.current_project.scan_count}"
                )

                self.log_message(f"   Имя сканирования: {scan_name}\n")
                self.log_message(f"   Цель: {target}\n")

                # Обновляем список проектов
                self.load_projects_list()

                # Обновляем вкладку статистики
                self.update_stats_tab()

                return True
            else:
                self.log_message("❌ Не удалось сохранить результаты\n")
                return False

        except Exception as e:
            self.log_message(f"❌ Ошибка при сохранении результатов: {str(e)}\n")
            import traceback
            self.log_message(f"Подробности: {traceback.format_exc()}\n")
            return False

    def create_header(self, parent):
        """Создание заголовка и панели проектов"""
        header_frame = ttk.Frame(parent)
        header_frame.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 10))

        # Заголовок
        title_label = tk.Label(
            header_frame,
            text="🔍 Network Vulnerability Scanner v3.0",
            font=tkfont.Font(family="Segoe UI", size=24, weight="bold"),
            fg=self.colors['accent'],
            bg=self.colors['bg']
        )
        title_label.pack(side=tk.LEFT)

        # Панель управления проектами - сохраняем как атрибут
        self.project_toolbar = ttk.Frame(header_frame)
        self.project_toolbar.pack(side=tk.RIGHT)

        # Выбор проекта
        ttk.Label(self.project_toolbar, text="Проект:").pack(side=tk.LEFT, padx=(0, 5))

        self.project_var = tk.StringVar()
        self.project_combo = ttk.Combobox(
            self.project_toolbar,
            textvariable=self.project_var,
            values=self.get_project_names(),
            state="readonly",
            width=25
        )
        self.project_combo.pack(side=tk.LEFT, padx=(0, 10))
        self.project_combo.bind('<<ComboboxSelected>>', self.on_project_selected)

        # Кнопки управления проектами
        ttk.Button(
            self.project_toolbar,
            text="📁 Новый проект",
            command=self.create_new_project,
            style='Accent.TButton'
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            self.project_toolbar,
            text="✏️ Редактировать",
            command=self.edit_current_project
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            self.project_toolbar,
            text="📊 История",
            command=self.show_project_history
        ).pack(side=tk.LEFT, padx=(0, 5))

        # Кнопка исправления уязвимостей
        ttk.Button(
            self.project_toolbar,
            text="🔧 Исправить уязвимости",
            command=self.open_vulnerability_fixer
        ).pack(side=tk.LEFT)

        ttk.Button(
            self.project_toolbar,
            text="🛡️ Исправить Samba",
            command=self.open_samba_fixer
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            self.project_toolbar,
            text="🔄 Обновить статистику",
            command=self.update_stats_display,
            style='Accent.TButton'
        ).pack(side=tk.LEFT, padx=(0, 5))

        ttk.Button(
            self.project_toolbar,
            text="📂 Загрузить сканирование",
            command=self.load_scan_dialog,
            style='Accent.TButton'
        ).pack(side=tk.LEFT, padx=(0, 5))

    def open_samba_fixer(self):
        """Открытие окна исправления уязвимостей Samba"""
        try:
            from samba_fixer_gui import SambaFixerGUI
            fixer_gui = SambaFixerGUI(self.root)
        except ImportError as e:
            messagebox.showerror(
                "Ошибка",
                f"Не удалось загрузить модуль исправления Samba:\n{str(e)}\n\n"
                "Создайте файл samba_fixer_gui.py"
            )
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось открыть модуль исправления: {e}")

    def load_scan_dialog(self):
        """Диалог загрузки сканирования из файла"""
        if not self.current_project:
            messagebox.showwarning("Внимание", "Сначала выберите проект")
            return

        # Диалог выбора файла
        file_path = filedialog.askopenfilename(
            title="Выберите файл сканирования",
            filetypes=[
                ("JSON файлы", "*.json"),
                ("Все файлы", "*.*")
            ],
            initialdir="projects"
        )

        if not file_path:
            return

        try:
            # Загружаем данные из файла
            with open(file_path, 'r', encoding='utf-8') as f:
                import json
                scan_data = json.load(f)

            # Добавляем метаинформацию
            scan_data['name'] = f"Загружено: {os.path.basename(file_path)}"
            scan_data['file_path'] = file_path

            # Загружаем в интерфейс
            self.load_scan_from_history(scan_data)

            # Сохраняем в историю проекта
            if hasattr(self, 'project_manager') and self.current_project:
                try:
                    scan_name = f"loaded_{os.path.basename(file_path).replace('.json', '')}"
                    self.project_manager.add_scan_result(
                        self.current_project.id,
                        scan_data,
                        scan_name
                    )
                    self.log_message(f"✅ Сканирование добавлено в историю проекта\n")
                except Exception as e:
                    self.log_message(f"⚠️  Не удалось добавить в историю: {str(e)}\n")

        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось загрузить файл:\n{str(e)}")

    def scan_for_scan_files(self, project_id):
        """Поиск файлов сканирования в папке проекта"""
        project_folder = os.path.join("projects", str(project_id))
        scan_files = []

        if not os.path.exists(project_folder):
            return scan_files

        # Ищем JSON файлы
        for root, dirs, files in os.walk(project_folder):
            for file in files:
                if file.endswith('.json'):
                    full_path = os.path.join(root, file)
                    scan_files.append(full_path)

        return scan_files

    def load_scan_from_file_path(self, file_path):
        """Загрузка сканирования по пути к файлу"""
        try:
            print(f"[DEBUG] Loading scan from: {file_path}")

            with open(file_path, 'r', encoding='utf-8') as f:
                import json
                data = json.load(f)

            # Проверяем структуру
            if not isinstance(data, dict):
                print(f"[ERROR] Invalid scan data format in {file_path}")
                return None

            # Добавляем информацию о файле
            data['file_path'] = file_path
            data['name'] = data.get('name', os.path.basename(file_path).replace('.json', ''))

            print(f"[DEBUG] Successfully loaded scan data")
            return data

        except Exception as e:
            print(f"[ERROR] Error loading {file_path}: {e}")
            return None

    def open_vulnerability_fixer(self):
        """Открытие окна исправления уязвимостей"""
        try:
            # Используем новую версию
            from vulnerability_fixer_real import RealVulnerabilityFixerGUI
            fixer_gui = RealVulnerabilityFixerGUI(self.root)

        except ImportError as e:
            # Если новая версия не найдена, пробуем старую
            try:
                from vulnerability_fixer import VulnerabilityFixerGUI
                fixer_gui = VulnerabilityFixerGUI(self.root)
            except ImportError:
                messagebox.showerror(
                    "Ошибка",
                    "Не найден модуль для исправления уязвимостей.\n\n"
                    "Создайте файл vulnerability_fixer_real.py или vulnerability_fixer.py"
                )
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось открыть модуль исправления: {e}")


def main():
    """Главная функция"""
    try:
        app = ScannerGUI()
        app.run()
    except Exception as e:
        print(f"Ошибка запуска GUI: {e}")
        import traceback
        traceback.print_exc()


if __name__ == "__main__":
    main()