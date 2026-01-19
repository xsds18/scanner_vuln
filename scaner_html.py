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


class ScanHistoryDialog(tk.Toplevel):
    """Диалог истории сканирований проекта"""

    def __init__(self, parent, project_manager, project_id):
        super().__init__(parent)

        self.project_manager = project_manager
        self.project_id = project_id
        self.project = project_manager.get_project(project_id)

        self.title(f"История сканирований: {self.project.name}")
        self.geometry("800x600")

        # Центрирование окна
        self.update_idletasks()
        x = parent.winfo_x() + (parent.winfo_width() // 2) - (800 // 2)
        y = parent.winfo_y() + (parent.winfo_height() // 2) - (600 // 2)
        self.geometry(f"800x600+{x}+{y}")

        self.create_widgets()
        self.load_scans()

        # Блокируем родительское окно
        self.transient(parent)
        self.grab_set()

    def create_widgets(self):
        """Создание виджетов диалога"""
        main_frame = ttk.Frame(self, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Заголовок
        title_frame = ttk.Frame(main_frame)
        title_frame.pack(fill=tk.X, pady=(0, 10))

        title_label = tk.Label(
            title_frame,
            text=f"История сканирований: {self.project.name}",
            font=tkfont.Font(family="Segoe UI", size=14, weight="bold"),
            fg="#007acc",
            bg="#2b2b2b"
        )
        title_label.pack(side=tk.LEFT)

        # Статистика
        stats = self.project_manager.get_project_statistics(self.project_id)

        stats_frame = ttk.LabelFrame(main_frame, text="Статистика проекта", padding="10")
        stats_frame.pack(fill=tk.X, pady=(0, 10))

        stats_grid = ttk.Frame(stats_frame)
        stats_grid.pack(fill=tk.X)

        stats_data = [
            ("Всего сканирований:", str(stats['total_scans'])),
            ("Уникальных хостов:", str(stats['unique_hosts'])),
            ("Всего уязвимостей:", str(stats['total_vulnerabilities'])),
            ("Критических:", str(stats['critical_vulnerabilities'])),
            ("Первое сканирование:", stats['first_scan'] or "Нет данных"),
            ("Последнее сканирование:", stats['last_scan'] or "Нет данных"),
        ]

        for i, (label, value) in enumerate(stats_data):
            ttk.Label(stats_grid, text=label, font=('Arial', 9, 'bold')).grid(
                row=i, column=0, sticky=tk.W, padx=(0, 10), pady=2
            )
            ttk.Label(stats_grid, text=value).grid(
                row=i, column=1, sticky=tk.W, pady=2
            )

        # Таблица сканирований
        table_frame = ttk.LabelFrame(main_frame, text="Сканирования", padding="10")
        table_frame.pack(fill=tk.BOTH, expand=True)

        # Панель инструментов таблицы
        toolbar = ttk.Frame(table_frame)
        toolbar.pack(fill=tk.X, pady=(0, 10))

        ttk.Button(
            toolbar,
            text="Обновить",
            command=self.load_scans
        ).pack(side=tk.LEFT, padx=(0, 10))

        ttk.Button(
            toolbar,
            text="Загрузить выбранное",
            command=self.load_selected_scan
        ).pack(side=tk.LEFT, padx=(0, 10))

        ttk.Button(
            toolbar,
            text="Экспорт проекта",
            command=self.export_project
        ).pack(side=tk.LEFT)

        # Таблица
        columns = ('ID', 'Название', 'Цель', 'Время', 'Хостов', 'Уязвимости', 'Критические', 'Длительность')
        self.scans_tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show='headings',
            height=15
        )

        column_widths = {
            'ID': 50, 'Название': 150, 'Цель': 120, 'Время': 150,
            'Хостов': 80, 'Уязвимости': 100, 'Критические': 100, 'Длительность': 100
        }

        for col in columns:
            self.scans_tree.heading(col, text=col)
            self.scans_tree.column(col, width=column_widths.get(col, 100))

        # Полоса прокрутки
        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.scans_tree.yview)
        self.scans_tree.configure(yscrollcommand=scrollbar.set)

        self.scans_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Кнопки внизу
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X, pady=(10, 0))

        ttk.Button(
            button_frame,
            text="Закрыть",
            command=self.destroy
        ).pack(side=tk.RIGHT)

    def load_scans(self):
        """Загрузка списка сканирований"""
        # Очищаем таблицу
        for item in self.scans_tree.get_children():
            self.scans_tree.delete(item)

        # Загружаем сканирования
        scans = self.project_manager.get_project_scans(self.project_id)

        for scan in scans:
            duration = f"{scan.duration:.1f}s" if scan.duration else "N/A"
            scan_time = scan.scan_time[:19] if scan.scan_time else "N/A"

            self.scans_tree.insert('', 'end', values=(
                scan.id,
                scan.name,
                scan.target,
                scan_time,
                scan.host_count,
                scan.vulnerability_count,
                scan.critical_count,
                duration
            ))

    def load_selected_scan(self):
        """Загрузка выбранного сканирования"""
        selection = self.scans_tree.selection()
        if not selection:
            messagebox.showwarning("Внимание", "Выберите сканирование из списка")
            return

        item = self.scans_tree.item(selection[0])
        scan_id = item['values'][0]

        try:
            scan_data = self.project_manager.load_scan_data(scan_id)
            # Передаем данные в главное окно
            self.master.load_scan_from_history(scan_data)
            self.destroy()
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось загрузить сканирование: {str(e)}")

    def export_project(self):
        """Экспорт проекта"""
        try:
            export_file = self.project_manager.export_project(self.project_id)
            messagebox.showinfo(
                "Успех",
                f"Проект экспортирован в файл:\n{export_file}\n\n"
                "Открыть папку с экспортом?"
            )

            # Открываем папку с экспортом
            export_dir = os.path.dirname(export_file)
            webbrowser.open(f"file://{export_dir}")

        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось экспортировать проект: {str(e)}")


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

        # Создаем содержимое вкладок
        self.create_scan_tab(scan_tab)
        self.create_results_tab(results_tab)
        self.create_stats_tab(stats_tab)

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

        dialog = ScanHistoryDialog(self.root, self.project_manager, self.current_project.id)
        self.root.wait_window(dialog)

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

            # Сохраняем результат в проекте
            if self.current_scan and self.current_project:
                try:
                    scan_result = self.project_manager.add_scan_result(
                        self.current_project.id,
                        self.current_scan,
                        scan_name
                    )

                    self.log_message(f"\n✅ Результат сохранен в проекте '{self.current_project.name}'\n")
                    self.log_message(f"   ID сканирования: {scan_result.id}\n")

                except Exception as e:
                    self.log_message(f"\n⚠️  Ошибка при сохранении результатов: {str(e)}\n")

            # Обрабатываем результаты
            self.root.after(0, self.process_results)

        except Exception as e:
            self.log_message(f"\n❌ Ошибка при сканировании: {str(e)}\n")

        finally:
            self.root.after(0, self.scan_complete)

    def process_results(self):
        """Обработка результатов сканирования"""
        if not self.current_scan:
            return

        # Очищаем таблицы
        for item in self.hosts_tree.get_children():
            self.hosts_tree.delete(item)
        for item in self.vulns_tree.get_children():
            self.vulns_tree.delete(item)

        for host in self.current_scan['hosts']:
            if host['alive']:
                status = "✅ Активен"
                response_time = f"{host['response_time']:.1f} мс" if host['response_time'] else "N/A"
                ports = len(host['open_ports'])
                vulns = len(host['vulnerabilities'])

                # Получаем информацию об ОС (исправленная версия)
                os_info = host.get('os_info', {})
                if isinstance(os_info, dict):
                    os_type = os_info.get('os_type', 'Не определено')
                    if os_type == 'Неизвестно':
                        # Пробуем другие способы определения
                        os_type = os_info.get('detected_by', 'Не определено')
                else:
                    os_type = str(os_info)[:50]  # Если это не словарь

                self.hosts_tree.insert(
                    '', 'end',
                    values=(
                        host['ip'],
                        os_type,
                        status,
                        response_time,
                        ports,
                        vulns
                    )
                )

                for vuln in host['vulnerabilities']:
                    severity = vuln.get('severity', 'СРЕДНИЙ')
                    tags = ()
                    if severity == 'КРИТИЧЕСКИЙ':
                        tags = ('critical',)
                    elif severity == 'ВЫСОКИЙ':
                        tags = ('high',)
                    elif severity == 'СРЕДНИЙ':
                        tags = ('medium',)
                    else:
                        tags = ('low',)

                    port = vuln.get('port', '?')
                    service = vuln.get('service', 'Unknown')

                    self.vulns_tree.insert(
                        '', 'end',
                        values=(
                            vuln.get('cve_id', 'Без CVE'),
                            severity,
                            f"{host['ip']}:{port}",
                            os_type,
                            service,
                            vuln.get('description', '')[:50] + "..." if len(
                                vuln.get('description', '')) > 50 else vuln.get('description', '')
                        ),
                        tags=tags
                    )

        # Настраиваем цвета для строк с уязвимостями
        self.vulns_tree.tag_configure('critical', background='#ffcccc')
        self.vulns_tree.tag_configure('high', background='#ffe6cc')
        self.vulns_tree.tag_configure('medium', background='#e8f4fc')
        self.vulns_tree.tag_configure('low', background='#d4edda')

        # Обновляем статистику
        self.update_stats_tab()

    def update_stats_tab(self):
        """Обновление вкладки статистики"""
        if not self.current_scan:
            return

        # Очищаем вкладку статистики
        stats_tab = self.root.nametowidget(self.root.winfo_children()[0].winfo_children()[1])
        notebook = stats_tab.master  # Получаем родительский notebook

        # Находим вкладку статистики
        stats_tab_index = None
        for i in range(notebook.index("end")):
            if notebook.tab(i, "text") == "📈 Статистика":
                stats_tab_index = i
                break

        if stats_tab_index is not None:
            # Очищаем вкладку
            for widget in stats_tab.winfo_children():
                widget.destroy()

            # Создаем новый контент
            self.create_stats_content(stats_tab)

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

        if self.current_scan:
            duration = self.current_scan.get('duration', 0)
            self.update_status(f"Сканирование завершено за {duration:.1f} секунд")

            # Автоматически переключаем на вкладку результатов
            notebook = self.root.nametowidget(self.root.winfo_children()[0].winfo_children()[1])
            notebook.select(1)  # Переключаемся на вкладку результатов
        else:
            self.update_status("Сканирование отменено")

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
        """Загрузка сканирования из истории"""
        self.current_scan = scan_data
        self.clear_results()
        self.process_results()

        # Показываем вкладку результатов
        notebook = self.root.nametowidget(self.root.winfo_children()[0].winfo_children()[1])
        notebook.select(1)  # Переключаемся на вкладку результатов

        self.log_message(f"Загружено сканирование из истории\n")
        self.log_message(f"Цель: {scan_data.get('target', 'Неизвестно')}\n")
        self.log_message(f"Время: {scan_data.get('start_time', 'Неизвестно')}\n")
        self.log_message(f"Длительность: {scan_data.get('duration', 0):.1f} секунд\n")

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