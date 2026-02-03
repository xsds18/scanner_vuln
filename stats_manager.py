"""
stats_manager.py - Менеджер статистики для проектов
"""

import json
import os
import sqlite3
from typing import Dict, List, Any, Optional
from datetime import datetime
from dataclasses import dataclass
import hashlib
import uuid


@dataclass
class ProjectStats:
    """Статистика проекта"""
    project_name: str
    total_scans: int
    total_hosts: int
    total_vulnerabilities: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    last_scan_date: str
    common_ports: List[int]
    common_os: List[str]
    scan_timeline: List[Dict[str, Any]]
    top_vulnerable_hosts: List[Dict[str, Any]]


class StatsManager:
    """Менеджер статистики проектов"""

    def __init__(self, db_path: str = "scanner_projects.db"):
        self.db_path = db_path
        self._init_database()

    def _init_database(self):
        """Инициализация базы данных"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Таблица проектов
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                description TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                status TEXT DEFAULT 'active',
                scan_count INTEGER DEFAULT 0
            )
        ''')

        # Таблица сканирований
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER,
                name TEXT NOT NULL,
                target TEXT NOT NULL,
                scan_data TEXT NOT NULL,
                scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (project_id) REFERENCES projects (id)
            )
        ''')

        conn.commit()
        conn.close()

    def create_project(self, name: str, description: str = "") -> int:
        """Создание нового проекта"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute(
                "INSERT INTO projects (name, description) VALUES (?, ?)",
                (name, description)
            )
            conn.commit()

            cursor.execute("SELECT id FROM projects WHERE name = ?", (name,))
            result = cursor.fetchone()
            return result[0] if result else -1
        except Exception as e:
            print(f"Ошибка создания проекта: {e}")
            return -1
        finally:
            conn.close()

    def get_project(self, project_id: int) -> Optional[Dict[str, Any]]:
        """Получение проекта по ID"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, name, description, created_at, status, scan_count 
            FROM projects 
            WHERE id = ?
        """, (project_id,))

        row = cursor.fetchone()
        conn.close()

        if not row:
            return None

        return {
            'id': row[0],
            'name': row[1],
            'description': row[2],
            'created_at': row[3],
            'status': row[4],
            'scan_count': row[5]
        }

    def get_project_by_name(self, name: str) -> Optional[Dict[str, Any]]:
        """Получение проекта по имени"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, name, description, created_at, status, scan_count 
            FROM projects 
            WHERE name = ?
        """, (name,))

        row = cursor.fetchone()
        conn.close()

        if not row:
            return None

        return {
            'id': row[0],
            'name': row[1],
            'description': row[2],
            'created_at': row[3],
            'status': row[4],
            'scan_count': row[5]
        }

    def get_all_projects(self) -> List[Dict[str, Any]]:
        """Получение всех проектов"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, name, description, created_at, status, scan_count 
            FROM projects 
            ORDER BY created_at DESC
        """)

        projects = []
        for row in cursor.fetchall():
            projects.append({
                'id': row[0],
                'name': row[1],
                'description': row[2],
                'created_at': row[3],
                'status': row[4],
                'scan_count': row[5]
            })

        conn.close()
        return projects

    def update_project(self, project_id: int, name: str = None,
                       description: str = None, status: str = None) -> bool:
        """Обновление проекта"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        updates = []
        params = []

        if name is not None:
            updates.append("name = ?")
            params.append(name)
        if description is not None:
            updates.append("description = ?")
            params.append(description)
        if status is not None:
            updates.append("status = ?")
            params.append(status)

        if not updates:
            return False

        params.append(project_id)
        query = f"UPDATE projects SET {', '.join(updates)} WHERE id = ?"

        try:
            cursor.execute(query, params)
            conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка обновления проекта: {e}")
            return False
        finally:
            conn.close()

    def delete_project(self, project_id: int) -> bool:
        """Удаление проекта"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            cursor.execute("DELETE FROM scans WHERE project_id = ?", (project_id,))
            cursor.execute("DELETE FROM projects WHERE id = ?", (project_id,))
            conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка удаления проекта: {e}")
            return False
        finally:
            conn.close()

    def save_scan(self, project_id: int, name: str, target: str,
                  scan_data: Dict[str, Any]) -> bool:
        """Сохранение результатов сканирования"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            # Сохраняем сканирование
            cursor.execute(
                """INSERT INTO scans (project_id, name, target, scan_data) 
                   VALUES (?, ?, ?, ?)""",
                (project_id, name, target, json.dumps(scan_data, ensure_ascii=False))
            )

            # Обновляем счетчик сканирований в проекте
            cursor.execute(
                "UPDATE projects SET scan_count = scan_count + 1 WHERE id = ?",
                (project_id,)
            )

            conn.commit()
            return True
        except Exception as e:
            print(f"Ошибка сохранения сканирования: {e}")
            return False
        finally:
            conn.close()

    def get_project_scans(self, project_id: int, limit: int = 50) -> List[Dict[str, Any]]:
        """Получение сканирований проекта"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, name, target, scan_data, scan_date 
            FROM scans 
            WHERE project_id = ? 
            ORDER BY scan_date DESC 
            LIMIT ?
        """, (project_id, limit))

        scans = []
        for row in cursor.fetchall():
            try:
                scan_data = json.loads(row[3])
                scans.append({
                    'id': row[0],
                    'name': row[1],
                    'target': row[2],
                    'scan_data': scan_data,
                    'scan_date': row[4]
                })
            except:
                continue

        conn.close()
        return scans

    def get_project_statistics(self, project_id: int) -> Optional[ProjectStats]:
        """Получение статистики проекта"""
        # Получаем проект
        project = self.get_project(project_id)
        if not project:
            return None

        # Получаем все сканирования проекта
        scans = self.get_project_scans(project_id, limit=100)

        if not scans:
            return ProjectStats(
                project_name=project['name'],
                total_scans=0,
                total_hosts=0,
                total_vulnerabilities=0,
                critical_count=0,
                high_count=0,
                medium_count=0,
                low_count=0,
                last_scan_date="Никогда",
                common_ports=[],
                common_os=[],
                scan_timeline=[],
                top_vulnerable_hosts=[]
            )

        # Анализируем статистику
        total_vulnerabilities = 0
        critical_count = 0
        high_count = 0
        medium_count = 0
        low_count = 0

        all_ports = []
        all_os = []
        timeline_data = []
        host_vulnerabilities = {}  # IP -> количество уязвимостей

        for scan in scans:
            scan_data = scan['scan_data']
            scan_date = scan['scan_date']

            # Собираем хосты и их уязвимости
            if 'hosts' in scan_data:
                for host in scan_data['hosts']:
                    if host.get('alive'):
                        ip = host.get('ip', '')
                        if ip:
                            # Считаем уязвимости хоста
                            host_vulns = len(host.get('vulnerabilities', []))
                            if ip in host_vulnerabilities:
                                host_vulnerabilities[ip] = max(host_vulnerabilities[ip], host_vulns)
                            else:
                                host_vulnerabilities[ip] = host_vulns

                            # Собираем порты
                            all_ports.extend(host.get('open_ports', []))

                            # Собираем ОС
                            os_info = host.get('os_info', {})
                            if isinstance(os_info, dict):
                                os_type = os_info.get('os_type', 'Неизвестно')
                                if os_type != 'Неизвестно':
                                    all_os.append(os_type)

                    # Считаем общие уязвимости
                    vulnerabilities = host.get('vulnerabilities', [])
                    total_vulnerabilities += len(vulnerabilities)

                    for vuln in vulnerabilities:
                        severity = vuln.get('severity', '').upper()
                        if 'КРИТИЧЕСКИЙ' in severity:
                            critical_count += 1
                        elif 'ВЫСОКИЙ' in severity:
                            high_count += 1
                        elif 'СРЕДНИЙ' in severity:
                            medium_count += 1
                        elif 'НИЗКИЙ' in severity:
                            low_count += 1

            # Данные для таймлайна
            timeline_data.append({
                'date': scan_date,
                'vulnerabilities': sum(len(h.get('vulnerabilities', []))
                                      for h in scan_data.get('hosts', [])),
                'hosts': len([h for h in scan_data.get('hosts', [])
                             if h.get('alive')])
            })

        # Наиболее частые порты
        from collections import Counter
        port_counter = Counter(all_ports)
        common_ports = [port for port, _ in port_counter.most_common(10)]

        # Наиболее частые ОС
        os_counter = Counter(all_os)
        common_os = [os_type for os_type, _ in os_counter.most_common(5)]

        # Самые уязвимые хосты
        sorted_hosts = sorted(host_vulnerabilities.items(),
                             key=lambda x: x[1], reverse=True)
        top_vulnerable_hosts = [
            {'host': host, 'vulnerabilities': count}
            for host, count in sorted_hosts[:10]
        ]

        return ProjectStats(
            project_name=project['name'],
            total_scans=len(scans),
            total_hosts=len(host_vulnerabilities),
            total_vulnerabilities=total_vulnerabilities,
            critical_count=critical_count,
            high_count=high_count,
            medium_count=medium_count,
            low_count=low_count,
            last_scan_date=scans[0]['scan_date'] if scans else 'Никогда',
            common_ports=common_ports,
            common_os=common_os,
            scan_timeline=timeline_data[-30:],  # Последние 30 записей
            top_vulnerable_hosts=top_vulnerable_hosts
        )

    def search_projects(self, query: str) -> List[Dict[str, Any]]:
        """Поиск проектов"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, name, description, created_at, status, scan_count 
            FROM projects 
            WHERE name LIKE ? OR description LIKE ?
            ORDER BY created_at DESC
        """, (f"%{query}%", f"%{query}%"))

        projects = []
        for row in cursor.fetchall():
            projects.append({
                'id': row[0],
                'name': row[1],
                'description': row[2],
                'created_at': row[3],
                'status': row[4],
                'scan_count': row[5]
            })

        conn.close()
        return projects

    def get_recent_projects(self, limit: int = 5) -> List[Dict[str, Any]]:
        """Получение недавних проектов"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id, name, description, created_at, status, scan_count 
            FROM projects 
            ORDER BY created_at DESC 
            LIMIT ?
        """, (limit,))

        projects = []
        for row in cursor.fetchall():
            projects.append({
                'id': row[0],
                'name': row[1],
                'description': row[2],
                'created_at': row[3],
                'status': row[4],
                'scan_count': row[5]
            })

        conn.close()
        return projects