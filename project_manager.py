"""
Менеджер проектов для Network Vulnerability Scanner
"""

import json
import os
import shutil
import sqlite3
import time
import datetime
from pathlib import Path
from typing import Dict, List, Optional, Any, Tuple
import hashlib
from dataclasses import dataclass, asdict
from enum import Enum
from encryption import DatabaseEncryptor, SQLiteEncryptedConnection, ConfigEncryptor, PasswordManager


class ProjectStatus(Enum):
    ACTIVE = "active"
    ARCHIVED = "archived"
    COMPLETED = "completed"


@dataclass
class Project:
    """Класс проекта"""
    id: int
    name: str
    description: str
    created_at: str
    updated_at: str
    status: ProjectStatus
    scan_count: int = 0
    last_scan: Optional[str] = None
    host_count: int = 0
    vulnerability_count: int = 0
    critical_count: int = 0
    tags: List[str] = None

    def __post_init__(self):
        if self.tags is None:
            self.tags = []

    def to_dict(self) -> Dict:
        """Конвертирует проект в словарь"""
        data = asdict(self)
        data['status'] = self.status.value
        return data


@dataclass
class ScanResult:
    """Результат сканирования"""
    id: int
    project_id: int
    name: str
    target: str
    scan_time: str
    duration: float
    host_count: int
    vulnerability_count: int
    critical_count: int
    file_path: str
    summary: Dict[str, Any]

    def to_dict(self) -> Dict:
        """Конвертирует результат сканирования в словарь"""
        return asdict(self)


class ProjectManager:
    """Менеджер проектов с SQLite базой данных"""

    def __init__(self, base_path: str = "projects"):
        self.base_path = Path(base_path)
        self.db_path = self.base_path / "projects.db"
        self.base_path.mkdir(exist_ok=True)

        self.init_database()

    def init_database(self):
        """Инициализация базы данных SQLite"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Таблица проектов
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS projects (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                description TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                status TEXT DEFAULT 'active',
                scan_count INTEGER DEFAULT 0,
                last_scan TEXT,
                host_count INTEGER DEFAULT 0,
                vulnerability_count INTEGER DEFAULT 0,
                critical_count INTEGER DEFAULT 0,
                tags TEXT DEFAULT '[]'
            )
        ''')

        # Таблица результатов сканирования
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                target TEXT NOT NULL,
                scan_time TEXT NOT NULL,
                duration REAL,
                host_count INTEGER DEFAULT 0,
                vulnerability_count INTEGER DEFAULT 0,
                critical_count INTEGER DEFAULT 0,
                file_path TEXT NOT NULL,
                summary TEXT,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # Таблица хостов проектов
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS project_hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_id INTEGER NOT NULL,
                host_ip TEXT NOT NULL,
                os_type TEXT,
                first_seen TEXT,
                last_seen TEXT,
                scan_count INTEGER DEFAULT 0,
                FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE
            )
        ''')

        # Индексы для ускорения поиска
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_project_status ON projects(status)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_scan_project ON scan_results(project_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_host_project ON project_hosts(project_id)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_host_ip ON project_hosts(host_ip)')

        conn.commit()
        conn.close()

    def create_project(self, name: str, description: str = "", tags: List[str] = None) -> Project:
        """Создание нового проекта"""
        if tags is None:
            tags = []

        # Проверяем, существует ли проект с таким именем
        if self.get_project_by_name(name):
            raise ValueError(f"Проект с именем '{name}' уже существует")

        timestamp = datetime.datetime.now().isoformat()

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO projects (name, description, created_at, updated_at, status, tags)
            VALUES (?, ?, ?, ?, ?, ?)
        ''', (name, description, timestamp, timestamp, ProjectStatus.ACTIVE.value, json.dumps(tags)))

        project_id = cursor.lastrowid

        # Создаем папку проекта
        project_folder = self.base_path / str(project_id)
        project_folder.mkdir(exist_ok=True)

        # Создаем подпапки
        (project_folder / "scans").mkdir(exist_ok=True)
        (project_folder / "reports").mkdir(exist_ok=True)
        (project_folder / "exports").mkdir(exist_ok=True)

        conn.commit()
        conn.close()

        return self.get_project(project_id)

    def get_project(self, project_id: int) -> Optional[Project]:
        """Получение проекта по ID"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute('SELECT * FROM projects WHERE id = ?', (project_id,))
        row = cursor.fetchone()

        conn.close()

        if row:
            return self._row_to_project(row)
        return None

    def get_project_by_name(self, name: str) -> Optional[Project]:
        """Получение проекта по имени"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute('SELECT * FROM projects WHERE name = ?', (name,))
        row = cursor.fetchone()

        conn.close()

        if row:
            return self._row_to_project(row)
        return None

    def get_all_projects(self, status: Optional[ProjectStatus] = None) -> List[Project]:
        """Получение всех проектов"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        if status:
            cursor.execute('SELECT * FROM projects WHERE status = ? ORDER BY updated_at DESC', (status.value,))
        else:
            cursor.execute('SELECT * FROM projects ORDER BY updated_at DESC')

        projects = [self._row_to_project(row) for row in cursor.fetchall()]

        conn.close()
        return projects

    def update_project(self, project_id: int, **kwargs) -> Optional[Project]:
        """Обновление проекта"""
        allowed_fields = {'name', 'description', 'status', 'tags'}
        updates = {k: v for k, v in kwargs.items() if k in allowed_fields}

        if not updates:
            return self.get_project(project_id)

        updates['updated_at'] = datetime.datetime.now().isoformat()

        # Для тегов нужно сериализовать в JSON
        if 'tags' in updates:
            updates['tags'] = json.dumps(updates['tags'])

        set_clause = ', '.join([f"{k} = ?" for k in updates.keys()])
        values = list(updates.values())
        values.append(project_id)

        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute(f'UPDATE projects SET {set_clause} WHERE id = ?', values)

        conn.commit()
        conn.close()

        return self.get_project(project_id)

    def delete_project(self, project_id: int, delete_files: bool = True):
        """Удаление проекта"""
        # Удаляем из базы данных (каскадно удалит scan_results и project_hosts)
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('DELETE FROM projects WHERE id = ?', (project_id,))

        conn.commit()
        conn.close()

        # Удаляем папку проекта
        if delete_files:
            project_folder = self.base_path / str(project_id)
            if project_folder.exists():
                shutil.rmtree(project_folder)

    def add_scan_result(self, project_id: int, scan_data: Dict[str, Any],
                        scan_name: str = None) -> ScanResult:
        """Добавление результата сканирования в проект"""
        project = self.get_project(project_id)
        if not project:
            raise ValueError(f"Проект с ID {project_id} не найден")

        # Генерируем имя сканирования, если не указано
        if not scan_name:
            target = scan_data.get('target', 'unknown')
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            scan_name = f"scan_{target}_{timestamp}"

        # Создаем уникальное имя файла
        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        file_name = f"{scan_name}_{timestamp}.json"
        file_path = self.base_path / str(project_id) / "scans" / file_name

        # Сохраняем данные сканирования в файл
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(scan_data, f, indent=2, ensure_ascii=False, default=str)

        # Подготавливаем данные для БД
        summary = scan_data.get('summary', {})
        host_count = summary.get('alive_hosts', 0)
        vulnerability_count = summary.get('vulnerabilities', 0)
        critical_count = summary.get('critical_vulns', 0)

        scan_time = scan_data.get('start_time', datetime.datetime.now().isoformat())
        duration = scan_data.get('duration', 0)
        target = scan_data.get('target', '')

        # Добавляем запись в БД
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        cursor.execute('''
            INSERT INTO scan_results 
            (project_id, name, target, scan_time, duration, host_count, 
             vulnerability_count, critical_count, file_path, summary)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            project_id, scan_name, target, scan_time, duration, host_count,
            vulnerability_count, critical_count, str(file_path), json.dumps(summary)
        ))

        scan_id = cursor.lastrowid

        # Обновляем статистику проекта
        cursor.execute('''
            UPDATE projects 
            SET scan_count = scan_count + 1,
                last_scan = ?,
                host_count = host_count + ?,
                vulnerability_count = vulnerability_count + ?,
                critical_count = critical_count + ?,
                updated_at = ?
            WHERE id = ?
        ''', (
            scan_time, host_count, vulnerability_count, critical_count,
            datetime.datetime.now().isoformat(), project_id
        ))

        # Добавляем хосты в таблицу project_hosts
        for host in scan_data.get('hosts', []):
            if host.get('alive'):
                host_ip = host.get('ip', '')
                os_type = host.get('os_info', {}).get('os_type', 'Неизвестно')

                # Проверяем, есть ли уже такой хост в проекте
                cursor.execute('''
                    SELECT id FROM project_hosts 
                    WHERE project_id = ? AND host_ip = ?
                ''', (project_id, host_ip))

                existing = cursor.fetchone()
                if existing:
                    # Обновляем существующую запись
                    cursor.execute('''
                        UPDATE project_hosts 
                        SET last_seen = ?, scan_count = scan_count + 1
                        WHERE id = ?
                    ''', (scan_time, existing[0]))
                else:
                    # Добавляем новый хост
                    cursor.execute('''
                        INSERT INTO project_hosts 
                        (project_id, host_ip, os_type, first_seen, last_seen, scan_count)
                        VALUES (?, ?, ?, ?, ?, 1)
                    ''', (project_id, host_ip, os_type, scan_time, scan_time))

        conn.commit()
        conn.close()

        return self.get_scan_result(scan_id)

    def get_scan_result(self, scan_id: int) -> Optional[ScanResult]:
        """Получение результата сканирования по ID"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute('SELECT * FROM scan_results WHERE id = ?', (scan_id,))
        row = cursor.fetchone()

        conn.close()

        if row:
            return self._row_to_scan_result(row)
        return None

    def get_project_scans(self, project_id: int, limit: int = 50) -> List[ScanResult]:
        """Получение всех сканирований проекта"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute('''
            SELECT * FROM scan_results 
            WHERE project_id = ? 
            ORDER BY scan_time DESC 
            LIMIT ?
        ''', (project_id, limit))

        scans = [self._row_to_scan_result(row) for row in cursor.fetchall()]

        conn.close()
        return scans

    def load_scan_data(self, scan_id: int) -> Dict[str, Any]:
        """Загрузка полных данных сканирования из файла"""
        scan = self.get_scan_result(scan_id)
        if not scan or not os.path.exists(scan.file_path):
            raise ValueError(f"Данные сканирования {scan_id} не найдены")

        with open(scan.file_path, 'r', encoding='utf-8') as f:
            return json.load(f)

    def get_project_statistics(self, project_id: int) -> Dict[str, Any]:
        """Получение статистики проекта"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        stats = {
            'total_scans': 0,
            'total_hosts': 0,
            'unique_hosts': 0,
            'total_vulnerabilities': 0,
            'critical_vulnerabilities': 0,
            'first_scan': None,
            'last_scan': None,
            'os_distribution': {},
            'top_vulnerable_hosts': [],
            'scan_frequency': {}
        }

        # Основная статистика из таблицы projects
        cursor.execute('''
            SELECT scan_count, host_count, vulnerability_count, critical_count, 
                   created_at, last_scan
            FROM projects 
            WHERE id = ?
        ''', (project_id,))

        row = cursor.fetchone()
        if row:
            stats['total_scans'] = row[0]
            stats['total_hosts'] = row[1]
            stats['total_vulnerabilities'] = row[2]
            stats['critical_vulnerabilities'] = row[3]
            stats['first_scan'] = row[4]
            stats['last_scan'] = row[5]

        # Уникальные хосты
        cursor.execute('SELECT COUNT(DISTINCT host_ip) FROM project_hosts WHERE project_id = ?', (project_id,))
        stats['unique_hosts'] = cursor.fetchone()[0] or 0

        # Распределение ОС
        cursor.execute('''
            SELECT os_type, COUNT(*) as count 
            FROM project_hosts 
            WHERE project_id = ? AND os_type IS NOT NULL AND os_type != 'Неизвестно'
            GROUP BY os_type 
            ORDER BY count DESC
        ''', (project_id,))

        for os_type, count in cursor.fetchall():
            stats['os_distribution'][os_type] = count

        # Самые уязвимые хосты (из последних сканирований)
        cursor.execute('''
            SELECT host_ip, COUNT(*) as vuln_count
            FROM (
                SELECT host_ip
                FROM project_hosts 
                WHERE project_id = ?
            ) hosts
            GROUP BY host_ip
            ORDER BY vuln_count DESC
            LIMIT 10
        ''', (project_id,))

        for host_ip, vuln_count in cursor.fetchall():
            stats['top_vulnerable_hosts'].append({'host': host_ip, 'vulnerabilities': vuln_count})

        # Частота сканирований по дням
        cursor.execute('''
            SELECT DATE(scan_time) as scan_date, COUNT(*) as scan_count
            FROM scan_results 
            WHERE project_id = ?
            GROUP BY DATE(scan_time)
            ORDER BY scan_date
        ''', (project_id,))

        for scan_date, scan_count in cursor.fetchall():
            stats['scan_frequency'][scan_date] = scan_count

        conn.close()
        return stats

    def export_project(self, project_id: int, export_format: str = 'zip') -> str:
        """Экспорт проекта в архив"""
        project = self.get_project(project_id)
        if not project:
            raise ValueError(f"Проект с ID {project_id} не найден")

        export_folder = self.base_path / str(project_id) / "exports"
        export_folder.mkdir(exist_ok=True)

        timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        export_file = export_folder / f"project_{project.name}_{timestamp}.zip"

        # Создаем временную папку для экспорта
        import tempfile
        import zipfile

        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)

            # Копируем все файлы проекта
            project_path = self.base_path / str(project_id)

            # Создаем структуру папок
            (temp_path / "scans").mkdir()
            (temp_path / "reports").mkdir()

            # Копируем файлы сканирований
            scans_path = project_path / "scans"
            if scans_path.exists():
                for scan_file in scans_path.glob("*.json"):
                    shutil.copy2(scan_file, temp_path / "scans" / scan_file.name)

            # Создаем файл метаданных проекта
            metadata = {
                'project': project.to_dict(),
                'statistics': self.get_project_statistics(project_id),
                'scans': [scan.to_dict() for scan in self.get_project_scans(project_id)],
                'export_date': datetime.datetime.now().isoformat(),
                'export_version': '1.0'
            }

            with open(temp_path / "metadata.json", 'w', encoding='utf-8') as f:
                json.dump(metadata, f, indent=2, ensure_ascii=False)

            # Создаем ZIP архив
            with zipfile.ZipFile(export_file, 'w', zipfile.ZIP_DEFLATED) as zipf:
                for file_path in temp_path.rglob("*"):
                    if file_path.is_file():
                        arcname = file_path.relative_to(temp_path)
                        zipf.write(file_path, arcname)

            # Также копируем README
            readme_content = f"""
            Экспорт проекта: {project.name}
            Дата экспорта: {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
            Количество сканирований: {project.scan_count}
            Всего хостов: {project.host_count}
            Уязвимостей: {project.vulnerability_count}
            Критических уязвимостей: {project.critical_count}

            Структура архива:
            - metadata.json: Метаданные проекта
            - scans/: Результаты сканирований в формате JSON
            - reports/: Отчеты в формате HTML/TXT (если есть)
            """

            with open(temp_path / "README.txt", 'w', encoding='utf-8') as f:
                f.write(readme_content)

        return str(export_file)

    def _row_to_project(self, row) -> Project:
        """Конвертирует строку БД в объект Project"""
        tags = json.loads(row['tags']) if row['tags'] else []
        return Project(
            id=row['id'],
            name=row['name'],
            description=row['description'],
            created_at=row['created_at'],
            updated_at=row['updated_at'],
            status=ProjectStatus(row['status']),
            scan_count=row['scan_count'],
            last_scan=row['last_scan'],
            host_count=row['host_count'],
            vulnerability_count=row['vulnerability_count'],
            critical_count=row['critical_count'],
            tags=tags
        )

    def _row_to_scan_result(self, row) -> ScanResult:
        """Конвертирует строку БД в объект ScanResult"""
        summary = json.loads(row['summary']) if row['summary'] else {}
        return ScanResult(
            id=row['id'],
            project_id=row['project_id'],
            name=row['name'],
            target=row['target'],
            scan_time=row['scan_time'],
            duration=row['duration'],
            host_count=row['host_count'],
            vulnerability_count=row['vulnerability_count'],
            critical_count=row['critical_count'],
            file_path=row['file_path'],
            summary=summary
        )

    def search_projects(self, query: str, status: Optional[ProjectStatus] = None) -> List[Project]:
        """Поиск проектов по имени или описанию"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        search_term = f"%{query}%"

        if status:
            cursor.execute('''
                SELECT * FROM projects 
                WHERE (name LIKE ? OR description LIKE ?) AND status = ?
                ORDER BY updated_at DESC
            ''', (search_term, search_term, status.value))
        else:
            cursor.execute('''
                SELECT * FROM projects 
                WHERE name LIKE ? OR description LIKE ? 
                ORDER BY updated_at DESC
            ''', (search_term, search_term))

        projects = [self._row_to_project(row) for row in cursor.fetchall()]

        conn.close()
        return projects

    def get_recent_projects(self, limit: int = 5) -> List[Project]:
        """Получение недавно измененных проектов"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute('''
            SELECT * FROM projects 
            WHERE status = 'active'
            ORDER BY updated_at DESC 
            LIMIT ?
        ''', (limit,))

        projects = [self._row_to_project(row) for row in cursor.fetchall()]

        conn.close()
        return projects