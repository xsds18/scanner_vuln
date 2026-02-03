#!/usr/bin/env python3
"""
Enhanced Scanner-VS with Automatic CVE Database Updates
Загрузка и обновление CVE из: NVD, Exploit-DB, GitHub Security Advisories
"""

import json
import sqlite3
import requests
import xml.etree.ElementTree as ET
import csv
import gzip
import hashlib
import os
import time
import datetime
from dataclasses import dataclass, asdict
from enum import Enum
from typing import List, Dict, Optional, Tuple, Set
import threading
import queue
from concurrent.futures import ThreadPoolExecutor, as_completed
import logging
from pathlib import Path
import re

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('cve_scanner.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


class CVEStatus(Enum):
    """Статусы CVE"""
    PUBLIC = "PUBLIC"
    REJECTED = "REJECTED"
    DISPUTED = "DISPUTED"


@dataclass
class CVEEntry:
    """Структура для хранения информации о CVE"""
    cve_id: str
    description: str
    cvss_v3_score: Optional[float] = None
    cvss_v3_vector: Optional[str] = None
    cvss_v2_score: Optional[float] = None
    cvss_v2_vector: Optional[str] = None
    published_date: Optional[str] = None
    last_modified_date: Optional[str] = None
    status: CVEStatus = CVEStatus.PUBLIC
    vendors: List[str] = None
    products: List[str] = None
    versions: List[str] = None
    cwe_id: Optional[str] = None
    references: List[str] = None
    exploit_available: bool = False
    exploit_reference: Optional[str] = None

    def __post_init__(self):
        if self.vendors is None:
            self.vendors = []
        if self.products is None:
            self.products = []
        if self.versions is None:
            self.versions = []
        if self.references is None:
            self.references = []

    def matches_product(self, product_name: str, version: Optional[str] = None) -> bool:
        """Проверяет, затрагивает ли CVE указанный продукт"""
        # Нормализация названия продукта для сравнения
        normalized_product = product_name.lower().replace(" ", "_")

        for product in self.products:
            normalized_db_product = product.lower().replace(" ", "_")

            # Проверка совпадения по названию продукта
            if (normalized_db_product in normalized_product or
                    normalized_product in normalized_db_product):

                # Если версия указана, проверяем её
                if version and self.versions:
                    # Упрощенная проверка версии (в реальности нужно парсить диапазоны)
                    for ver_pattern in self.versions:
                        if version in ver_pattern or ver_pattern in version:
                            return True
                    # Если нет информации о версиях в CVE, считаем что подходит
                    if all(not v.strip() for v in self.versions):
                        return True
                else:
                    return True
        return False

    def to_dict(self) -> Dict:
        """Конвертирует в словарь"""
        data = asdict(self)
        data['status'] = self.status.value
        return data


class CVEDatabase:
    """Управление базой данных CVE с автоматическим обновлением"""

    def __init__(self, db_path: str = "cve_database.db"):
        self.db_path = db_path
        self.last_update_file = "last_update.json"
        self.sources_config = {
            'nvd': {
                'enabled': True,
                'base_url': 'https://nvd.nist.gov/feeds/json/cve/1.1/',
                'files': ['nvdcve-1.1-recent.json.gz',
                          'nvdcve-1.1-2024.json.gz',
                          'nvdcve-1.1-2023.json.gz'],
                'update_frequency': 86400  # 24 часа
            },
            'exploit_db': {
                'enabled': True,
                'files_csv': 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv',
                'update_frequency': 86400
            },
            'github_advisories': {
                'enabled': True,
                'api_url': 'https://api.github.com/advisories',
                'update_frequency': 43200  # 12 часов
            }
        }
        self.init_database()

    def init_database(self):
        """Инициализация базы данных SQLite"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Таблица CVE
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cve_entries (
                cve_id TEXT PRIMARY KEY,
                description TEXT,
                cvss_v3_score REAL,
                cvss_v3_vector TEXT,
                cvss_v2_score REAL,
                cvss_v2_vector TEXT,
                published_date TEXT,
                last_modified_date TEXT,
                status TEXT,
                cwe_id TEXT,
                exploit_available BOOLEAN DEFAULT 0,
                exploit_reference TEXT,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # Таблица продуктов/вендоров для CVE
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cve_products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT,
                vendor TEXT,
                product TEXT,
                version TEXT,
                FOREIGN KEY (cve_id) REFERENCES cve_entries(cve_id) ON DELETE CASCADE
            )
        ''')

        # Таблица ссылок
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cve_references (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT,
                url TEXT,
                FOREIGN KEY (cve_id) REFERENCES cve_entries(cve_id) ON DELETE CASCADE
            )
        ''')

        # Таблица метрик (для статистики)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cve_metrics (
                cve_id TEXT,
                metric_type TEXT,
                metric_value REAL,
                FOREIGN KEY (cve_id) REFERENCES cve_entries(cve_id) ON DELETE CASCADE
            )
        ''')

        # Индексы для ускорения поиска
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_products ON cve_products(product)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_vendors ON cve_products(vendor)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_cvss_score ON cve_entries(cvss_v3_score)')

        conn.commit()
        conn.close()
        logger.info(f"База данных CVE инициализирована: {self.db_path}")

    def get_last_update_time(self, source: str) -> Optional[float]:
        """Получение времени последнего обновления для источника"""
        try:
            with open(self.last_update_file, 'r') as f:
                data = json.load(f)
                return data.get(source, {}).get('timestamp')
        except FileNotFoundError:
            return None

    def set_last_update_time(self, source: str):
        """Обновление времени последнего обновления"""
        data = {}
        try:
            with open(self.last_update_file, 'r') as f:
                data = json.load(f)
        except FileNotFoundError:
            pass

        data[source] = {
            'timestamp': time.time(),
            'datetime': datetime.datetime.now().isoformat()
        }

        with open(self.last_update_file, 'w') as f:
            json.dump(data, f, indent=2)

    def should_update(self, source: str) -> bool:
        """Проверка необходимости обновления"""
        last_update = self.get_last_update_time(source)
        if last_update is None:
            return True

        update_freq = self.sources_config[source]['update_frequency']
        return time.time() - last_update > update_freq

    def update_all_sources(self, force: bool = False):
        """Обновление всех источников CVE"""
        logger.info("Запуск обновления базы CVE...")

        if force or self.should_update('nvd'):
            logger.info("Обновление из NVD...")
            self.update_from_nvd()

        if force or self.should_update('exploit_db'):
            logger.info("Обновление из Exploit-DB...")
            self.update_from_exploit_db()

        if force or self.should_update('github_advisories'):
            logger.info("Обновление из GitHub Security Advisories...")
            self.update_from_github_advisories()

        logger.info("Обновление базы CVE завершено")

    def update_from_nvd(self):
        """Загрузка CVE из National Vulnerability Database (NVD)"""
        try:
            # Загрузка последних обновлений
            base_url = self.sources_config['nvd']['base_url']
            files = self.sources_config['nvd']['files']

            for file_name in files:
                url = f"{base_url}{file_name}"
                logger.info(f"Загрузка {url}...")

                response = requests.get(url, stream=True, timeout=30)
                if response.status_code == 200:
                    # Сохранение временного файла
                    temp_file = f"temp_{file_name}"
                    with open(temp_file, 'wb') as f:
                        for chunk in response.iter_content(chunk_size=8192):
                            f.write(chunk)

                    # Распаковка и парсинг
                    self.parse_nvd_json_gz(temp_file)

                    # Удаление временного файла
                    os.remove(temp_file)
                else:
                    logger.warning(f"Не удалось загрузить {url}: {response.status_code}")

            self.set_last_update_time('nvd')

        except Exception as e:
            logger.error(f"Ошибка при обновлении из NVD: {e}")

    def parse_nvd_json_gz(self, file_path: str):
        """Парсинг JSON файла NVD"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            # Распаковка
            with gzip.open(file_path, 'rt', encoding='utf-8') as f:
                data = json.load(f)

            cve_items = data.get('CVE_Items', [])
            logger.info(f"Обработка {len(cve_items)} записей из NVD")

            for item in cve_items:
                try:
                    cve_data = self.extract_cve_from_nvd_item(item)
                    if cve_data:
                        self.save_cve_to_db(cve_data, cursor)
                except Exception as e:
                    logger.error(f"Ошибка обработки CVE: {e}")
                    continue

            conn.commit()

        except Exception as e:
            logger.error(f"Ошибка парсинга файла NVD: {e}")
            conn.rollback()
        finally:
            conn.close()

    def extract_cve_from_nvd_item(self, item: Dict) -> Optional[CVEEntry]:
        """Извлечение информации о CVE из элемента NVD"""
        cve_info = item.get('cve', {})
        cve_id = cve_info.get('CVE_data_meta', {}).get('ID')

        if not cve_id:
            return None

        # Получение описания
        description = ""
        for desc in cve_info.get('description', {}).get('description_data', []):
            if desc.get('lang') == 'en':
                description = desc.get('value', '')
                break

        # Информация о метриках CVSS
        impact = item.get('impact', {})
        cvss_v3 = impact.get('baseMetricV3', {}).get('cvssV3', {})
        cvss_v2 = impact.get('baseMetricV2', {}).get('cvssV2', {})

        # Получение информации о продуктах
        vendors = []
        products = []
        versions = []

        configurations = item.get('configurations', {}).get('nodes', [])
        for config in configurations:
            for cpe_match in config.get('cpe_match', []):
                cpe_uri = cpe_match.get('cpe23Uri', '')
                # Парсинг CPE URI: cpe:2.3:a:microsoft:windows:10:-:*:*:*:*:*:*
                parts = cpe_uri.split(':')
                if len(parts) >= 5:
                    vendors.append(parts[3])
                    products.append(parts[4])
                    versions.append(cpe_match.get('versionEndIncluding', '') or
                                    cpe_match.get('versionEndExcluding', '') or
                                    cpe_match.get('versionStartIncluding', ''))

        # CWE информация
        cwe_info = cve_info.get('problemtype', {}).get('problemtype_data', [])
        cwe_id = None
        if cwe_info and cwe_info[0].get('description'):
            for desc in cwe_info[0]['description']:
                if desc.get('lang') == 'en' and desc.get('value', '').startswith('CWE-'):
                    cwe_id = desc.get('value')
                    break

        # Ссылки
        references = []
        for ref in cve_info.get('references', {}).get('reference_data', []):
            references.append(ref.get('url', ''))

        return CVEEntry(
            cve_id=cve_id,
            description=description,
            cvss_v3_score=cvss_v3.get('baseScore'),
            cvss_v3_vector=cvss_v3.get('vectorString'),
            cvss_v2_score=cvss_v2.get('baseScore'),
            cvss_v2_vector=cvss_v2.get('vectorString'),
            published_date=item.get('publishedDate'),
            last_modified_date=item.get('lastModifiedDate'),
            vendors=vendors,
            products=products,
            versions=versions,
            cwe_id=cwe_id,
            references=references,
            exploit_available=False  # Будет обновлено из Exploit-DB
        )

    def update_from_exploit_db(self):
        """Загрузка информации об эксплойтах из Exploit-DB"""
        try:
            url = self.sources_config['exploit_db']['files_csv']
            logger.info(f"Загрузка Exploit-DB CSV из {url}...")

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                # Парсинг CSV
                csv_data = response.text.splitlines()
                csv_reader = csv.reader(csv_data)

                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                # Пропускаем заголовок
                next(csv_reader)

                exploit_count = 0
                for row in csv_reader:
                    if len(row) >= 4:
                        exploit_id = row[0]
                        description = row[2]
                        author = row[3]

                        # Поиск CVE ID в описании
                        cve_matches = re.findall(r'CVE-\d{4}-\d{4,7}', description)

                        for cve_id in cve_matches:
                            # Обновляем запись CVE, отмечая наличие эксплойта
                            cursor.execute('''
                                UPDATE cve_entries 
                                SET exploit_available = 1, 
                                    exploit_reference = ?
                                WHERE cve_id = ?
                            ''', (f"https://www.exploit-db.com/exploits/{exploit_id}", cve_id))

                            if cursor.rowcount > 0:
                                exploit_count += 1

                conn.commit()
                conn.close()

                logger.info(f"Обновлено {exploit_count} CVE с информацией об эксплойтах")
                self.set_last_update_time('exploit_db')

            else:
                logger.warning(f"Не удалось загрузить Exploit-DB: {response.status_code}")

        except Exception as e:
            logger.error(f"Ошибка при обновлении из Exploit-DB: {e}")

    def update_from_github_advisories(self):
        """Загрузка информации из GitHub Security Advisories"""
        try:
            url = self.sources_config['github_advisories']['api_url']
            logger.info("Загрузка GitHub Security Advisories...")

            # GitHub API требует токен для частых запросов
            headers = {}
            github_token = os.getenv('GITHUB_TOKEN')
            if github_token:
                headers['Authorization'] = f'token {github_token}'

            response = requests.get(url, headers=headers, timeout=30)
            if response.status_code == 200:
                advisories = response.json()

                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                for advisory in advisories:
                    try:
                        cve_id = advisory.get('cve_id')
                        if not cve_id:
                            continue

                        # Проверяем, есть ли уже такая CVE
                        cursor.execute('SELECT 1 FROM cve_entries WHERE cve_id = ?', (cve_id,))
                        if cursor.fetchone():
                            # Обновляем существующую запись
                            cursor.execute('''
                                UPDATE cve_entries 
                                SET last_modified_date = ?,
                                    description = COALESCE(description, ?)
                                WHERE cve_id = ?
                            ''', (
                                advisory.get('updated_at'),
                                advisory.get('description', ''),
                                cve_id
                            ))

                        # Добавляем ссылку на GitHub Advisory
                        ghsa_id = advisory.get('ghsa_id')
                        if ghsa_id:
                            cursor.execute('''
                                INSERT OR REPLACE INTO cve_references (cve_id, url)
                                VALUES (?, ?)
                            ''', (cve_id, f"https://github.com/advisories/{ghsa_id}"))

                    except Exception as e:
                        logger.error(f"Ошибка обработки advisory: {e}")
                        continue

                conn.commit()
                conn.close()

                self.set_last_update_time('github_advisories')

            else:
                logger.warning(f"GitHub API вернул статус {response.status_code}")

        except Exception as e:
            logger.error(f"Ошибка при обновлении из GitHub Advisories: {e}")

    def save_cve_to_db(self, cve: CVEEntry, cursor):
        """Сохранение CVE в базу данных"""
        try:
            # Вставка основной информации
            cursor.execute('''
                INSERT OR REPLACE INTO cve_entries 
                (cve_id, description, cvss_v3_score, cvss_v3_vector, 
                 cvss_v2_score, cvss_v2_vector, published_date, 
                 last_modified_date, status, cwe_id, exploit_available, exploit_reference)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                cve.cve_id,
                cve.description,
                cve.cvss_v3_score,
                cve.cvss_v3_vector,
                cve.cvss_v2_score,
                cve.cvss_v2_vector,
                cve.published_date,
                cve.last_modified_date,
                cve.status.value,
                cve.cwe_id,
                cve.exploit_available,
                cve.exploit_reference
            ))

            # Удаление старых записей о продуктах
            cursor.execute('DELETE FROM cve_products WHERE cve_id = ?', (cve.cve_id,))

            # Добавление информации о продуктах
            for vendor, product, version in zip(cve.vendors, cve.products, cve.versions):
                cursor.execute('''
                    INSERT INTO cve_products (cve_id, vendor, product, version)
                    VALUES (?, ?, ?, ?)
                ''', (cve.cve_id, vendor, product, version))

            # Удаление старых ссылок
            cursor.execute('DELETE FROM cve_references WHERE cve_id = ?', (cve.cve_id,))

            # Добавление ссылок
            for url in cve.references:
                cursor.execute('''
                    INSERT INTO cve_references (cve_id, url)
                    VALUES (?, ?)
                ''', (cve.cve_id, url))

        except Exception as e:
            logger.error(f"Ошибка сохранения CVE {cve.cve_id}: {e}")
            raise

    def search_cve_by_product(self, product_name: str, version: Optional[str] = None) -> List[CVEEntry]:
        """Поиск CVE по продукту и версии"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        results = []

        try:
            # Поиск точных совпадений по продукту
            query = '''
                SELECT DISTINCT e.* 
                FROM cve_entries e
                JOIN cve_products p ON e.cve_id = p.cve_id
                WHERE LOWER(p.product) LIKE LOWER(?)
            '''
            params = [f'%{product_name}%']

            if version:
                query += ' AND (p.version = ? OR p.version = ? OR p.version LIKE ?)'
                params.extend(['', '.*', f'%{version}%'])

            query += ' ORDER BY e.cvss_v3_score DESC NULLS LAST, e.published_date DESC'

            cursor.execute(query, params)

            for row in cursor.fetchall():
                # Получение информации о продуктах
                cursor.execute('''
                    SELECT vendor, product, version 
                    FROM cve_products 
                    WHERE cve_id = ?
                ''', (row['cve_id'],))

                products_data = cursor.fetchall()
                vendors = [p['vendor'] for p in products_data]
                products = [p['product'] for p in products_data]
                versions = [p['version'] for p in products_data]

                # Получение ссылок
                cursor.execute('''
                    SELECT url 
                    FROM cve_references 
                    WHERE cve_id = ?
                ''', (row['cve_id'],))

                references = [r['url'] for r in cursor.fetchall()]

                cve_entry = CVEEntry(
                    cve_id=row['cve_id'],
                    description=row['description'],
                    cvss_v3_score=row['cvss_v3_score'],
                    cvss_v3_vector=row['cvss_v3_vector'],
                    cvss_v2_score=row['cvss_v2_score'],
                    cvss_v2_vector=row['cvss_v2_vector'],
                    published_date=row['published_date'],
                    last_modified_date=row['last_modified_date'],
                    status=CVEStatus(row['status']),
                    vendors=vendors,
                    products=products,
                    versions=versions,
                    cwe_id=row['cwe_id'],
                    references=references,
                    exploit_available=bool(row['exploit_available']),
                    exploit_reference=row['exploit_reference']
                )

                results.append(cve_entry)

        except Exception as e:
            logger.error(f"Ошибка поиска CVE: {e}")
        finally:
            conn.close()

        return results

    def get_cve_statistics(self) -> Dict:
        """Получение статистики по базе CVE"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        stats = {}

        try:
            # Общее количество CVE
            cursor.execute('SELECT COUNT(*) FROM cve_entries')
            stats['total_cves'] = cursor.fetchone()[0]

            # CVE с эксплойтами
            cursor.execute('SELECT COUNT(*) FROM cve_entries WHERE exploit_available = 1')
            stats['cves_with_exploits'] = cursor.fetchone()[0]

            # Распределение по CVSS v3
            cursor.execute('''
                SELECT 
                    SUM(CASE WHEN cvss_v3_score >= 9.0 THEN 1 ELSE 0 END) as critical,
                    SUM(CASE WHEN cvss_v3_score >= 7.0 AND cvss_v3_score < 9.0 THEN 1 ELSE 0 END) as high,
                    SUM(CASE WHEN cvss_v3_score >= 4.0 AND cvss_v3_score < 7.0 THEN 1 ELSE 0 END) as medium,
                    SUM(CASE WHEN cvss_v3_score < 4.0 THEN 1 ELSE 0 END) as low
                FROM cve_entries
                WHERE cvss_v3_score IS NOT NULL
            ''')

            cvss_counts = cursor.fetchone()
            stats['cvss_v3_distribution'] = {
                'critical': cvss_counts[0] or 0,
                'high': cvss_counts[1] or 0,
                'medium': cvss_counts[2] or 0,
                'low': cvss_counts[3] or 0
            }

            # Топ 10 продуктов по количеству CVE
            cursor.execute('''
                SELECT product, COUNT(*) as count 
                FROM cve_products 
                WHERE product != ''
                GROUP BY product 
                ORDER BY count DESC 
                LIMIT 10
            ''')

            stats['top_products'] = [{'product': row[0], 'count': row[1]} for row in cursor.fetchall()]

            # Последние обновления
            cursor.execute('''
                SELECT cve_id, published_date 
                FROM cve_entries 
                ORDER BY published_date DESC 
                LIMIT 5
            ''')

            stats['recent_cves'] = [{'cve_id': row[0], 'published': row[1]} for row in cursor.fetchall()]

        except Exception as e:
            logger.error(f"Ошибка получения статистики: {e}")
        finally:
            conn.close()

        return stats

    def export_to_json(self, output_file: str = "cve_database_export.json"):
        """Экспорт базы CVE в JSON файл"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # Получение всех CVE
            cursor.execute('SELECT * FROM cve_entries ORDER BY cve_id')
            cves = []

            for row in cursor.fetchall():
                cve_id = row['cve_id']

                # Получение продуктов
                cursor.execute('SELECT vendor, product, version FROM cve_products WHERE cve_id = ?', (cve_id,))
                products_data = cursor.fetchall()

                # Получение ссылок
                cursor.execute('SELECT url FROM cve_references WHERE cve_id = ?', (cve_id,))
                references = [r['url'] for r in cursor.fetchall()]

                cve_dict = dict(row)
                cve_dict['products'] = [dict(p) for p in products_data]
                cve_dict['references'] = references
                cves.append(cve_dict)

            # Экспорт в JSON
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump({
                    'export_date': datetime.datetime.now().isoformat(),
                    'total_cves': len(cves),
                    'cves': cves
                }, f, indent=2, default=str)

            conn.close()
            logger.info(f"База CVE экспортирована в {output_file} ({len(cves)} записей)")

        except Exception as e:
            logger.error(f"Ошибка экспорта: {e}")

    def cleanup_old_entries(self, days_old: int = 365):
        """Очистка старых записей CVE"""
        try:
            cutoff_date = (datetime.datetime.now() - datetime.timedelta(days=days_old)).isoformat()

            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Удаление старых записей
            cursor.execute('''
                DELETE FROM cve_entries 
                WHERE published_date < ? AND cvss_v3_score < 5.0
            ''', (cutoff_date,))

            deleted_count = cursor.rowcount
            conn.commit()
            conn.close()

            logger.info(f"Удалено {deleted_count} старых записей CVE")

        except Exception as e:
            logger.error(f"Ошибка очистки базы: {e}")


class EnhancedVulnerabilityScanner:
    """Улучшенный сканер с использованием базы CVE"""

    def __init__(self, cve_db: CVEDatabase):
        self.cve_db = cve_db
        self.service_detectors = {
            'Samba': self.detect_samba_vulnerabilities,
            'OpenSSH': self.detect_ssh_vulnerabilities,
            'Apache': self.detect_apache_vulnerabilities,
            'Nginx': self.detect_nginx_vulnerabilities,
            'MySQL': self.detect_mysql_vulnerabilities,
            'PostgreSQL': self.detect_postgresql_vulnerabilities,
            'FTP': self.detect_ftp_vulnerabilities,
            'Telnet': self.detect_telnet_vulnerabilities,
            'Redis': self.detect_redis_vulnerabilities,
            'MongoDB': self.detect_mongodb_vulnerabilities
        }

    def detect_samba_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Samba"""
        cves = self.cve_db.search_cve_by_product('samba', version)

        # Добавляем специфичные проверки для Samba
        filtered_cves = []
        for cve in cves:
            # Фильтруем только релевантные CVE для Samba
            if 'samba' in cve.products or any('smb' in p.lower() for p in cve.products):
                filtered_cves.append(cve)

        return filtered_cves

    def detect_ssh_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей SSH"""
        cves = self.cve_db.search_cve_by_product('openssh', version)
        cves += self.cve_db.search_cve_by_product('ssh', version)

        # Уникальные CVE
        unique_cves = {}
        for cve in cves:
            unique_cves[cve.cve_id] = cve

        return list(unique_cves.values())

    def detect_apache_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Apache"""
        cves = self.cve_db.search_cve_by_product('apache', version)
        cves += self.cve_db.search_cve_by_product('httpd', version)
        cves += self.cve_db.search_cve_by_product('http_server', version)

        unique_cves = {}
        for cve in cves:
            unique_cves[cve.cve_id] = cve

        return list(unique_cves.values())

    def detect_nginx_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Nginx"""
        return self.cve_db.search_cve_by_product('nginx', version)

    def detect_mysql_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей MySQL"""
        cves = self.cve_db.search_cve_by_product('mysql', version)
        cves += self.cve_db.search_cve_by_product('mariadb', version)

        unique_cves = {}
        for cve in cves:
            unique_cves[cve.cve_id] = cve

        return list(unique_cves.values())

    def detect_postgresql_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей PostgreSQL"""
        return self.cve_db.search_cve_by_product('postgresql', version)

    def detect_ftp_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей FTP серверов"""
        cves = self.cve_db.search_cve_by_product('vsftpd', version)
        cves += self.cve_db.search_cve_by_product('proftpd', version)
        cves += self.cve_db.search_cve_by_product('pure-ftpd', version)

        unique_cves = {}
        for cve in cves:
            unique_cves[cve.cve_id] = cve

        return list(unique_cves.values())

    def detect_telnet_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Telnet"""
        return self.cve_db.search_cve_by_product('telnet', version)

    def detect_redis_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Redis"""
        return self.cve_db.search_cve_by_product('redis', version)

    def detect_mongodb_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей MongoDB"""
        return self.cve_db.search_cve_by_product('mongodb', version)

    def scan_service(self, service_name: str, version: str) -> Dict:
        """Сканирование службы на уязвимости"""
        results = {
            'service': service_name,
            'version': version,
            'cves_found': 0,
            'critical_cves': 0,
            'high_cves': 0,
            'vulnerabilities': []
        }

        # Определяем тип службы
        detected_service = None
        for service_key in self.service_detectors:
            if service_key.lower() in service_name.lower():
                detected_service = service_key
                break

        if detected_service:
            # Получаем уязвимости для службы
            cves = self.service_detectors[detected_service](version)

            for cve in cves:
                severity = self._get_severity_from_cvss(cve.cvss_v3_score or cve.cvss_v2_score)

                vulnerability = {
                    'cve_id': cve.cve_id,
                    'description': cve.description[:200] + '...' if len(cve.description) > 200 else cve.description,
                    'cvss_score': cve.cvss_v3_score or cve.cvss_v2_score,
                    'severity': severity,
                    'exploit_available': cve.exploit_available,
                    'references': cve.references[:3]  # Первые 3 ссылки
                }

                results['vulnerabilities'].append(vulnerability)
                results['cves_found'] += 1

                if severity == 'CRITICAL':
                    results['critical_cves'] += 1
                elif severity == 'HIGH':
                    results['high_cves'] += 1

        return results

    def _get_severity_from_cvss(self, score: Optional[float]) -> str:
        """Определение критичности по CVSS score"""
        if score is None:
            return 'UNKNOWN'

        if score >= 9.0:
            return 'CRITICAL'
        elif score >= 7.0:
            return 'HIGH'
        elif score >= 4.0:
            return 'MEDIUM'
        elif score >= 0.1:
            return 'LOW'
        else:
            return 'NONE'


def print_cve_statistics(stats: Dict):
    """Вывод статистики базы CVE"""
    print("\n" + "=" * 70)
    print("CVE DATABASE STATISTICS")
    print("=" * 70)

    print(f"\nTotal CVE entries: {stats.get('total_cves', 0):,}")
    print(f"CVE with known exploits: {stats.get('cves_with_exploits', 0):,}")

    print("\nCVSS v3 Severity Distribution:")
    cvss_dist = stats.get('cvss_v3_distribution', {})
    print(f"  Critical (9.0+): {cvss_dist.get('critical', 0):,}")
    print(f"  High (7.0-8.9): {cvss_dist.get('high', 0):,}")
    print(f"  Medium (4.0-6.9): {cvss_dist.get('medium', 0):,}")
    print(f"  Low (0.1-3.9): {cvss_dist.get('low', 0):,}")

    print("\nTop 10 Products by CVE count:")
    for product in stats.get('top_products', []):
        print(f"  {product['product']}: {product['count']:,}")

    print("\nRecent CVE publications:")
    for cve in stats.get('recent_cves', []):
        print(f"  {cve['cve_id']} - {cve['published']}")

    print("\n" + "=" * 70)


def main():
    """Главная функция для демонстрации"""
    import sys

    print("\n" + "=" * 70)
    print("ENHANCED CVE-BASED VULNERABILITY SCANNER")
    print("with Automatic Database Updates")
    print("=" * 70)

    # Инициализация базы данных CVE
    print("\nInitializing CVE database...")
    cve_db = CVEDatabase()

    # Проверка обновлений
    if len(sys.argv) > 1 and sys.argv[1] == "--update":
        print("Updating CVE database from all sources...")
        cve_db.update_all_sources(force=True)
        sys.exit(0)

    # Проверка необходимости обновления
    print("Checking for database updates...")
    cve_db.update_all_sources()

    # Показать статистику
    stats = cve_db.get_cve_statistics()
    print_cve_statistics(stats)

    # Экспорт базы (опционально)
    if len(sys.argv) > 1 and sys.argv[1] == "--export":
        cve_db.export_to_json()
        print("\nDatabase exported to JSON file.")

    # Демонстрация сканирования
    print("\n" + "=" * 70)
    print("VULNERABILITY SCAN DEMO")
    print("=" * 70)

    scanner = EnhancedVulnerabilityScanner(cve_db)

    # Тестовые службы для сканирования
    test_services = [
        ("Samba", "4.5.0"),
        ("OpenSSH", "7.2"),
        ("Apache HTTP Server", "2.4.49"),
        ("Nginx", "1.18.0"),
        ("MySQL", "5.7.0"),
        ("vsFTPd", "2.3.4"),
        ("Redis", "6.0.0")
    ]

    for service_name, version in test_services:
        print(f"\nScanning {service_name} {version}...")
        results = scanner.scan_service(service_name, version)

        if results['cves_found'] > 0:
            print(f"  Found {results['cves_found']} vulnerabilities")
            print(f"  Critical: {results['critical_cves']}, High: {results['high_cves']}")

            # Показать топ 3 уязвимости
            for vuln in results['vulnerabilities'][:3]:
                exploit_info = " [EXPLOIT AVAILABLE]" if vuln['exploit_available'] else ""
                print(f"    {vuln['cve_id']} - {vuln['severity']} ({vuln['cvss_score']}){exploit_info}")
        else:
            print(f"  No vulnerabilities found")

    # Очистка старых записей (если нужно)
    if len(sys.argv) > 1 and sys.argv[1] == "--cleanup":
        print("\nCleaning up old CVE entries...")
        cve_db.cleanup_old_entries(days_old=365)

    print("\n" + "=" * 70)
    print("Scan complete!")
    print("=" * 70 + "\n")


if __name__ == "__main__":
    main()#!/usr/bin/env python3
"""
Enhanced Scanner-VS with Automatic CVE Database Updates
Загрузка и обновление CVE из: NVD, Exploit-DB, GitHub Security Advisories
"""

import json
import sqlite3
import requests
import xml.etree.ElementTree as ET
import csv
import gzip
import hashlib
import os
import time
import datetime
from dataclasses import dataclass, asdict
from enum import Enum
from typing import List, Dict, Optional, Tuple, Set
import threading
import queue
from concurrent.futures import ThreadPoolExecutor, as_completed
import logging
from pathlib import Path
import re

# Настройка логирования
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('cve_scanner.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class CVEStatus(Enum):
    """Статусы CVE"""
    PUBLIC = "PUBLIC"
    REJECTED = "REJECTED"
    DISPUTED = "DISPUTED"

@dataclass
class CVEEntry:
    """Структура для хранения информации о CVE"""
    cve_id: str
    description: str
    cvss_v3_score: Optional[float] = None
    cvss_v3_vector: Optional[str] = None
    cvss_v2_score: Optional[float] = None
    cvss_v2_vector: Optional[str] = None
    published_date: Optional[str] = None
    last_modified_date: Optional[str] = None
    status: CVEStatus = CVEStatus.PUBLIC
    vendors: List[str] = None
    products: List[str] = None
    versions: List[str] = None
    cwe_id: Optional[str] = None
    references: List[str] = None
    exploit_available: bool = False
    exploit_reference: Optional[str] = None

    def __post_init__(self):
        if self.vendors is None:
            self.vendors = []
        if self.products is None:
            self.products = []
        if self.versions is None:
            self.versions = []
        if self.references is None:
            self.references = []

    def matches_product(self, product_name: str, version: Optional[str] = None) -> bool:
        """Проверяет, затрагивает ли CVE указанный продукт"""
        # Нормализация названия продукта для сравнения
        normalized_product = product_name.lower().replace(" ", "_")

        for product in self.products:
            normalized_db_product = product.lower().replace(" ", "_")

            # Проверка совпадения по названию продукта
            if (normalized_db_product in normalized_product or
                normalized_product in normalized_db_product):

                # Если версия указана, проверяем её
                if version and self.versions:
                    # Упрощенная проверка версии (в реальности нужно парсить диапазоны)
                    for ver_pattern in self.versions:
                        if version in ver_pattern or ver_pattern in version:
                            return True
                    # Если нет информации о версиях в CVE, считаем что подходит
                    if all(not v.strip() for v in self.versions):
                        return True
                else:
                    return True
        return False

    def to_dict(self) -> Dict:
        """Конвертирует в словарь"""
        data = asdict(self)
        data['status'] = self.status.value
        return data

class CVEDatabase:
    """Управление базой данных CVE с автоматическим обновлением"""

    def __init__(self, db_path: str = "cve_database.db"):
        self.db_path = db_path
        self.last_update_file = "last_update.json"
        self.sources_config = {
            'nvd': {
                'enabled': True,
                'base_url': 'https://nvd.nist.gov/feeds/json/cve/1.1/',
                'files': ['nvdcve-1.1-recent.json.gz',
                         'nvdcve-1.1-2024.json.gz',
                         'nvdcve-1.1-2023.json.gz'],
                'update_frequency': 86400  # 24 часа
            },
            'exploit_db': {
                'enabled': True,
                'files_csv': 'https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv',
                'update_frequency': 86400
            },
            'github_advisories': {
                'enabled': True,
                'api_url': 'https://api.github.com/advisories',
                'update_frequency': 43200  # 12 часов
            }
        }
        self.init_database()

    def init_database(self):
        """Инициализация базы данных SQLite"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Таблица CVE
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cve_entries (
                cve_id TEXT PRIMARY KEY,
                description TEXT,
                cvss_v3_score REAL,
                cvss_v3_vector TEXT,
                cvss_v2_score REAL,
                cvss_v2_vector TEXT,
                published_date TEXT,
                last_modified_date TEXT,
                status TEXT,
                cwe_id TEXT,
                exploit_available BOOLEAN DEFAULT 0,
                exploit_reference TEXT,
                last_updated TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')

        # Таблица продуктов/вендоров для CVE
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cve_products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT,
                vendor TEXT,
                product TEXT,
                version TEXT,
                FOREIGN KEY (cve_id) REFERENCES cve_entries(cve_id) ON DELETE CASCADE
            )
        ''')

        # Таблица ссылок
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cve_references (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT,
                url TEXT,
                FOREIGN KEY (cve_id) REFERENCES cve_entries(cve_id) ON DELETE CASCADE
            )
        ''')

        # Таблица метрик (для статистики)
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS cve_metrics (
                cve_id TEXT,
                metric_type TEXT,
                metric_value REAL,
                FOREIGN KEY (cve_id) REFERENCES cve_entries(cve_id) ON DELETE CASCADE
            )
        ''')

        # Индексы для ускорения поиска
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_products ON cve_products(product)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_vendors ON cve_products(vendor)')
        cursor.execute('CREATE INDEX IF NOT EXISTS idx_cvss_score ON cve_entries(cvss_v3_score)')

        conn.commit()
        conn.close()
        logger.info(f"База данных CVE инициализирована: {self.db_path}")

    def get_last_update_time(self, source: str) -> Optional[float]:
        """Получение времени последнего обновления для источника"""
        try:
            with open(self.last_update_file, 'r') as f:
                data = json.load(f)
                return data.get(source, {}).get('timestamp')
        except FileNotFoundError:
            return None

    def set_last_update_time(self, source: str):
        """Обновление времени последнего обновления"""
        data = {}
        try:
            with open(self.last_update_file, 'r') as f:
                data = json.load(f)
        except FileNotFoundError:
            pass

        data[source] = {
            'timestamp': time.time(),
            'datetime': datetime.datetime.now().isoformat()
        }

        with open(self.last_update_file, 'w') as f:
            json.dump(data, f, indent=2)

    def should_update(self, source: str) -> bool:
        """Проверка необходимости обновления"""
        last_update = self.get_last_update_time(source)
        if last_update is None:
            return True

        update_freq = self.sources_config[source]['update_frequency']
        return time.time() - last_update > update_freq

    def update_all_sources(self, force: bool = False):
        """Обновление всех источников CVE"""
        logger.info("Запуск обновления базы CVE...")

        if force or self.should_update('nvd'):
            logger.info("Обновление из NVD...")
            self.update_from_nvd()

        if force or self.should_update('exploit_db'):
            logger.info("Обновление из Exploit-DB...")
            self.update_from_exploit_db()

        if force or self.should_update('github_advisories'):
            logger.info("Обновление из GitHub Security Advisories...")
            self.update_from_github_advisories()

        logger.info("Обновление базы CVE завершено")

    def update_from_nvd(self):
        """Загрузка CVE из National Vulnerability Database (NVD)"""
        try:
            # Загрузка последних обновлений
            base_url = self.sources_config['nvd']['base_url']
            files = self.sources_config['nvd']['files']

            for file_name in files:
                url = f"{base_url}{file_name}"
                logger.info(f"Загрузка {url}...")

                response = requests.get(url, stream=True, timeout=30)
                if response.status_code == 200:
                    # Сохранение временного файла
                    temp_file = f"temp_{file_name}"
                    with open(temp_file, 'wb') as f:
                        for chunk in response.iter_content(chunk_size=8192):
                            f.write(chunk)

                    # Распаковка и парсинг
                    self.parse_nvd_json_gz(temp_file)

                    # Удаление временного файла
                    os.remove(temp_file)
                else:
                    logger.warning(f"Не удалось загрузить {url}: {response.status_code}")

            self.set_last_update_time('nvd')

        except Exception as e:
            logger.error(f"Ошибка при обновлении из NVD: {e}")

    def parse_nvd_json_gz(self, file_path: str):
        """Парсинг JSON файла NVD"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        try:
            # Распаковка
            with gzip.open(file_path, 'rt', encoding='utf-8') as f:
                data = json.load(f)

            cve_items = data.get('CVE_Items', [])
            logger.info(f"Обработка {len(cve_items)} записей из NVD")

            for item in cve_items:
                try:
                    cve_data = self.extract_cve_from_nvd_item(item)
                    if cve_data:
                        self.save_cve_to_db(cve_data, cursor)
                except Exception as e:
                    logger.error(f"Ошибка обработки CVE: {e}")
                    continue

            conn.commit()

        except Exception as e:
            logger.error(f"Ошибка парсинга файла NVD: {e}")
            conn.rollback()
        finally:
            conn.close()

    def extract_cve_from_nvd_item(self, item: Dict) -> Optional[CVEEntry]:
        """Извлечение информации о CVE из элемента NVD"""
        cve_info = item.get('cve', {})
        cve_id = cve_info.get('CVE_data_meta', {}).get('ID')

        if not cve_id:
            return None

        # Получение описания
        description = ""
        for desc in cve_info.get('description', {}).get('description_data', []):
            if desc.get('lang') == 'en':
                description = desc.get('value', '')
                break

        # Информация о метриках CVSS
        impact = item.get('impact', {})
        cvss_v3 = impact.get('baseMetricV3', {}).get('cvssV3', {})
        cvss_v2 = impact.get('baseMetricV2', {}).get('cvssV2', {})

        # Получение информации о продуктах
        vendors = []
        products = []
        versions = []

        configurations = item.get('configurations', {}).get('nodes', [])
        for config in configurations:
            for cpe_match in config.get('cpe_match', []):
                cpe_uri = cpe_match.get('cpe23Uri', '')
                # Парсинг CPE URI: cpe:2.3:a:microsoft:windows:10:-:*:*:*:*:*:*
                parts = cpe_uri.split(':')
                if len(parts) >= 5:
                    vendors.append(parts[3])
                    products.append(parts[4])
                    versions.append(cpe_match.get('versionEndIncluding', '') or
                                  cpe_match.get('versionEndExcluding', '') or
                                  cpe_match.get('versionStartIncluding', ''))

        # CWE информация
        cwe_info = cve_info.get('problemtype', {}).get('problemtype_data', [])
        cwe_id = None
        if cwe_info and cwe_info[0].get('description'):
            for desc in cwe_info[0]['description']:
                if desc.get('lang') == 'en' and desc.get('value', '').startswith('CWE-'):
                    cwe_id = desc.get('value')
                    break

        # Ссылки
        references = []
        for ref in cve_info.get('references', {}).get('reference_data', []):
            references.append(ref.get('url', ''))

        return CVEEntry(
            cve_id=cve_id,
            description=description,
            cvss_v3_score=cvss_v3.get('baseScore'),
            cvss_v3_vector=cvss_v3.get('vectorString'),
            cvss_v2_score=cvss_v2.get('baseScore'),
            cvss_v2_vector=cvss_v2.get('vectorString'),
            published_date=item.get('publishedDate'),
            last_modified_date=item.get('lastModifiedDate'),
            vendors=vendors,
            products=products,
            versions=versions,
            cwe_id=cwe_id,
            references=references,
            exploit_available=False  # Будет обновлено из Exploit-DB
        )

    def update_from_exploit_db(self):
        """Загрузка информации об эксплойтах из Exploit-DB"""
        try:
            url = self.sources_config['exploit_db']['files_csv']
            logger.info(f"Загрузка Exploit-DB CSV из {url}...")

            response = requests.get(url, timeout=30)
            if response.status_code == 200:
                # Парсинг CSV
                csv_data = response.text.splitlines()
                csv_reader = csv.reader(csv_data)

                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                # Пропускаем заголовок
                next(csv_reader)

                exploit_count = 0
                for row in csv_reader:
                    if len(row) >= 4:
                        exploit_id = row[0]
                        description = row[2]
                        author = row[3]

                        # Поиск CVE ID в описании
                        cve_matches = re.findall(r'CVE-\d{4}-\d{4,7}', description)

                        for cve_id in cve_matches:
                            # Обновляем запись CVE, отмечая наличие эксплойта
                            cursor.execute('''
                                UPDATE cve_entries 
                                SET exploit_available = 1, 
                                    exploit_reference = ?
                                WHERE cve_id = ?
                            ''', (f"https://www.exploit-db.com/exploits/{exploit_id}", cve_id))

                            if cursor.rowcount > 0:
                                exploit_count += 1

                conn.commit()
                conn.close()

                logger.info(f"Обновлено {exploit_count} CVE с информацией об эксплойтах")
                self.set_last_update_time('exploit_db')

            else:
                logger.warning(f"Не удалось загрузить Exploit-DB: {response.status_code}")

        except Exception as e:
            logger.error(f"Ошибка при обновлении из Exploit-DB: {e}")

    def update_from_github_advisories(self):
        """Загрузка информации из GitHub Security Advisories"""
        try:
            url = self.sources_config['github_advisories']['api_url']
            logger.info("Загрузка GitHub Security Advisories...")

            # GitHub API требует токен для частых запросов
            headers = {}
            github_token = os.getenv('GITHUB_TOKEN')
            if github_token:
                headers['Authorization'] = f'token {github_token}'

            response = requests.get(url, headers=headers, timeout=30)
            if response.status_code == 200:
                advisories = response.json()

                conn = sqlite3.connect(self.db_path)
                cursor = conn.cursor()

                for advisory in advisories:
                    try:
                        cve_id = advisory.get('cve_id')
                        if not cve_id:
                            continue

                        # Проверяем, есть ли уже такая CVE
                        cursor.execute('SELECT 1 FROM cve_entries WHERE cve_id = ?', (cve_id,))
                        if cursor.fetchone():
                            # Обновляем существующую запись
                            cursor.execute('''
                                UPDATE cve_entries 
                                SET last_modified_date = ?,
                                    description = COALESCE(description, ?)
                                WHERE cve_id = ?
                            ''', (
                                advisory.get('updated_at'),
                                advisory.get('description', ''),
                                cve_id
                            ))

                        # Добавляем ссылку на GitHub Advisory
                        ghsa_id = advisory.get('ghsa_id')
                        if ghsa_id:
                            cursor.execute('''
                                INSERT OR REPLACE INTO cve_references (cve_id, url)
                                VALUES (?, ?)
                            ''', (cve_id, f"https://github.com/advisories/{ghsa_id}"))

                    except Exception as e:
                        logger.error(f"Ошибка обработки advisory: {e}")
                        continue

                conn.commit()
                conn.close()

                self.set_last_update_time('github_advisories')

            else:
                logger.warning(f"GitHub API вернул статус {response.status_code}")

        except Exception as e:
            logger.error(f"Ошибка при обновлении из GitHub Advisories: {e}")

    def save_cve_to_db(self, cve: CVEEntry, cursor):
        """Сохранение CVE в базу данных"""
        try:
            # Вставка основной информации
            cursor.execute('''
                INSERT OR REPLACE INTO cve_entries 
                (cve_id, description, cvss_v3_score, cvss_v3_vector, 
                 cvss_v2_score, cvss_v2_vector, published_date, 
                 last_modified_date, status, cwe_id, exploit_available, exploit_reference)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                cve.cve_id,
                cve.description,
                cve.cvss_v3_score,
                cve.cvss_v3_vector,
                cve.cvss_v2_score,
                cve.cvss_v2_vector,
                cve.published_date,
                cve.last_modified_date,
                cve.status.value,
                cve.cwe_id,
                cve.exploit_available,
                cve.exploit_reference
            ))

            # Удаление старых записей о продуктах
            cursor.execute('DELETE FROM cve_products WHERE cve_id = ?', (cve.cve_id,))

            # Добавление информации о продуктах
            for vendor, product, version in zip(cve.vendors, cve.products, cve.versions):
                cursor.execute('''
                    INSERT INTO cve_products (cve_id, vendor, product, version)
                    VALUES (?, ?, ?, ?)
                ''', (cve.cve_id, vendor, product, version))

            # Удаление старых ссылок
            cursor.execute('DELETE FROM cve_references WHERE cve_id = ?', (cve.cve_id,))

            # Добавление ссылок
            for url in cve.references:
                cursor.execute('''
                    INSERT INTO cve_references (cve_id, url)
                    VALUES (?, ?)
                ''', (cve.cve_id, url))

        except Exception as e:
            logger.error(f"Ошибка сохранения CVE {cve.cve_id}: {e}")
            raise

    def search_cve_by_product(self, product_name: str, version: Optional[str] = None) -> List[CVEEntry]:
        """Поиск CVE по продукту и версии"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        results = []

        try:
            # Поиск точных совпадений по продукту
            query = '''
                SELECT DISTINCT e.* 
                FROM cve_entries e
                JOIN cve_products p ON e.cve_id = p.cve_id
                WHERE LOWER(p.product) LIKE LOWER(?)
            '''
            params = [f'%{product_name}%']

            if version:
                query += ' AND (p.version = ? OR p.version = ? OR p.version LIKE ?)'
                params.extend(['', '.*', f'%{version}%'])

            query += ' ORDER BY e.cvss_v3_score DESC NULLS LAST, e.published_date DESC'

            cursor.execute(query, params)

            for row in cursor.fetchall():
                # Получение информации о продуктах
                cursor.execute('''
                    SELECT vendor, product, version 
                    FROM cve_products 
                    WHERE cve_id = ?
                ''', (row['cve_id'],))

                products_data = cursor.fetchall()
                vendors = [p['vendor'] for p in products_data]
                products = [p['product'] for p in products_data]
                versions = [p['version'] for p in products_data]

                # Получение ссылок
                cursor.execute('''
                    SELECT url 
                    FROM cve_references 
                    WHERE cve_id = ?
                ''', (row['cve_id'],))

                references = [r['url'] for r in cursor.fetchall()]

                cve_entry = CVEEntry(
                    cve_id=row['cve_id'],
                    description=row['description'],
                    cvss_v3_score=row['cvss_v3_score'],
                    cvss_v3_vector=row['cvss_v3_vector'],
                    cvss_v2_score=row['cvss_v2_score'],
                    cvss_v2_vector=row['cvss_v2_vector'],
                    published_date=row['published_date'],
                    last_modified_date=row['last_modified_date'],
                    status=CVEStatus(row['status']),
                    vendors=vendors,
                    products=products,
                    versions=versions,
                    cwe_id=row['cwe_id'],
                    references=references,
                    exploit_available=bool(row['exploit_available']),
                    exploit_reference=row['exploit_reference']
                )

                results.append(cve_entry)

        except Exception as e:
            logger.error(f"Ошибка поиска CVE: {e}")
        finally:
            conn.close()

        return results

    def get_cve_statistics(self) -> Dict:
        """Получение статистики по базе CVE"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        stats = {}

        try:
            # Общее количество CVE
            cursor.execute('SELECT COUNT(*) FROM cve_entries')
            stats['total_cves'] = cursor.fetchone()[0]

            # CVE с эксплойтами
            cursor.execute('SELECT COUNT(*) FROM cve_entries WHERE exploit_available = 1')
            stats['cves_with_exploits'] = cursor.fetchone()[0]

            # Распределение по CVSS v3
            cursor.execute('''
                SELECT 
                    SUM(CASE WHEN cvss_v3_score >= 9.0 THEN 1 ELSE 0 END) as critical,
                    SUM(CASE WHEN cvss_v3_score >= 7.0 AND cvss_v3_score < 9.0 THEN 1 ELSE 0 END) as high,
                    SUM(CASE WHEN cvss_v3_score >= 4.0 AND cvss_v3_score < 7.0 THEN 1 ELSE 0 END) as medium,
                    SUM(CASE WHEN cvss_v3_score < 4.0 THEN 1 ELSE 0 END) as low
                FROM cve_entries
                WHERE cvss_v3_score IS NOT NULL
            ''')

            cvss_counts = cursor.fetchone()
            stats['cvss_v3_distribution'] = {
                'critical': cvss_counts[0] or 0,
                'high': cvss_counts[1] or 0,
                'medium': cvss_counts[2] or 0,
                'low': cvss_counts[3] or 0
            }

            # Топ 10 продуктов по количеству CVE
            cursor.execute('''
                SELECT product, COUNT(*) as count 
                FROM cve_products 
                WHERE product != ''
                GROUP BY product 
                ORDER BY count DESC 
                LIMIT 10
            ''')

            stats['top_products'] = [{'product': row[0], 'count': row[1]} for row in cursor.fetchall()]

            # Последние обновления
            cursor.execute('''
                SELECT cve_id, published_date 
                FROM cve_entries 
                ORDER BY published_date DESC 
                LIMIT 5
            ''')

            stats['recent_cves'] = [{'cve_id': row[0], 'published': row[1]} for row in cursor.fetchall()]

        except Exception as e:
            logger.error(f"Ошибка получения статистики: {e}")
        finally:
            conn.close()

        return stats

    def export_to_json(self, output_file: str = "cve_database_export.json"):
        """Экспорт базы CVE в JSON файл"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            # Получение всех CVE
            cursor.execute('SELECT * FROM cve_entries ORDER BY cve_id')
            cves = []

            for row in cursor.fetchall():
                cve_id = row['cve_id']

                # Получение продуктов
                cursor.execute('SELECT vendor, product, version FROM cve_products WHERE cve_id = ?', (cve_id,))
                products_data = cursor.fetchall()

                # Получение ссылок
                cursor.execute('SELECT url FROM cve_references WHERE cve_id = ?', (cve_id,))
                references = [r['url'] for r in cursor.fetchall()]

                cve_dict = dict(row)
                cve_dict['products'] = [dict(p) for p in products_data]
                cve_dict['references'] = references
                cves.append(cve_dict)

            # Экспорт в JSON
            with open(output_file, 'w', encoding='utf-8') as f:
                json.dump({
                    'export_date': datetime.datetime.now().isoformat(),
                    'total_cves': len(cves),
                    'cves': cves
                }, f, indent=2, default=str)

            conn.close()
            logger.info(f"База CVE экспортирована в {output_file} ({len(cves)} записей)")

        except Exception as e:
            logger.error(f"Ошибка экспорта: {e}")

    def cleanup_old_entries(self, days_old: int = 365):
        """Очистка старых записей CVE"""
        try:
            cutoff_date = (datetime.datetime.now() - datetime.timedelta(days=days_old)).isoformat()

            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Удаление старых записей
            cursor.execute('''
                DELETE FROM cve_entries 
                WHERE published_date < ? AND cvss_v3_score < 5.0
            ''', (cutoff_date,))

            deleted_count = cursor.rowcount
            conn.commit()
            conn.close()

            logger.info(f"Удалено {deleted_count} старых записей CVE")

        except Exception as e:
            logger.error(f"Ошибка очистки базы: {e}")



class EnhancedVulnerabilityScanner:
    """Улучшенный сканер с использованием базы CVE"""

    def __init__(self, cve_db: CVEDatabase):
        self.cve_db = cve_db
        self.service_detectors = {
            'Samba': self.detect_samba_vulnerabilities,
            'OpenSSH': self.detect_ssh_vulnerabilities,
            'Apache': self.detect_apache_vulnerabilities,
            'Nginx': self.detect_nginx_vulnerabilities,
            'MySQL': self.detect_mysql_vulnerabilities,
            'PostgreSQL': self.detect_postgresql_vulnerabilities,
            'FTP': self.detect_ftp_vulnerabilities,
            'Telnet': self.detect_telnet_vulnerabilities,
            'Redis': self.detect_redis_vulnerabilities,
            'MongoDB': self.detect_mongodb_vulnerabilities
        }

    def detect_samba_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Samba"""
        cves = self.cve_db.search_cve_by_product('samba', version)

        # Добавляем специфичные проверки для Samba
        filtered_cves = []
        for cve in cves:
            # Фильтруем только релевантные CVE для Samba
            if 'samba' in cve.products or any('smb' in p.lower() for p in cve.products):
                filtered_cves.append(cve)

        return filtered_cves

    def detect_ssh_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей SSH"""
        cves = self.cve_db.search_cve_by_product('openssh', version)
        cves += self.cve_db.search_cve_by_product('ssh', version)

        # Уникальные CVE
        unique_cves = {}
        for cve in cves:
            unique_cves[cve.cve_id] = cve

        return list(unique_cves.values())

    def detect_apache_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Apache"""
        cves = self.cve_db.search_cve_by_product('apache', version)
        cves += self.cve_db.search_cve_by_product('httpd', version)
        cves += self.cve_db.search_cve_by_product('http_server', version)

        unique_cves = {}
        for cve in cves:
            unique_cves[cve.cve_id] = cve

        return list(unique_cves.values())

    def detect_nginx_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Nginx"""
        return self.cve_db.search_cve_by_product('nginx', version)

    def detect_mysql_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей MySQL"""
        cves = self.cve_db.search_cve_by_product('mysql', version)
        cves += self.cve_db.search_cve_by_product('mariadb', version)

        unique_cves = {}
        for cve in cves:
            unique_cves[cve.cve_id] = cve

        return list(unique_cves.values())

    def detect_postgresql_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей PostgreSQL"""
        return self.cve_db.search_cve_by_product('postgresql', version)

    def detect_ftp_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей FTP серверов"""
        cves = self.cve_db.search_cve_by_product('vsftpd', version)
        cves += self.cve_db.search_cve_by_product('proftpd', version)
        cves += self.cve_db.search_cve_by_product('pure-ftpd', version)

        unique_cves = {}
        for cve in cves:
            unique_cves[cve.cve_id] = cve

        return list(unique_cves.values())

    def detect_telnet_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Telnet"""
        return self.cve_db.search_cve_by_product('telnet', version)

    def detect_redis_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей Redis"""
        return self.cve_db.search_cve_by_product('redis', version)

    def detect_mongodb_vulnerabilities(self, version: str) -> List[CVEEntry]:
        """Поиск уязвимостей MongoDB"""
        return self.cve_db.search_cve_by_product('mongodb', version)

    def scan_service(self, service_name: str, version: str) -> Dict:
        """Сканирование службы на уязвимости"""
        results = {
            'service': service_name,
            'version': version,
            'cves_found': 0,
            'critical_cves': 0,
            'high_cves': 0,
            'vulnerabilities': []
        }

        # Определяем тип службы
        detected_service = None
        for service_key in self.service_detectors:
            if service_key.lower() in service_name.lower():
                detected_service = service_key
                break

        if detected_service:
            # Получаем уязвимости для службы
            cves = self.service_detectors[detected_service](version)

            for cve in cves:
                severity = self._get_severity_from_cvss(cve.cvss_v3_score or cve.cvss_v2_score)

                vulnerability = {
                    'cve_id': cve.cve_id,
                    'description': cve.description[:200] + '...' if len(cve.description) > 200 else cve.description,
                    'cvss_score': cve.cvss_v3_score or cve.cvss_v2_score,
                    'severity': severity,
                    'exploit_available': cve.exploit_available,
                    'references': cve.references[:3]  # Первые 3 ссылки
                }

                results['vulnerabilities'].append(vulnerability)
                results['cves_found'] += 1

                if severity == 'CRITICAL':
                    results['critical_cves'] += 1
                elif severity == 'HIGH':
                    results['high_cves'] += 1

        return results

    def _get_severity_from_cvss(self, score: Optional[float]) -> str:
        """Определение критичности по CVSS score"""
        if score is None:
            return 'UNKNOWN'

        if score >= 9.0:
            return 'CRITICAL'
        elif score >= 7.0:
            return 'HIGH'
        elif score >= 4.0:
            return 'MEDIUM'
        elif score >= 0.1:
            return 'LOW'
        else:
            return 'NONE'

def print_cve_statistics(stats: Dict):
    """Вывод статистики базы CVE"""
    print("\n" + "="*70)
    print("CVE DATABASE STATISTICS")
    print("="*70)

    print(f"\nTotal CVE entries: {stats.get('total_cves', 0):,}")
    print(f"CVE with known exploits: {stats.get('cves_with_exploits', 0):,}")

    print("\nCVSS v3 Severity Distribution:")
    cvss_dist = stats.get('cvss_v3_distribution', {})
    print(f"  Critical (9.0+): {cvss_dist.get('critical', 0):,}")
    print(f"  High (7.0-8.9): {cvss_dist.get('high', 0):,}")
    print(f"  Medium (4.0-6.9): {cvss_dist.get('medium', 0):,}")
    print(f"  Low (0.1-3.9): {cvss_dist.get('low', 0):,}")

    print("\nTop 10 Products by CVE count:")
    for product in stats.get('top_products', []):
        print(f"  {product['product']}: {product['count']:,}")

    print("\nRecent CVE publications:")
    for cve in stats.get('recent_cves', []):
        print(f"  {cve['cve_id']} - {cve['published']}")

    print("\n" + "="*70)

def main():
    """Главная функция для демонстрации"""
    import sys

    print("\n" + "="*70)
    print("ENHANCED CVE-BASED VULNERABILITY SCANNER")
    print("with Automatic Database Updates")
    print("="*70)

    # Инициализация базы данных CVE
    print("\nInitializing CVE database...")
    cve_db = CVEDatabase()

    # Проверка обновлений
    if len(sys.argv) > 1 and sys.argv[1] == "--update":
        print("Updating CVE database from all sources...")
        cve_db.update_all_sources(force=True)
        sys.exit(0)

    # Проверка необходимости обновления
    print("Checking for database updates...")
    cve_db.update_all_sources()

    # Показать статистику
    stats = cve_db.get_cve_statistics()
    print_cve_statistics(stats)

    # Экспорт базы (опционально)
    if len(sys.argv) > 1 and sys.argv[1] == "--export":
        cve_db.export_to_json()
        print("\nDatabase exported to JSON file.")

    # Демонстрация сканирования
    print("\n" + "="*70)
    print("VULNERABILITY SCAN DEMO")
    print("="*70)

    scanner = EnhancedVulnerabilityScanner(cve_db)

    # Тестовые службы для сканирования
    test_services = [
        ("Samba", "4.5.0"),
        ("OpenSSH", "7.2"),
        ("Apache HTTP Server", "2.4.49"),
        ("Nginx", "1.18.0"),
        ("MySQL", "5.7.0"),
        ("vsFTPd", "2.3.4"),
        ("Redis", "6.0.0")
    ]

    for service_name, version in test_services:
        print(f"\nScanning {service_name} {version}...")
        results = scanner.scan_service(service_name, version)

        if results['cves_found'] > 0:
            print(f"  Found {results['cves_found']} vulnerabilities")
            print(f"  Critical: {results['critical_cves']}, High: {results['high_cves']}")

            # Показать топ 3 уязвимости
            for vuln in results['vulnerabilities'][:3]:
                exploit_info = " [EXPLOIT AVAILABLE]" if vuln['exploit_available'] else ""
                print(f"    {vuln['cve_id']} - {vuln['severity']} ({vuln['cvss_score']}){exploit_info}")
        else:
            print(f"  No vulnerabilities found")

    # Очистка старых записей (если нужно)
    if len(sys.argv) > 1 and sys.argv[1] == "--cleanup":
        print("\nCleaning up old CVE entries...")
        cve_db.cleanup_old_entries(days_old=365)

    print("\n" + "="*70)
    print("Scan complete!")
    print("="*70 + "\n")

if __name__ == "__main__":
    main()