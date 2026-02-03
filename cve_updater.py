#!/usr/bin/env python3
"""
Сервис автоматического обновления базы CVE
Работает как демон с периодическими обновлениями
"""

import time
import schedule
import logging
from datetime import datetime
from pathlib import Path
import sys

# Добавляем путь для импорта основного модуля
sys.path.append(str(Path(__file__).parent))

from enhanced_cve_scanner import CVEDatabase


class CVEAutoUpdater:
    """Автоматическое обновление базы CVE по расписанию"""

    def __init__(self, db_path: str = "cve_database.db"):
        self.cve_db = CVEDatabase(db_path)
        self.log_file = "cve_updater.log"

        # Настройка расширенного логирования
        self.setup_logging()

        # Расписание обновлений
        self.scheduler = schedule.Scheduler()

    def setup_logging(self):
        """Настройка логирования для демона"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.log_file, encoding='utf-8'),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)

    def update_task(self):
        """Задача обновления базы"""
        self.logger.info("Starting scheduled CVE database update...")
        try:
            self.cve_db.update_all_sources()
            stats = self.cve_db.get_cve_statistics()

            self.logger.info(f"Update completed. Total CVE: {stats['total_cves']:,}")
            self.logger.info(f"CVE with exploits: {stats['cves_with_exploits']:,}")

            # Экспорт после обновления (если нужно)
            export_file = f"cve_export_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            self.cve_db.export_to_json(export_file)

        except Exception as e:
            self.logger.error(f"Update failed: {e}")

    def cleanup_task(self):
        """Задача очистки старых записей"""
        self.logger.info("Starting database cleanup...")
        try:
            self.cve_db.cleanup_old_entries(days_old=365)
            self.logger.info("Cleanup completed")
        except Exception as e:
            self.logger.error(f"Cleanup failed: {e}")

    def setup_schedule(self):
        """Настройка расписания обновлений"""
        # Ежедневное обновление в 2:00 ночи
        self.scheduler.every().day.at("02:00").do(self.update_task)

        # Еженедельная очистка в воскресенье в 3:00
        self.scheduler.every().sunday.at("03:00").do(self.cleanup_task)

        # Тестовое обновление каждый час (для отладки)
        # self.scheduler.every().hour.do(self.update_task)

        self.logger.info("Scheduler setup complete")
        self.logger.info("Scheduled tasks:")
        for job in self.scheduler.jobs:
            self.logger.info(f"  - {job}")

    def run(self):
        """Запуск демона обновления"""
        self.logger.info("Starting CVE Auto-Updater Daemon...")
        self.logger.info("Press Ctrl+C to stop")

        self.setup_schedule()

        # Запускаем сразу первое обновление
        self.update_task()

        try:
            while True:
                self.scheduler.run_pending()
                time.sleep(60)  # Проверка каждую минуту
        except KeyboardInterrupt:
            self.logger.info("Shutting down CVE Auto-Updater...")
        except Exception as e:
            self.logger.error(f"Unexpected error: {e}")

    def run_once(self):
        """Однократный запуск обновления"""
        self.logger.info("Running one-time update...")
        self.update_task()
        self.cleanup_task()


def main():
    """Точка входа для демона обновления"""
    import argparse

    parser = argparse.ArgumentParser(description='CVE Database Auto-Updater')
    parser.add_argument('--mode', choices=['daemon', 'once'], default='daemon',
                        help='Run as daemon or one-time update')
    parser.add_argument('--db', default='cve_database.db',
                        help='Path to CVE database file')

    args = parser.parse_args()

    updater = CVEAutoUpdater(args.db)

    if args.mode == 'daemon':
        updater.run()
    else:
        updater.run_once()


if __name__ == "__main__":
    main()