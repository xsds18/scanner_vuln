#!/usr/bin/env python3
"""
Главный файл запуска Network Vulnerability Scanner
Позволяет выбрать режим работы: GUI или консольный
"""

import sys

import os
from pathlib import Path


def print_banner():
    """Вывод баннера приложения"""
    banner = """
    ╔═══════════════════════════════════════════════════════════════╗
    ║                                                               ║
    ║   🔍 Network Vulnerability Scanner v3.0                       ║
    ║   📊 Система управления проектами и история сканирований      ║
    ║                                                               ║
    ║   Режимы работы:                                              ║
    ║   1. Графический интерфейс (GUI)                              ║
    ║   2. Консольный режим                                         ║
    ║   3. Обновление базы CVE                                      ║
    ║   4. Импорт/экспорт проектов                                  ║
    ║                                                               ║
    ╚═══════════════════════════════════════════════════════════════╝
    """
    print(banner)


def run_gui():
    """Запуск графического интерфейса"""
    try:
        from scaner_html import ScannerGUI
        print("Запуск графического интерфейса...")
        app = ScannerGUI()
        app.run()
    except ImportError as e:
        print(f"Ошибка импорта: {e}")
        print("Убедитесь, что все зависимости установлены:")
        print("pip install tkinter")
    except Exception as e:
        print(f"Ошибка запуска GUI: {e}")


def run_console():
    """Запуск консольной версии"""
    try:
        import scaner
        print("Запуск консольной версии...")
        scaner.main()
    except ImportError:
        print("Файл scaner.py не найден")
    except Exception as e:
        print(f"Ошибка запуска консольной версии: {e}")


def update_cve():
    """Обновление базы CVE"""
    try:
        import scaner
        print("Обновление базы CVE...")
        # Здесь можно добавить вызов функции обновления CVE
        print("Обновление базы CVE в консольной версии...")
        scaner.main()  # С флагом --update
    except ImportError:
        print("Не удалось обновить базу CVE")
    except Exception as e:
        print(f"Ошибка обновления CVE: {e}")


def import_export():
    """Импорт/экспорт проектов"""
    print("Функция импорта/экспорта проектов")
    print("Доступна только в графическом интерфейсе")
    input("Нажмите Enter для возврата в меню...")


def main():
    """Главная функция"""
    print_banner()

    while True:
        print("\n" + "=" * 60)
        print("Выберите режим работы:")
        print("  1. Графический интерфейс (GUI)")
        print("  2. Консольный режим")
        print("  3. Обновление базы CVE")
        print("  4. Импорт/экспорт проектов")
        print("  5. Выход")
        print("=" * 60)

        choice = input("Ваш выбор (1-5): ").strip()

        if choice == '1':
            run_gui()
        elif choice == '2':
            run_console()
        elif choice == '3':
            update_cve()
        elif choice == '4':
            import_export()
        elif choice == '5':
            print("Выход из программы.")
            sys.exit(0)
        else:
            print("Неверный выбор. Попробуйте снова.")


if __name__ == "__main__":
    # Проверяем, запущен ли скрипт с аргументами
    if len(sys.argv) > 1:
        if sys.argv[1] == "--gui":
            run_gui()
        elif sys.argv[1] == "--console":
            run_console()
        elif sys.argv[1] == "--update":
            update_cve()
        else:
            print(f"Неизвестный аргумент: {sys.argv[1]}")
            print("Использование:")
            print("  python main.py --gui      Запустить графический интерфейс")
            print("  python main.py --console  Запустить консольную версию")
            print("  python main.py --update   Обновить базу CVE")
    else:
        main()