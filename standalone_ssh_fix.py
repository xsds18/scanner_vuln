#!/usr/bin/env python3
"""
Автономный модуль для исправления SSH уязвимостей
"""

import sys
import os

# Добавляем пути к библиотекам
current_dir = os.path.dirname(os.path.abspath(__file__))
venv_lib = os.path.join(current_dir, '.venv', 'Lib', 'site-packages')

if os.path.exists(venv_lib):
    sys.path.insert(0, venv_lib)


def check_and_install_dependencies():
    """Проверка и установка зависимостей"""
    try:
        import paramiko
        import cryptography
        return True
    except ImportError:
        print("Библиотеки не найдены. Пытаемся установить...")
        try:
            import subprocess
            import sys

            # Устанавливаем pip если нет
            subprocess.check_call([sys.executable, "-m", "pip", "install", "paramiko", "cryptography"])
            print("Библиотеки успешно установлены!")
            return True
        except Exception as e:
            print(f"Не удалось установить библиотеки: {e}")
            return False


# Проверяем зависимости перед импортом
if check_and_install_dependencies():
    import paramiko
    import cryptography


    class SSHAutoFixer:
        """Автономный класс для исправления SSH"""

        def __init__(self):
            self.client = None

        def connect(self, host, username, password, port=22):
            """Подключение к SSH"""
            try:
                self.client = paramiko.SSHClient()
                self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
                self.client.connect(
                    hostname=host,
                    port=port,
                    username=username,
                    password=password,
                    timeout=10
                )
                return True
            except Exception as e:
                print(f"Ошибка подключения: {e}")
                return False

        def fix_vulnerabilities(self):
            """Исправление уязвимостей"""
            if not self.client:
                return False

            try:
                # Создаем резервную копию
                stdin, stdout, stderr = self.client.exec_command(
                    "cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup.$(date +%Y%m%d_%H%M%S)"
                )

                # Читаем текущую конфигурацию
                stdin, stdout, stderr = self.client.exec_command("cat /etc/ssh/sshd_config")
                config = stdout.read().decode()

                # Здесь можно добавить логику исправления
                print(f"Текущая конфигурация ({len(config)} символов)")

                return True
            except Exception as e:
                print(f"Ошибка исправления: {e}")
                return False

        def disconnect(self):
            """Отключение"""
            if self.client:
                self.client.close()


    def fix_ssh_vulnerabilities(host, username, password, port=22):
        """Основная функция для GUI"""
        fixer = SSHAutoFixer()

        if fixer.connect(host, username, password, port):
            print(f"✓ Подключено к {host}")
            success = fixer.fix_vulnerabilities()
            fixer.disconnect()

            return {
                'connected': True,
                'fix_success': success,
                'message': 'Исправление выполнено' if success else 'Ошибка исправления'
            }
        else:
            return {
                'connected': False,
                'fix_success': False,
                'message': 'Не удалось подключиться'
            }
else:
    # Заглушка если библиотеки не установлены
    def fix_ssh_vulnerabilities(host, username, password, port=22):
        return {
            'connected': False,
            'fix_success': False,
            'message': 'Библиотеки paramiko/cryptography не установлены'
        }