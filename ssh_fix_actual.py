#!/usr/bin/env python3
"""
Практический модуль для РЕАЛЬНОГО исправления уязвимостей SSH
"""

import paramiko
import os
import re
import time
import tempfile
import sys
from typing import Dict, List, Tuple, Optional


class RealSSHFixer:
    """Класс для реального исправления SSH конфигурации"""

    def __init__(self, host: str, username: str, password: str, port: int = 22):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.client = None
        self.sftp = None

        # Безопасные алгоритмы
        self.SAFE_CIPHERS = [
            'chacha20-poly1305@openssh.com',
            'aes256-gcm@openssh.com',
            'aes128-gcm@openssh.com',
            'aes256-ctr',
            'aes192-ctr',
            'aes128-ctr'
        ]

    def connect(self) -> bool:
        """Подключение к SSH"""
        try:
            print(f"[+] Подключение к {self.host}:{self.port}...")
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=20,
                look_for_keys=False,
                allow_agent=False
            )

            # Проверяем подключение
            stdin, stdout, stderr = self.client.exec_command('whoami', timeout=5)
            user = stdout.read().decode().strip()

            if user == self.username:
                print(f"[+] Успешное подключение. Пользователь: {user}")
                return True
            return False

        except paramiko.AuthenticationException:
            print("[!] Ошибка аутентификации. Проверьте логин/пароль.")
            return False
        except Exception as e:
            print(f"[!] Ошибка подключения: {e}")
            return False

    def disconnect(self):
        """Отключение"""
        if self.sftp:
            try:
                self.sftp.close()
            except:
                pass
        if self.client:
            try:
                self.client.close()
            except:
                pass

    def execute(self, command: str, sudo: bool = False) -> Tuple[str, str]:
        """Выполнение команды"""
        try:
            if sudo:
                # Используем sudo с паролем
                full_cmd = f"echo '{self.password}' | sudo -S {command}"
            else:
                full_cmd = command

            stdin, stdout, stderr = self.client.exec_command(full_cmd, timeout=30)
            output = stdout.read().decode('utf-8', errors='ignore').strip()
            error = stderr.read().decode('utf-8', errors='ignore').strip()

            return output, error

        except Exception as e:
            return "", str(e)

    def get_sshd_config(self) -> str:
        """Получение sshd_config"""
        print("[+] Чтение конфигурации SSH...")

        # Пробуем разные пути
        paths = [
            '/etc/ssh/sshd_config',
            '/etc/sshd_config',
            '/usr/local/etc/ssh/sshd_config'
        ]

        for path in paths:
            output, error = self.execute(f"cat {path} 2>/dev/null")
            if output and not error:
                print(f"[+] Конфигурация прочитана из {path}")
                return output

        # Пробуем с sudo
        for path in paths:
            output, error = self.execute(f"cat {path} 2>/dev/null", sudo=True)
            if output and "Permission denied" not in error:
                print(f"[+] Конфигурация прочитана из {path} (с sudo)")
                return output

        print("[!] Не удалось прочитать sshd_config")
        return ""

    def analyze_ciphers(self, config: str) -> Tuple[List[str], List[str]]:
        """Анализ шифров в конфигурации"""
        safe_ciphers = []
        weak_ciphers = []

        # Ищем строку с шифрами
        lines = config.split('\n')
        cipher_line = None

        for line in lines:
            if line.strip().lower().startswith('ciphers'):
                cipher_line = line
                break

        if not cipher_line:
            print("[+] Строка 'Ciphers' не найдена, будет добавлена")
            return [], []

        # Извлекаем шифры
        match = re.search(r'ciphers\s+(.+)', cipher_line, re.IGNORECASE)
        if match:
            ciphers = [c.strip().lower() for c in match.group(1).split(',')]

            # Определяем слабые шифры
            weak_patterns = ['3des', 'cbc', 'des', 'arcfour', 'blowfish', 'cast']

            for cipher in ciphers:
                is_weak = any(pattern in cipher for pattern in weak_patterns)
                if is_weak:
                    weak_ciphers.append(cipher)
                else:
                    safe_ciphers.append(cipher)

        return safe_ciphers, weak_ciphers

    def fix_ciphers(self, config: str) -> Tuple[str, bool]:
        """Исправление строки с шифрами"""
        print("[+] Исправление шифров...")

        lines = config.split('\n')
        new_lines = []
        cipher_found = False
        changes_made = False

        for line in lines:
            original_line = line
            line_lower = line.strip().lower()

            if line_lower.startswith('ciphers'):
                cipher_found = True

                # Проверяем, есть ли слабые шифры
                safe_ciphers, weak_ciphers = self.analyze_ciphers(config)

                if weak_ciphers:
                    # Заменяем на безопасные
                    new_line = f"Ciphers {','.join(self.SAFE_CIPHERS)}"
                    new_lines.append(new_line)
                    print(f"[+] Заменены шифры: {original_line} -> {new_line}")
                    changes_made = True
                else:
                    # Шифры уже безопасные
                    new_lines.append(line)
                    print("[+] Шифры уже безопасные")
            else:
                new_lines.append(line)

        # Если строка Ciphers не найдена, добавляем
        if not cipher_found:
            new_lines.append("")
            new_lines.append("# Безопасные шифры добавлены автоматически")
            new_lines.append(f"Ciphers {','.join(self.SAFE_CIPHERS)}")
            print("[+] Добавлена строка с безопасными шифрами")
            changes_made = True

        return '\n'.join(new_lines), changes_made

    def backup_config(self) -> bool:
        """Создание резервной копии"""
        try:
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            backup_cmd = f"cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup_{timestamp}"

            output, error = self.execute(backup_cmd, sudo=True)

            if error and "Permission denied" in error:
                # Пробуем альтернативный способ
                backup_cmd = f"cat /etc/ssh/sshd_config > /etc/ssh/sshd_config.backup_{timestamp}"
                output, error = self.execute(backup_cmd, sudo=True)

            # Проверяем создание
            check_cmd = f"ls -la /etc/ssh/sshd_config.backup_* | tail -1"
            output, error = self.execute(check_cmd)

            if output:
                print(f"[+] Создана резервная копия: {output.strip()}")
                return True
            return False

        except Exception as e:
            print(f"[!] Ошибка создания бэкапа: {e}")
            return False

    def upload_config(self, new_config: str) -> bool:
        """Загрузка новой конфигурации"""
        try:
            print("[+] Загрузка новой конфигурации...")

            # Создаем временный файл локально
            with tempfile.NamedTemporaryFile(mode='w', suffix='.tmp', delete=False) as f:
                f.write(new_config)
                local_path = f.name

            try:
                # Открываем SFTP
                self.sftp = self.client.open_sftp()

                # Загружаем во временный файл на сервере
                remote_temp = '/tmp/sshd_config_new'
                self.sftp.put(local_path, remote_temp)

                # Копируем на место с правильными правами
                commands = [
                    f"cp {remote_temp} /etc/ssh/sshd_config",
                    f"cat {remote_temp} > /etc/ssh/sshd_config",
                    f"dd if={remote_temp} of=/etc/ssh/sshd_config"
                ]

                success = False
                for cmd in commands:
                    output, error = self.execute(cmd, sudo=True)
                    if not error or "Permission denied" not in error:
                        success = True
                        break

                if success:
                    # Устанавливаем права
                    self.execute("chmod 600 /etc/ssh/sshd_config", sudo=True)
                    self.execute("chown root:root /etc/ssh/sshd_config", sudo=True)
                    print("[+] Новая конфигурация загружена")
                    return True
                else:
                    print("[!] Не удалось загрузить конфигурацию")
                    return False

            finally:
                if self.sftp:
                    self.sftp.close()
                os.unlink(local_path)

        except Exception as e:
            print(f"[!] Ошибка загрузки: {e}")
            return False

    def restart_sshd(self) -> bool:
        """Перезапуск SSH сервиса"""
        print("[+] Перезапуск SSH сервиса...")

        restart_commands = [
            "systemctl restart sshd",
            "service sshd restart",
            "/etc/init.d/sshd restart",
            "/etc/init.d/ssh restart"
        ]

        for cmd in restart_commands:
            # Проверяем доступность команды
            check_cmd = f"which {cmd.split()[0]} 2>/dev/null"
            output, error = self.execute(check_cmd)

            if output:
                print(f"[+] Используем команду: {cmd}")
                output, error = self.execute(cmd, sudo=True)

                if not error or "Failed to restart" not in error:
                    # Даем время на перезапуск
                    time.sleep(3)

                    # Проверяем статус
                    status_cmd = "ps aux | grep sshd | grep -v grep"
                    output, error = self.execute(status_cmd)

                    if output:
                        print("[+] SSH сервис перезапущен")
                        return True

        print("[!] Не удалось перезапустить SSH сервис")
        return False

    def verify_fix(self) -> bool:
        """Проверка исправления"""
        print("[+] Проверка исправления...")

        # Получаем обновленную конфигурацию
        new_config = self.get_sshd_config()
        if not new_config:
            return False

        # Анализируем шифры
        safe_ciphers, weak_ciphers = self.analyze_ciphers(new_config)

        if weak_ciphers:
            print(f"[!] Слабые шифры все еще присутствуют: {weak_ciphers}")
            return False

        print("[+] Исправление успешно!")
        return True

    def fix(self) -> Dict:
        """Основная функция исправления"""
        results = {
            'connected': False,
            'config_read': False,
            'backup_created': False,
            'changes_made': False,
            'config_uploaded': False,
            'service_restarted': False,
            'fix_verified': False,
            'error': None
        }

        try:
            # 1. Подключение
            if not self.connect():
                results['error'] = "Не удалось подключиться"
                return results
            results['connected'] = True

            # 2. Чтение конфигурации
            config = self.get_sshd_config()
            if not config:
                results['error'] = "Не удалось прочитать конфигурацию"
                return results
            results['config_read'] = True

            # 3. Анализ текущих шифров
            safe_ciphers, weak_ciphers = self.analyze_ciphers(config)
            print(f"[+] Найдено безопасных шифров: {len(safe_ciphers)}")
            print(f"[+] Найдено слабых шифров: {len(weak_ciphers)}")

            if weak_ciphers:
                print(f"[+] Слабые шифры: {', '.join(weak_ciphers)}")
            else:
                print("[+] Слабые шифры не найдены")
                results['fix_verified'] = True
                return results

            # 4. Создание резервной копии
            if self.backup_config():
                results['backup_created'] = True

            # 5. Исправление конфигурации
            new_config, changes_made = self.fix_ciphers(config)
            if not changes_made:
                results['error'] = "Изменения не требуются"
                return results
            results['changes_made'] = True

            # 6. Загрузка новой конфигурации
            if self.upload_config(new_config):
                results['config_uploaded'] = True
            else:
                results['error'] = "Не удалось загрузить конфигурацию"
                return results

            # 7. Перезапуск сервиса
            if self.restart_sshd():
                results['service_restarted'] = True
            else:
                print("[!] Предупреждение: не удалось перезапустить сервис")

            # 8. Проверка
            time.sleep(2)
            if self.verify_fix():
                results['fix_verified'] = True

            return results

        except Exception as e:
            results['error'] = str(e)
            return results

        finally:
            self.disconnect()


def fix_ssh_vulnerabilities(host: str, username: str, password: str, port: int = 22) -> Dict:
    """Интерфейсная функция для GUI"""
    print("\n" + "=" * 60)
    print(f"ИСПРАВЛЕНИЕ УЯЗВИМОСТЕЙ SSH")
    print(f"Хост: {host}:{port}")
    print(f"Пользователь: {username}")
    print("=" * 60)

    fixer = RealSSHFixer(host, username, password, port)
    results = fixer.fix()

    print("\n" + "=" * 60)
    print("РЕЗУЛЬТАТЫ:")

    status_map = {
        'connected': 'Подключение',
        'config_read': 'Чтение конфигурации',
        'backup_created': 'Резервная копия',
        'changes_made': 'Изменения внесены',
        'config_uploaded': 'Конфигурация загружена',
        'service_restarted': 'Сервис перезапущен',
        'fix_verified': 'Исправление проверено'
    }

    for key, name in status_map.items():
        if key in results:
            status = "✓" if results[key] else "✗"
            print(f"  {status} {name}")

    if results.get('error'):
        print(f"\n[!] Ошибка: {results['error']}")

    if results.get('fix_verified'):
        print("\n✅ Уязвимости SSH успешно исправлены!")
    else:
        print("\n❌ Исправление не завершено")

    return results


if __name__ == "__main__":
    # Тестирование
    import getpass

    print("Тестирование исправления SSH")
    print("=" * 50)

    host = input("Хост (localhost): ").strip() or "localhost"
    username = input("Пользователь (root): ").strip() or "root"
    password = getpass.getpass("Пароль: ")
    port = input("Порт (22): ").strip()
    port = int(port) if port.isdigit() else 22

    results = fix_ssh_vulnerabilities(host, username, password, port)

    if results.get('fix_verified'):
        print("\n🎉 Успех! Конфигурация SSH исправлена.")