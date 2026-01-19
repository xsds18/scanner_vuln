#!/usr/bin/env python3
"""
Практический модуль для исправления уязвимостей SSH
Реально изменяет файл /etc/ssh/sshd_config
"""

import paramiko
import os
import re
import time
import tempfile
from typing import Dict, List, Tuple, Optional
import sys


class SSHConfigFixer:
    """Класс для реального исправления конфигурации SSH"""

    # Безопасные алгоритмы шифрования (современные, без CBC и 3DES)
    SAFE_CIPHERS = [
        'chacha20-poly1305@openssh.com',
        'aes256-gcm@openssh.com',
        'aes128-gcm@openssh.com',
        'aes256-ctr',
        'aes192-ctr',
        'aes128-ctr'
    ]

    # Безопасные алгоритмы обмена ключами
    SAFE_KEX = [
        'curve25519-sha256',
        'curve25519-sha256@libssh.org',
        'diffie-hellman-group-exchange-sha256',
        'diffie-hellman-group16-sha512',
        'diffie-hellman-group18-sha512'
    ]

    # Безопасные MAC алгоритмы
    SAFE_MACS = [
        'hmac-sha2-512-etm@openssh.com',
        'hmac-sha2-256-etm@openssh.com',
        'umac-128-etm@openssh.com'
    ]

    def __init__(self, host: str, username: str, password: str, port: int = 22):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.client = None
        self.connected = False

    def connect(self) -> bool:
        """Подключение к SSH серверу"""
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self.password,
                timeout=15
            )

            # Проверяем подключение
            stdin, stdout, stderr = self.client.exec_command('echo "SSH connection test"')
            output = stdout.read().decode().strip()

            if output == "SSH connection test":
                self.connected = True
                return True
            return False

        except Exception as e:
            print(f"Ошибка подключения: {e}")
            return False

    def disconnect(self):
        """Отключение от сервера"""
        if self.client:
            self.client.close()
        self.connected = False

    def execute_command(self, command: str, sudo: bool = False, password: str = None) -> Tuple[str, str]:
        """Выполнение команды на удаленном хосте"""
        if not self.connected:
            return "", "Не подключено"

        try:
            if sudo:
                if password:
                    command = f"echo '{password}' | sudo -S {command}"
                else:
                    command = f"sudo {command}"

            stdin, stdout, stderr = self.client.exec_command(command, timeout=30)
            output = stdout.read().decode('utf-8', errors='ignore').strip()
            error = stderr.read().decode('utf-8', errors='ignore').strip()

            return output, error

        except Exception as e:
            return "", f"Ошибка выполнения: {str(e)}"

    def backup_config(self) -> bool:
        """Создание резервной копии sshd_config"""
        try:
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            backup_cmd = f"cp /etc/ssh/sshd_config /etc/ssh/sshd_config.backup_{timestamp}"

            output, error = self.execute_command(backup_cmd, sudo=True, password=self.password)

            # Проверяем создание бэкапа
            check_cmd = f"ls -la /etc/ssh/sshd_config.backup_{timestamp}"
            output, error = self.execute_command(check_cmd)

            if output and "No such file" not in output:
                print(f"✓ Создана резервная копия: sshd_config.backup_{timestamp}")
                return True
            return False

        except Exception as e:
            print(f"Ошибка создания бэкапа: {e}")
            return False

    def get_sshd_config(self) -> str:
        """Получение текущей конфигурации sshd"""
        try:
            output, error = self.execute_command("cat /etc/ssh/sshd_config")
            if error and "Permission denied" in error:
                # Пробуем с sudo
                output, error = self.execute_command("cat /etc/ssh/sshd_config", sudo=True, password=self.password)

            if output:
                return output
            return ""

        except Exception as e:
            print(f"Ошибка чтения конфигурации: {e}")
            return ""

    def analyze_config(self, config: str) -> Dict:
        """Анализ конфигурации на уязвимости"""
        findings = {
            'weak_ciphers': [],
            'weak_kex': [],
            'weak_macs': [],
            'protocol_v1': False,
            'root_login_allowed': False,
            'password_auth': True,
            'recommendations': []
        }

        lines = config.split('\n')

        for line in lines:
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            # Проверка Ciphers
            if line.lower().startswith('ciphers'):
                ciphers_match = re.search(r'ciphers\s+(.+)', line, re.IGNORECASE)
                if ciphers_match:
                    ciphers = [c.strip() for c in ciphers_match.group(1).split(',')]
                    weak = self._find_weak_ciphers(ciphers)
                    if weak:
                        findings['weak_ciphers'] = weak
                        findings['recommendations'].append(f"Слабые шифры: {', '.join(weak)}")

            # Проверка KexAlgorithms
            elif line.lower().startswith('kexalgorithms'):
                kex_match = re.search(r'kexalgorithms\s+(.+)', line, re.IGNORECASE)
                if kex_match:
                    kex = [k.strip() for k in kex_match.group(1).split(',')]
                    weak = self._find_weak_kex(kex)
                    if weak:
                        findings['weak_kex'] = weak
                        findings['recommendations'].append(f"Слабые алгоритмы обмена ключами: {', '.join(weak)}")

            # Проверка MACs
            elif line.lower().startswith('macs'):
                macs_match = re.search(r'macs\s+(.+)', line, re.IGNORECASE)
                if macs_match:
                    macs = [m.strip() for m in macs_match.group(1).split(',')]
                    weak = self._find_weak_macs(macs)
                    if weak:
                        findings['weak_macs'] = weak
                        findings['recommendations'].append(f"Слабые MAC алгоритмы: {', '.join(weak)}")

            # Проверка Protocol
            elif line.lower().startswith('protocol'):
                if '1' in line or '1,' in line or ',1' in line:
                    findings['protocol_v1'] = True
                    findings['recommendations'].append("Используется небезопасный Protocol 1")

            # Проверка PermitRootLogin
            elif line.lower().startswith('permitrootlogin'):
                if 'yes' in line.lower() or 'without-password' in line.lower() or 'prohibit-password' in line.lower():
                    findings['root_login_allowed'] = True
                    findings['recommendations'].append("Разрешен вход под root")

            # Проверка PasswordAuthentication
            elif line.lower().startswith('passwordauthentication'):
                if 'yes' in line.lower():
                    findings['password_auth'] = True
                    findings['recommendations'].append("Включена аутентификация по паролю")

        return findings

    def _find_weak_ciphers(self, ciphers: List[str]) -> List[str]:
        """Поиск слабых алгоритмов шифрования"""
        weak = []
        weak_patterns = [
            '3des', 'des', 'arcfour', 'blowfish', 'cast',
            'cbc',  # Все CBC режимы считаются слабыми
            'aes128-cbc', 'aes192-cbc', 'aes256-cbc'
        ]

        for cipher in ciphers:
            cipher_lower = cipher.lower()
            for pattern in weak_patterns:
                if pattern in cipher_lower:
                    weak.append(cipher)
                    break

        return weak

    def _find_weak_kex(self, kex: List[str]) -> List[str]:
        """Поиск слабых алгоритмов обмена ключами"""
        weak = []
        weak_patterns = [
            'diffie-hellman-group1-sha1',
            'diffie-hellman-group14-sha1',
            'ecdh-sha2-nistp256',  # Считается слабым
            'ecdh-sha2-nistp384',
            'ecdh-sha2-nistp521'
        ]

        for algo in kex:
            algo_lower = algo.lower()
            for pattern in weak_patterns:
                if pattern in algo_lower:
                    weak.append(algo)
                    break

        return weak

    def _find_weak_macs(self, macs: List[str]) -> List[str]:
        """Поиск слабых MAC алгоритмов"""
        weak = []
        weak_patterns = ['md5', 'sha1', 'ripemd160']

        for mac in macs:
            mac_lower = mac.lower()
            for pattern in weak_patterns:
                if pattern in mac_lower:
                    weak.append(mac)
                    break

        return weak

    def fix_config(self, config: str, findings: Dict) -> Tuple[str, List[str]]:
        """Исправление конфигурации SSH"""
        lines = config.split('\n')
        new_lines = []
        changes = []

        for line in lines:
            original_line = line
            line_lower = line.strip().lower()

            # Исправляем Ciphers
            if line_lower.startswith('ciphers'):
                if findings['weak_ciphers']:
                    new_line = f"Ciphers {','.join(self.SAFE_CIPHERS)}"
                    new_lines.append(new_line)
                    changes.append(f"Заменены шифры: {original_line} -> {new_line}")
                    continue

            # Исправляем KexAlgorithms
            elif line_lower.startswith('kexalgorithms'):
                if findings['weak_kex']:
                    new_line = f"KexAlgorithms {','.join(self.SAFE_KEX)}"
                    new_lines.append(new_line)
                    changes.append(f"Заменены алгоритмы обмена ключами: {original_line} -> {new_line}")
                    continue

            # Исправляем MACs
            elif line_lower.startswith('macs'):
                if findings['weak_macs']:
                    new_line = f"MACs {','.join(self.SAFE_MACS)}"
                    new_lines.append(new_line)
                    changes.append(f"Заменены MAC алгоритмы: {original_line} -> {new_line}")
                    continue

            # Исправляем Protocol
            elif line_lower.startswith('protocol'):
                if findings['protocol_v1']:
                    new_line = "Protocol 2"
                    new_lines.append(new_line)
                    changes.append(f"Изменен протокол: {original_line} -> {new_line}")
                    continue

            # Отключаем root login (если включен)
            elif line_lower.startswith('permitrootlogin'):
                if findings['root_login_allowed']:
                    new_line = "PermitRootLogin no"
                    new_lines.append(new_line)
                    changes.append(f"Отключен root login: {original_line} -> {new_line}")
                    continue

            # Отключаем аутентификацию по паролю (рекомендация)
            elif line_lower.startswith('passwordauthentication'):
                if findings['password_auth']:
                    new_line = "PasswordAuthentication no"
                    new_lines.append(new_line)
                    changes.append(f"Отключена аутентификация по паролю: {original_line} -> {new_line}")
                    continue

            # Оставляем остальные строки без изменений
            new_lines.append(line)

        # Если не было строки Ciphers, добавляем
        if not any(line.lower().startswith('ciphers') for line in new_lines):
            new_lines.append(f"\n# Добавлены безопасные шифры автоматически")
            new_lines.append(f"Ciphers {','.join(self.SAFE_CIPHERS)}")
            changes.append("Добавлена строка с безопасными шифрами")

        # Если не было строки KexAlgorithms, добавляем
        if not any(line.lower().startswith('kexalgorithms') for line in new_lines):
            new_lines.append(f"\n# Добавлены безопасные алгоритмы обмена ключами автоматически")
            new_lines.append(f"KexAlgorithms {','.join(self.SAFE_KEX)}")
            changes.append("Добавлена строка с безопасными алгоритмами обмена ключами")

        return '\n'.join(new_lines), changes

    def apply_config(self, new_config: str) -> bool:
        """Применение новой конфигурации"""
        try:
            # Создаем временный файл
            with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.tmp') as f:
                f.write(new_config)
                temp_path = f.name

            # Копируем на удаленный сервер
            sftp = self.client.open_sftp()

            try:
                # Пытаемся скопировать прямо в /etc/ssh/
                remote_temp = '/tmp/sshd_config_new'
                sftp.put(temp_path, remote_temp)

                # Устанавливаем правильные права
                self.execute_command(f"chmod 600 {remote_temp}", sudo=True, password=self.password)

                # Копируем на место
                copy_cmd = f"cp {remote_temp} /etc/ssh/sshd_config"
                output, error = self.execute_command(copy_cmd, sudo=True, password=self.password)

                if error and "Permission denied" in error:
                    # Альтернативный способ
                    copy_cmd = f"cat {remote_temp} > /etc/ssh/sshd_config"
                    output, error = self.execute_command(copy_cmd, sudo=True, password=self.password)

                if error:
                    print(f"Ошибка копирования: {error}")
                    return False

                # Устанавливаем права
                self.execute_command("chmod 600 /etc/ssh/sshd_config", sudo=True, password=self.password)
                self.execute_command("chown root:root /etc/ssh/sshd_config", sudo=True, password=self.password)

                return True

            finally:
                sftp.close()
                os.unlink(temp_path)

        except Exception as e:
            print(f"Ошибка применения конфигурации: {e}")
            return False

    def restart_sshd(self) -> bool:
        """Перезапуск SSH сервиса"""
        try:
            # Пробуем разные команды для перезапуска
            restart_commands = [
                "systemctl restart sshd",
                "systemctl restart ssh"
                "service sshd restart",
                "/etc/init.d/ssh restart",
                "/etc/init.d/sshd restart"
            ]

            for cmd in restart_commands:
                # Проверяем, существует ли команда
                check_cmd = f"which {cmd.split()[0]} >/dev/null 2>&1 && echo exists"
                output, error = self.execute_command(check_cmd)

                if output and "exists" in output:
                    print(f"Используем команду: {cmd}")
                    output, error = self.execute_command(cmd, sudo=True, password=self.password)

                    if not error:
                        # Проверяем, что сервис запущен
                        time.sleep(2)
                        status_cmd = f"systemctl is-active sshd 2>/dev/null || ps aux | grep sshd | grep -v grep"
                        status_output, _ = self.execute_command(status_cmd)

                        if 'active' in status_output.lower() or 'sshd' in status_output:
                            print("✓ SSH сервис перезапущен успешно")
                            return True
                    break

            return False

        except Exception as e:
            print(f"Ошибка перезапуска SSH: {e}")
            return False

    def verify_fix(self) -> bool:
        """Проверка исправления"""
        try:
            # Получаем обновленную конфигурацию
            new_config = self.get_sshd_config()
            findings = self.analyze_config(new_config)

            # Проверяем, что слабые шифры убраны
            if findings['weak_ciphers']:
                print(f"✗ Слабые шифры все еще присутствуют: {findings['weak_ciphers']}")
                return False

            if findings['weak_kex']:
                print(f"✗ Слабые алгоритмы обмена ключами все еще присутствуют: {findings['weak_kex']}")
                return False

            if findings['protocol_v1']:
                print("✗ Protocol 1 все еще включен")
                return False

            print("✓ Конфигурация SSH безопасна")
            return True

        except Exception as e:
            print(f"Ошибка проверки: {e}")
            return False

    def fix_all(self) -> Dict:
        """Основная функция исправления всех уязвимостей"""
        results = {
            'connected': False,
            'backup_created': False,
            'config_analyzed': False,
            'config_fixed': False,
            'config_applied': False,
            'service_restarted': False,
            'fix_verified': False,
            'changes_made': [],
            'error': None
        }

        try:
            # 1. Подключение
            if not self.connect():
                results['error'] = "Не удалось подключиться"
                return results

            results['connected'] = True
            print(f"✓ Подключено к {self.host}")

            # 2. Создание резервной копии
            if self.backup_config():
                results['backup_created'] = True

            # 3. Получение и анализ конфигурации
            config = self.get_sshd_config()
            if not config:
                results['error'] = "Не удалось получить конфигурацию"
                return results

            findings = self.analyze_config(config)
            results['config_analyzed'] = True

            print("\nАнализ конфигурации:")
            for rec in findings['recommendations']:
                print(f"  • {rec}")

            if not findings['recommendations']:
                print("  ✓ Конфигурация уже безопасна")
                results['fix_verified'] = True
                return results

            # 4. Исправление конфигурации
            new_config, changes = self.fix_config(config, findings)
            results['changes_made'] = changes
            results['config_fixed'] = True

            print("\nИзменения:")
            for change in changes:
                print(f"  ✓ {change}")

            # 5. Применение новой конфигурации
            if self.apply_config(new_config):
                results['config_applied'] = True
                print("✓ Новая конфигурация применена")
            else:
                results['error'] = "Не удалось применить конфигурацию"
                return results

            # 6. Перезапуск сервиса
            if self.restart_sshd():
                results['service_restarted'] = True
            else:
                print("⚠ Не удалось перезапустить SSH сервис")

            # 7. Проверка исправления
            time.sleep(3)  # Даем время на применение изменений
            if self.verify_fix():
                results['fix_verified'] = True

            return results

        except Exception as e:
            results['error'] = str(e)
            return results

        finally:
            self.disconnect()


def fix_ssh_vulnerabilities(host: str, username: str, password: str, port: int = 22) -> Dict:
    """Основная функция для GUI"""
    print(f"\n{'=' * 60}")
    print(f"Исправление уязвимостей SSH на {host}:{port}")
    print(f"Пользователь: {username}")
    print(f"{'=' * 60}")

    fixer = SSHConfigFixer(host, username, password, port)
    results = fixer.fix_all()

    print(f"\n{'=' * 60}")
    print("ИТОГИ:")

    for key, value in results.items():
        if key not in ['changes_made', 'error']:
            status = "✓" if value else "✗"
            key_name = key.replace('_', ' ').title()
            print(f"  {status} {key_name}")

    if results.get('changes_made'):
        print("\nВнесенные изменения:")
        for change in results['changes_made']:
            print(f"  • {change}")

    if results.get('error'):
        print(f"\nОшибка: {results['error']}")

    return results


if __name__ == "__main__":
    # Тестирование из командной строки
    import getpass

    print("Тестирование исправления уязвимостей SSH")
    print("=" * 50)

    host = input("Хост/IP (localhost): ").strip() or "localhost"
    username = input("Пользователь (root): ").strip() or "root"
    password = getpass.getpass("Пароль: ")
    port = input("Порт (22): ").strip()
    port = int(port) if port.isdigit() else 22

    results = fix_ssh_vulnerabilities(host, username, password, port)

    if results.get('fix_verified'):
        print("\n✅ Уязвимости SSH успешно исправлены!")
    else:
        print("\n❌ Исправление не удалось")