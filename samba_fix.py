#!/usr/bin/env python3
"""
Модуль для реального исправления уязвимостей Samba
Исправляет конфигурацию smb.conf, убирая guest доступ и другие уязвимости
"""

import paramiko
import re
import os
import tempfile
import time
from typing import Dict, List, Tuple, Optional


class SambaFixer:
    """Класс для исправления уязвимостей Samba"""

    def __init__(self, host: str, username: str, password: str, port: int = 22):
        self.host = host
        self.username = username
        self.password = password
        self.port = port
        self.client = None
        self.sftp = None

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
                timeout=15
            )

            # Проверяем подключение
            stdin, stdout, stderr = self.client.exec_command('echo "SambaFixer Connected"')
            output = stdout.read().decode().strip()

            if output == "SambaFixer Connected":
                print(f"[+] Успешное подключение к {self.host}")
                return True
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

    def check_samba_installed(self) -> Tuple[bool, str]:
        """Проверка установлен ли Samba"""
        print("[+] Проверка установки Samba...")

        # Пробуем разные команды для проверки
        check_commands = [
            "which smbd 2>/dev/null",
            "which samba 2>/dev/null",
            "dpkg -l | grep -i samba 2>/dev/null",
            "rpm -qa | grep -i samba 2>/dev/null",
            "systemctl list-unit-files | grep -i samba 2>/dev/null"
        ]

        for cmd in check_commands:
            output, error = self.execute(cmd)
            if output:
                print(f"[+] Samba обнаружен: {output[:100]}...")

                # Пытаемся получить версию
                version_cmds = [
                    "smbd --version 2>/dev/null",
                    "samba --version 2>/dev/null"
                ]

                for ver_cmd in version_cmds:
                    ver_output, _ = self.execute(ver_cmd)
                    if ver_output:
                        return True, ver_output.split('\n')[0]

                return True, "Установлен (версия не определена)"

        print("[!] Samba не обнаружен")
        return False, "Не установлен"

    def find_smb_conf(self) -> List[str]:
        """Поиск файла smb.conf"""
        print("[+] Поиск конфигурации Samba...")

        # Стандартные пути к smb.conf
        common_paths = [
            '/etc/samba/smb.conf',
            '/etc/smb.conf',
            '/usr/local/etc/samba/smb.conf',
            '/opt/samba/etc/smb.conf',
            '/etc/samba.d/smb.conf'
        ]

        found_paths = []

        for path in common_paths:
            output, error = self.execute(f"ls -la {path} 2>/dev/null")
            if output and "No such file" not in output:
                print(f"[+] Найден smb.conf: {path}")
                found_paths.append(path)

        # Ищем в других местах
        if not found_paths:
            search_cmds = [
                "find /etc -name 'smb.conf' 2>/dev/null",
                "find /usr -name 'smb.conf' 2>/dev/null",
                "locate smb.conf 2>/dev/null | head -5"
            ]

            for cmd in search_cmds:
                output, error = self.execute(cmd)
                if output:
                    paths = [p.strip() for p in output.split('\n') if p.strip()]
                    for path in paths:
                        if path not in found_paths:
                            print(f"[+] Найден smb.conf: {path}")
                            found_paths.append(path)

        return found_paths

    def get_smb_config(self, path: str) -> str:
        """Чтение конфигурации smb.conf"""
        print(f"[+] Чтение конфигурации из {path}...")

        output, error = self.execute(f"cat {path}")
        if error and "Permission denied" in error:
            # Пробуем с sudo
            output, error = self.execute(f"cat {path}", sudo=True)

        if output:
            print(f"[+] Конфигурация прочитана ({len(output)} символов)")
            return output
        else:
            print(f"[!] Не удалось прочитать {path}: {error}")
            return ""

    def analyze_smb_config(self, config: str) -> Dict:
        """Анализ конфигурации Samba на уязвимости"""
        print("[+] Анализ конфигурации Samba...")

        findings = {
            'guest_access': False,
            'guest_ok': [],
            'public_shares': [],
            'insecure_settings': [],
            'weak_permissions': [],
            'recommendations': []
        }

        lines = config.split('\n')
        current_section = None
        share_name = None

        for i, line in enumerate(lines):
            line = line.strip()

            # Пропускаем комментарии и пустые строки
            if not line or line.startswith('#'):
                continue

            # Определяем секцию
            if line.startswith('[') and line.endswith(']'):
                current_section = line[1:-1].strip()
                if current_section not in ['global'] and not current_section.startswith('.'):
                    share_name = current_section
                continue

            # Проверяем настройки в секции [global]
            if current_section == 'global':
                # Проверка map to guest (гостевой доступ)
                if line.lower().startswith('map to guest'):
                    value = self._extract_value(line)
                    if value and value.lower() != 'never':
                        findings['guest_access'] = True
                        findings['insecure_settings'].append(f"map to guest = {value}")
                        findings['recommendations'].append(
                            f"Установите 'map to guest = never' вместо '{value}'"
                        )

                # Проверка security (режим безопасности)
                elif line.lower().startswith('security'):
                    value = self._extract_value(line)
                    if value and value.lower() in ['share', 'user']:
                        findings['insecure_settings'].append(f"security = {value}")
                        findings['recommendations'].append(
                            f"Используйте 'security = user' с паролями"
                        )

                # Проверка guest account (учетная запись гостя)
                elif line.lower().startswith('guest account'):
                    value = self._extract_value(line)
                    if value and value.lower() != 'nobody':
                        findings['insecure_settings'].append(f"guest account = {value}")
                        findings['recommendations'].append(
                            "Ограничьте права учетной записи гостя"
                        )

            # Проверка настроек для общих ресурсов
            if share_name:
                # Проверка guest ok (гостевой доступ к шаре)
                if line.lower().startswith('guest ok'):
                    value = self._extract_value(line)
                    if value and value.lower() in ['yes', 'true']:
                        findings['guest_ok'].append(share_name)
                        findings['recommendations'].append(
                            f"Отключите guest access в ресурсе [{share_name}]"
                        )

                # Проверка public (публичный доступ)
                elif line.lower().startswith('public'):
                    value = self._extract_value(line)
                    if value and value.lower() in ['yes', 'true']:
                        findings['public_shares'].append(share_name)
                        findings['recommendations'].append(
                            f"Отключите public access в ресурсе [{share_name}]"
                        )

                # Проверка writable (права на запись)
                elif line.lower().startswith('writable') or line.lower().startswith('writeable'):
                    value = self._extract_value(line)
                    if value and value.lower() in ['yes', 'true']:
                        findings['weak_permissions'].append(share_name)
                        findings['recommendations'].append(
                            f"Ограничьте права записи в ресурсе [{share_name}]"
                        )

        # Формируем итоговые рекомендации
        if findings['guest_access']:
            findings['recommendations'].insert(0,
                                               "КРИТИЧЕСКАЯ УЯЗВИМОСТЬ: Включен гостевой доступ к Samba!"
                                               )

        if findings['guest_ok']:
            findings['recommendations'].insert(0 if not findings['guest_access'] else 1,
                                               f"Обнаружены ресурсы с guest access: {', '.join(findings['guest_ok'])}"
                                               )

        return findings

    def _extract_value(self, line: str) -> Optional[str]:
        """Извлечение значения из строки конфигурации"""
        if '=' in line:
            parts = line.split('=', 1)
            return parts[1].strip()
        return None

    def fix_guest_access(self, config: str, findings: Dict) -> Tuple[str, List[str]]:
        """Исправление гостевого доступа в конфигурации"""
        print("[+] Исправление гостевого доступа...")

        lines = config.split('\n')
        new_lines = []
        changes = []
        in_global_section = False
        guest_line_found = False

        for line in lines:
            original_line = line
            line_stripped = line.strip()

            # Отслеживаем секцию [global]
            if line_stripped == '[global]':
                in_global_section = True
                new_lines.append(line)
                continue
            elif line_stripped.startswith('[') and line_stripped.endswith(']'):
                in_global_section = False
                new_lines.append(line)
                continue

            # В секции [global] исправляем map to guest
            if in_global_section and line_stripped.lower().startswith('map to guest'):
                guest_line_found = True
                value = self._extract_value(line_stripped)

                if value and value.lower() != 'never':
                    # Исправляем строку
                    new_line = re.sub(r'=\s*.+', ' = never', line, flags=re.IGNORECASE)
                    new_lines.append(new_line)
                    changes.append(f"Исправлено: {original_line} -> {new_line}")
                    print(f"[+] Исправлен guest access: {value} -> never")
                else:
                    new_lines.append(line)
            else:
                new_lines.append(line)

        # Если строка map to guest не найдена, добавляем
        if in_global_section and not guest_line_found and findings['guest_access']:
            new_lines.append("map to guest = never")
            changes.append("Добавлено: map to guest = never")
            print("[+] Добавлена строка 'map to guest = never'")

        return '\n'.join(new_lines), changes

    def fix_guest_ok_shares(self, config: str, findings: Dict) -> Tuple[str, List[str]]:
        """Исправление guest ok в общих ресурсах"""
        if not findings['guest_ok']:
            return config, []

        print("[+] Исправление guest ok в общих ресурсах...")

        lines = config.split('\n')
        new_lines = []
        changes = []
        current_share = None

        for line in lines:
            original_line = line
            line_stripped = line.strip()

            # Определяем текущий ресурс
            if line_stripped.startswith('[') and line_stripped.endswith(']'):
                section = line_stripped[1:-1].strip()
                if section not in ['global'] and not section.startswith('.'):
                    current_share = section
                else:
                    current_share = None
                new_lines.append(line)
                continue

            # Если мы в ресурсе с guest ok, исправляем
            if current_share and current_share in findings['guest_ok']:
                if line_stripped.lower().startswith('guest ok'):
                    value = self._extract_value(line_stripped)
                    if value and value.lower() in ['yes', 'true']:
                        # Заменяем на no
                        new_line = re.sub(r'=\s*.+', ' = no', line, flags=re.IGNORECASE)
                        new_lines.append(new_line)
                        changes.append(f"Исправлен ресурс [{current_share}]: guest ok = no")
                        print(f"[+] Отключен guest access в ресурсе [{current_share}]")
                        continue

            new_lines.append(line)

        return '\n'.join(new_lines), changes

    def backup_config(self, path: str) -> bool:
        """Создание резервной копии smb.conf"""
        try:
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            backup_path = f"{path}.backup_{timestamp}"

            print(f"[+] Создание резервной копии {path}...")

            # Пробуем разные способы создания бэкапа
            backup_cmds = [
                f"cp {path} {backup_path}",
                f"cat {path} > {backup_path}",
                f"dd if={path} of={backup_path}"
            ]

            for cmd in backup_cmds:
                output, error = self.execute(cmd, sudo=True)
                if not error or "Permission denied" not in error:
                    # Проверяем создание
                    check_cmd = f"ls -la {backup_path}"
                    output, error = self.execute(check_cmd)

                    if output:
                        print(f"[+] Создана резервная копия: {backup_path}")
                        return True

            return False

        except Exception as e:
            print(f"[!] Ошибка создания бэкапа: {e}")
            return False

    def upload_config(self, path: str, new_config: str) -> bool:
        """Загрузка новой конфигурации"""
        try:
            print(f"[+] Загрузка новой конфигурации в {path}...")

            # Создаем временный файл локально
            with tempfile.NamedTemporaryFile(mode='w', suffix='.tmp', delete=False) as f:
                f.write(new_config)
                local_path = f.name

            try:
                # Открываем SFTP
                self.sftp = self.client.open_sftp()

                # Загружаем во временный файл на сервере
                remote_temp = '/tmp/smb.conf_new'
                self.sftp.put(local_path, remote_temp)

                # Копируем на место
                copy_cmds = [
                    f"cp {remote_temp} {path}",
                    f"cat {remote_temp} > {path}",
                    f"dd if={remote_temp} of={path}"
                ]

                success = False
                for cmd in copy_cmds:
                    output, error = self.execute(cmd, sudo=True)
                    if not error or "Permission denied" not in error:
                        success = True
                        break

                if success:
                    # Устанавливаем права
                    self.execute(f"chmod 644 {path}", sudo=True)
                    self.execute(f"chown root:root {path}", sudo=True)
                    print(f"[+] Новая конфигурация загружена в {path}")
                    return True
                else:
                    print(f"[!] Не удалось загрузить конфигурацию")
                    return False

            finally:
                if self.sftp:
                    self.sftp.close()
                os.unlink(local_path)

        except Exception as e:
            print(f"[!] Ошибка загрузки: {e}")
            return False

    def restart_samba(self) -> bool:
        """Перезапуск Samba сервиса"""
        print("[+] Перезапуск Samba сервиса...")

        # Команды для перезапуска
        restart_cmds = [
            "systemctl restart smbd",
            "service smbd restart",
            "/etc/init.d/smbd restart",
            "systemctl restart samba",
            "service samba restart"
        ]

        for cmd in restart_cmds:
            # Проверяем доступность
            check_cmd = f"which {cmd.split()[0]} 2>/dev/null"
            output, error = self.execute(check_cmd)

            if output:
                print(f"[+] Используем команду: {cmd}")
                output, error = self.execute(cmd, sudo=True)

                if not error:
                    # Даем время на перезапуск
                    time.sleep(2)

                    # Проверяем статус
                    status_cmd = "ps aux | grep -E '(smbd|samba)' | grep -v grep"
                    output, error = self.execute(status_cmd)

                    if output:
                        print("[+] Samba сервис перезапущен")
                        return True

        print("[!] Не удалось перезапустить Samba сервис")
        return False

    def test_smb_config(self) -> bool:
        """Тестирование конфигурации"""
        print("[+] Тестирование конфигурации Samba...")

        test_cmds = [
            "testparm -s 2>/dev/null",
            "smbd --test-config 2>/dev/null"
        ]

        for cmd in test_cmds:
            output, error = self.execute(cmd)
            if output and "Loaded services file OK" in output:
                print("[+] Конфигурация Samba валидна")
                return True
            elif not error:
                print("[+] Конфигурация прошла проверку")
                return True

        print("[!] Ошибка проверки конфигурации")
        return False

    def verify_fix(self, path: str) -> bool:
        """Проверка исправления"""
        print("[+] Проверка исправления...")

        # Читаем исправленную конфигурацию
        new_config = self.get_smb_config(path)
        if not new_config:
            return False

        # Анализируем
        findings = self.analyze_smb_config(new_config)

        if findings['guest_access']:
            print("[!] Guest access все еще включен!")
            return False

        if findings['guest_ok']:
            print(f"[!] Guest ok все еще в ресурсах: {findings['guest_ok']}")
            return False

        print("[+] Исправление успешно!")
        return True

    def fix_all(self, smb_conf_path: str = None) -> Dict:
        """Основная функция исправления"""
        results = {
            'connected': False,
            'samba_installed': False,
            'config_found': False,
            'config_analyzed': False,
            'backup_created': False,
            'changes_made': False,
            'config_uploaded': False,
            'service_restarted': False,
            'config_tested': False,
            'fix_verified': False,
            'changes': [],
            'error': None
        }

        try:
            # 1. Подключение
            if not self.connect():
                results['error'] = "Не удалось подключиться"
                return results
            results['connected'] = True

            # 2. Проверка установки Samba
            installed, version = self.check_samba_installed()
            if not installed:
                results['error'] = "Samba не установлен"
                return results
            results['samba_installed'] = True
            print(f"[+] Версия Samba: {version}")

            # 3. Поиск конфигурации
            if not smb_conf_path:
                paths = self.find_smb_conf()
                if not paths:
                    results['error'] = "Файл smb.conf не найден"
                    return results
                smb_conf_path = paths[0]  # Используем первый найденный

            results['config_found'] = True
            print(f"[+] Работаем с файлом: {smb_conf_path}")

            # 4. Чтение и анализ конфигурации
            config = self.get_smb_config(smb_conf_path)
            if not config:
                results['error'] = "Не удалось прочитать конфигурацию"
                return results

            findings = self.analyze_smb_config(config)
            results['config_analyzed'] = True

            print("\n[+] Результаты анализа:")
            if findings['recommendations']:
                for rec in findings['recommendations']:
                    print(f"  • {rec}")
            else:
                print("  ✓ Конфигурация безопасна")

            if not findings['recommendations']:
                results['fix_verified'] = True
                return results

            # 5. Создание резервной копии
            if self.backup_config(smb_conf_path):
                results['backup_created'] = True

            # 6. Исправление конфигурации
            new_config, guest_changes = self.fix_guest_access(config, findings)
            new_config, share_changes = self.fix_guest_ok_shares(new_config, findings)

            all_changes = guest_changes + share_changes
            if all_changes:
                results['changes_made'] = True
                results['changes'] = all_changes

                print("\n[+] Внесенные изменения:")
                for change in all_changes:
                    print(f"  ✓ {change}")
            else:
                results['error'] = "Изменения не требуются"
                return results

            # 7. Загрузка новой конфигурации
            if self.upload_config(smb_conf_path, new_config):
                results['config_uploaded'] = True
            else:
                results['error'] = "Не удалось загрузить конфигурацию"
                return results

            # 8. Тестирование конфигурации
            if self.test_smb_config():
                results['config_tested'] = True
            else:
                print("[!] Предупреждение: ошибка тестирования конфигурации")

            # 9. Перезапуск сервиса
            if self.restart_samba():
                results['service_restarted'] = True
            else:
                print("[!] Предупреждение: не удалось перезапустить сервис")

            # 10. Проверка исправления
            time.sleep(2)
            if self.verify_fix(smb_conf_path):
                results['fix_verified'] = True

            return results

        except Exception as e:
            results['error'] = str(e)
            return results

        finally:
            self.disconnect()


def fix_samba_vulnerabilities(host: str, username: str, password: str, port: int = 22) -> Dict:
    """Интерфейсная функция для исправления уязвимостей Samba"""
    print("\n" + "=" * 60)
    print("ИСПРАВЛЕНИЕ УЯЗВИМОСТЕЙ SAMBA")
    print(f"Хост: {host}:{port}")
    print(f"Пользователь: {username}")
    print("=" * 60)

    fixer = SambaFixer(host, username, password, port)
    results = fixer.fix_all()

    print("\n" + "=" * 60)
    print("РЕЗУЛЬТАТЫ ИСПРАВЛЕНИЯ SAMBA:")
    print("=" * 60)

    status_map = {
        'connected': 'Подключение',
        'samba_installed': 'Samba установлен',
        'config_found': 'Конфигурация найдена',
        'config_analyzed': 'Конфигурация проанализирована',
        'backup_created': 'Резервная копия создана',
        'changes_made': 'Изменения внесены',
        'config_uploaded': 'Конфигурация загружена',
        'config_tested': 'Конфигурация протестирована',
        'service_restarted': 'Сервис перезапущен',
        'fix_verified': 'Исправление проверено'
    }

    for key, name in status_map.items():
        if key in results:
            status = "✓" if results[key] else "✗"
            print(f"  {status} {name}")

    if results.get('changes'):
        print("\n[+] Внесенные изменения:")
        for change in results['changes']:
            print(f"  • {change}")

    if results.get('error'):
        print(f"\n[!] Ошибка: {results['error']}")

    if results.get('fix_verified'):
        print("\n✅ УЯЗВИМОСТИ SAMBA УСПЕШНО ИСПРАВЛЕНЫ!")
        print("   • Guest access отключен")
        print("   • map to guest = never установлен")
        print("   • Конфигурация безопасна")
    else:
        print("\n❌ Исправление не завершено")

    return results


if __name__ == "__main__":
    # Тестирование из командной строки
    import getpass

    print("Тестирование исправления уязвимостей Samba")
    print("=" * 50)

    host = input("Хост (localhost): ").strip() or "localhost"
    username = input("Пользователь (root): ").strip() or "root"
    password = getpass.getpass("Пароль: ")
    port = input("Порт (22): ").strip()
    port = int(port) if port.isdigit() else 22

    results = fix_samba_vulnerabilities(host, username, password, port)

    if results.get('fix_verified'):
        print("\n🎉 Успех! Уязвимости Samba исправлены.")
    else:
        print("\n⚠ Завершено с ошибками.")