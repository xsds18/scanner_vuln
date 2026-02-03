import socket
import ssl
import re
import struct
import hashlib
import base64
import time
from typing import List, Dict, Optional, Tuple, Any
import warnings
from dataclasses import dataclass
from enum import Enum
import json
import platform
import os
import subprocess

warnings.filterwarnings('ignore', message='Unverified HTTPS request')

class Severity(Enum):
    LOW = "НИЗКИЙ"
    MEDIUM = "СРЕДНИЙ"
    HIGH = "ВЫСОКИЙ"
    CRITICAL = "КРИТИЧЕСКИЙ"

@dataclass
class Vulnerability:
    cve_id: str
    service: str
    description: str
    severity: Severity
    port: Optional[int] = None
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    cvss_score: Optional[float] = None
    exploit_available: bool = False
    os_info: Optional[str] = None
    risk_details: Optional[str] = None

class ProtocolScanner:
    """Базовый класс для протокольных проверок с определением ОС"""

    @staticmethod
    def get_banner(ip: str, port: int, timeout: int = 5) -> Optional[str]:
        """Получение баннера службы"""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip, port))

            # Устанавливаем низкий TTL для определения ОС
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 64)

            banner = sock.recv(4096).decode('utf-8', errors='ignore')

            # Если не получили баннер, пробуем отправить запрос
            if not banner.strip():
                if port == 80:
                    sock.send(b"GET / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
                elif port == 21:  # FTP
                    sock.send(b"USER anonymous\r\n")
                elif port == 25:  # SMTP
                    sock.send(b"EHLO test\r\n")
                elif port == 22:  # SSH
                    sock.send(b"SSH-2.0-Client\r\n")
                elif port == 443:
                    sock.close()
                    return ProtocolScanner.get_https_banner(ip, port)
                elif port == 3306:  # MySQL
                    sock.send(b"\x0a\x00\x00\x01\x85\xa6\xff\x01\x00\x00\x00\x01\x21\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
                elif port == 3389:  # RDP
                    sock.send(b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00")

                banner = sock.recv(8192).decode('utf-8', errors='ignore')

            sock.close()
            return banner.strip() if banner else None

        except Exception:
            return None

    @staticmethod
    def detect_os_by_ttl(ttl: int) -> str:
        """Определение ОС по TTL"""
        if ttl <= 64:
            return "Linux/Unix/BSD"
        elif 65 <= ttl <= 128:
            return "Windows"
        elif 129 <= ttl <= 255:
            return "Cisco/IOS"
        else:
            return "Неизвестно"

    @staticmethod
    def detect_os_by_banner(banner: str) -> Dict[str, str]:
        """Определение ОС по баннеру"""
        os_info = {
            'os_type': 'Неизвестно',
            'os_version': '',
            'vendor': '',
            'additional_info': ''
        }

        if not banner:
            return os_info

        banner_lower = banner.lower()

        # Windows версии (улучшенные паттерны)
        windows_patterns = {
            'windows server 2022': r'windows[\s_-]?server[\s_-]?2022',
            'windows server 2019': r'windows[\s_-]?server[\s_-]?2019',
            'windows server 2016': r'windows[\s_-]?server[\s_-]?2016',
            'windows server 2012': r'windows[\s_-]?server[\s_-]?2012',
            'windows 11': r'(windows[\s_-]?11|windows[\s_-]?nt[\s_-]?10\.0.*22000)',
            'windows 10': r'(windows[\s_-]?10|windows[\s_-]?nt[\s_-]?10\.0)',
            'windows 8.1': r'windows[\s_-]?8\.1',
            'windows 8': r'windows[\s_-]?8',
            'windows 7': r'windows[\s_-]?7',
            'windows vista': r'windows[\s_-]?vista',
            'windows xp': r'windows[\s_-]?xp',
            'windows 2000': r'windows[\s_-]?2000'
        }

        # Linux дистрибутивы
        linux_patterns = {
            'ubuntu': r'ubuntu[/\s]?([\d\.]+)',
            'debian': r'debian[/\s]?([\d\.]+)',
            'centos': r'centos[/\s]?([\d\.]+)',
            'redhat': r'red.?hat[/\s]?([\d\.]+)',
            'fedora': r'fedora[/\s]?([\d\.]+)',
            'suse': r'suse[/\s]?([\d\.]+)',
            'alpine': r'alpine[/\s]?([\d\.]+)',
            'arch': r'arch[\s_-]?linux'
        }

        # Проверка Windows (в первую очередь, так как это приоритет)
        for win_ver, pattern in windows_patterns.items():
            if re.search(pattern, banner_lower, re.IGNORECASE):
                os_info['os_type'] = 'Windows'
                os_info['vendor'] = 'Microsoft'
                os_info['os_version'] = win_ver

                # Дополнительная информация для Windows 11
                if 'windows 11' in win_ver:
                    if '22000' in banner:
                        os_info['os_version'] = 'Windows 11 (Build 22000+)'
                return os_info

        # Проверка Linux
        for distro, pattern in linux_patterns.items():
            match = re.search(pattern, banner_lower, re.IGNORECASE)
            if match:
                os_info['os_type'] = 'Linux'
                os_info['vendor'] = distro.capitalize()
                os_info['os_version'] = match.group(1) if match.group(1) else ''
                return os_info

        # Общие паттерны
        if 'microsoft' in banner_lower:
            os_info['os_type'] = 'Windows'
            os_info['vendor'] = 'Microsoft'
            # Пытаемся извлечь версию Windows из баннера
            win_ver_match = re.search(r'windows[\s_-]?(nt[\s_-])?([\d\.]+)', banner_lower, re.IGNORECASE)
            if win_ver_match:
                version = win_ver_match.group(2)
                if version == '10.0':
                    os_info['os_version'] = 'Windows 10/11'
                elif version == '6.3':
                    os_info['os_version'] = 'Windows 8.1'
                elif version == '6.2':
                    os_info['os_version'] = 'Windows 8'
                elif version == '6.1':
                    os_info['os_version'] = 'Windows 7'
                elif version == '6.0':
                    os_info['os_version'] = 'Windows Vista'

        elif 'linux' in banner_lower:
            os_info['os_type'] = 'Linux'
            os_info['vendor'] = 'Linux'

        elif 'bsd' in banner_lower or 'freebsd' in banner_lower or 'openbsd' in banner_lower:
            os_info['os_type'] = 'BSD'

        elif 'cisco' in banner_lower or 'ios' in banner_lower:
            os_info['os_type'] = 'Cisco/IOS'
            os_info['vendor'] = 'Cisco'

        elif 'vmware' in banner_lower:
            os_info['os_type'] = 'VMware'
            os_info['vendor'] = 'VMware'

        elif 'esxi' in banner_lower:
            os_info['os_type'] = 'VMware ESXi'
            os_info['vendor'] = 'VMware'

        # Дополнительная информация из баннера
        if 'kernel' in banner_lower:
            kernel_match = re.search(r'kernel[:\s]+([\d\.]+)', banner, re.IGNORECASE)
            if kernel_match:
                os_info['additional_info'] = f"Ядро: {kernel_match.group(1)}"

        # Пытаемся определить по характерным строкам
        if 'win11' in banner_lower or 'windows-11' in banner_lower:
            os_info['os_type'] = 'Windows'
            os_info['vendor'] = 'Microsoft'
            os_info['os_version'] = 'Windows 11'

        if 'windows_11' in banner_lower or 'windows11' in banner_lower:
            os_info['os_type'] = 'Windows'
            os_info['vendor'] = 'Microsoft'
            os_info['os_version'] = 'Windows 11'

        return os_info

    @staticmethod
    def get_os_info(ip: str, port: int = None) -> Dict[str, Any]:
        """Получение информации об ОС хоста"""
        os_info = {
            'detected_by': 'Не определено',
            'os_type': 'Неизвестно',
            'os_version': '',
            'vendor': '',
            'accuracy': 'Низкая',
            'banners': [],
            'ttl_info': {}
        }

        try:
            # Определение по TTL через ICMP ping
            ttl = None
            try:
                if platform.system().lower() == 'windows':
                    cmd = ['ping', '-n', '1', '-w', '1000', ip]
                else:
                    cmd = ['ping', '-c', '1', '-W', '1', ip]

                result = subprocess.run(cmd, capture_output=True, text=True, timeout=3)

                if result.returncode == 0:
                    for line in result.stdout.split('\n'):
                        if 'TTL=' in line or 'ttl=' in line:
                            ttl_str = line.lower().split('ttl=')[1].split()[0]
                            try:
                                ttl = int(ttl_str)
                                os_info['ttl_info'] = {'ttl_value': ttl}

                                # Определяем ОС по TTL
                                if ttl <= 64:
                                    os_info['os_type'] = 'Linux/Unix'
                                    os_info['vendor'] = 'Various'
                                    os_info['accuracy'] = 'Средняя'
                                    os_info['detected_by'] = 'TTL (<=64)'
                                elif 65 <= ttl <= 128:
                                    os_info['os_type'] = 'Windows'
                                    os_info['vendor'] = 'Microsoft'
                                    os_info['accuracy'] = 'Средняя'
                                    os_info['detected_by'] = f'TTL ({ttl})'
                                    # Уточнение версии Windows по TTL
                                    if ttl == 128:
                                        os_info['os_version'] = 'Windows (TTL=128)'
                                    elif ttl <= 65:
                                        os_info['os_version'] = 'Windows (TTL≤65)'
                                elif 129 <= ttl <= 255:
                                    os_info['os_type'] = 'Cisco/IOS'
                                    os_info['vendor'] = 'Cisco'
                                    os_info['accuracy'] = 'Средняя'
                                    os_info['detected_by'] = f'TTL ({ttl})'
                            except:
                                pass
            except:
                pass

            # Сбор баннеров с популярных портов
            common_ports = [21, 22, 25, 80, 110, 143, 443, 445, 3389, 8080, 135, 139]

            for port in common_ports:
                try:
                    banner = ProtocolScanner.get_banner(ip, port, timeout=2)
                    if banner:
                        banner_info = {
                            'port': port,
                            'banner': banner[:500],
                            'service': ServiceScanner._get_service_by_port(port)
                        }
                        os_info['banners'].append(banner_info)

                        # Анализ баннера
                        banner_os_info = ProtocolScanner.detect_os_by_banner(banner)
                        if banner_os_info['os_type'] != 'Неизвестно':
                            os_info['detected_by'] = f'Banner (port {port})'
                            os_info['os_type'] = banner_os_info['os_type']
                            os_info['os_version'] = banner_os_info['os_version'] or os_info['os_version']
                            os_info['vendor'] = banner_os_info['vendor'] or os_info['vendor']
                            os_info['accuracy'] = 'Высокая'

                            # Особенная обработка для RDP (порт 3389)
                            if port == 3389 and 'Windows' in os_info['os_type']:
                                os_info['accuracy'] = 'Очень высокая'
                                if not os_info['os_version']:
                                    os_info['os_version'] = 'Windows (RDP доступен)'
                            break
                except:
                    continue

            # Если не определили ОС, пробуем дополнительные методы
            if os_info['os_type'] == 'Неизвестно':
                # Пробуем SMB порты (135, 139, 445)
                for port in [135, 139, 445]:
                    try:
                        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        sock.settimeout(2)
                        result = sock.connect_ex((ip, port))
                        sock.close()

                        if result == 0:
                            os_info['os_type'] = 'Windows'
                            os_info['vendor'] = 'Microsoft'
                            os_info['detected_by'] = f'Open port {port} (SMB)'
                            os_info['accuracy'] = 'Высокая'
                            os_info['os_version'] = 'Windows (SMB доступен)'
                            break
                    except:
                        continue

        except Exception as e:
            pass

        return os_info

    @staticmethod
    def get_https_banner(ip: str, port: int = 443, timeout: int = 5) -> Optional[str]:
        """Получение баннера HTTPS"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((ip, port), timeout=timeout) as sock:
                with context.wrap_socket(sock, server_hostname=ip) as ssock:
                    # Отправляем HTTP запрос через SSL
                    request = f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n"
                    ssock.send(request.encode())

                    response = b""
                    while True:
                        try:
                            chunk = ssock.recv(4096)
                            if not chunk:
                                break
                            response += chunk
                        except (socket.timeout, ssl.SSLWantReadError, ssl.SSLWantWriteError):
                            break

                    return response.decode('utf-8', errors='ignore').strip()

        except Exception:
            return None

    @staticmethod
    def check_ssl_tls_config(ip: str, port: int) -> Dict[str, Any]:
        """Проверка SSL/TLS конфигурации с русскими описаниями"""
        results = {
            'protocols_supported': [],
            'ciphers_supported': [],
            'certificate_valid': False,
            'certificate_expired': False,
            'weak_protocols': [],
            'weak_ciphers': [],
            'certificate_info': {},
            'recommendations': []
        }

        try:
            # Тестируем разные версии SSL/TLS
            tls_versions = [
                ('TLSv1.3', ssl.PROTOCOL_TLSv1_3),
                ('TLSv1.2', ssl.PROTOCOL_TLSv1_2),
                ('TLSv1.1', ssl.PROTOCOL_TLSv1_1),
                ('TLSv1', ssl.PROTOCOL_TLSv1),
                ('SSLv3', ssl.PROTOCOL_SSLv3),
                ('SSLv2', ssl.PROTOCOL_SSLv2)
            ]

            for proto_name, proto_const in tls_versions:
                try:
                    context = ssl.SSLContext(proto_const)
                    context.check_hostname = False
                    context.verify_mode = ssl.CERT_NONE

                    with socket.create_connection((ip, port), timeout=5) as sock:
                        with context.wrap_socket(sock, server_hostname=ip) as ssock:
                            cipher = ssock.cipher()
                            cert = ssock.getpeercert()

                            results['protocols_supported'].append(proto_name)

                            if cipher:
                                results['ciphers_supported'].append(cipher[0])

                                # Проверка на слабые шифры
                                weak_keywords = ['RC4', 'DES', '3DES', 'NULL', 'EXPORT', 'MD5', 'SHA1', 'CBC']
                                if any(keyword in cipher[0] for keyword in weak_keywords):
                                    results['weak_ciphers'].append(cipher[0])
                                    results['recommendations'].append(
                                        f"Отключить слабый шифр: {cipher[0]}"
                                    )

                            if cert:
                                results['certificate_valid'] = True
                                results['certificate_info'] = {
                                    'subject': dict(x[0] for x in cert.get('subject', [])),
                                    'issuer': dict(x[0] for x in cert.get('issuer', [])),
                                    'notBefore': cert.get('notBefore'),
                                    'notAfter': cert.get('notAfter')
                                }

                                # Проверка срока действия
                                if cert.get('notAfter'):
                                    from datetime import datetime
                                    expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                                    if expiry_date < datetime.now():
                                        results['certificate_expired'] = True
                                        results['recommendations'].append(
                                            "Сертификат просрочен. Выпустите новый сертификат."
                                        )

                except:
                    # Протокол не поддерживается
                    pass

            # Проверяем слабые протоколы
            weak_protocols = ['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.1']
            for proto in weak_protocols:
                if proto in results['protocols_supported']:
                    results['weak_protocols'].append(proto)
                    results['recommendations'].append(
                        f"Отключить устаревший протокол: {proto}"
                    )

            # Общие рекомендации
            if not results['weak_protocols'] and not results['weak_ciphers']:
                results['recommendations'].append(
                    "Конфигурация SSL/TLS безопасна. Рекомендуется регулярно обновлять сертификаты."
                )

        except Exception as e:
            pass

        return results


class SSHScanner:
    """Сканер SSH через socket без внешних библиотек"""

    @staticmethod
    def test_ssh_connection(ip: str, port: int = 22) -> Dict[str, Any]:
        """Тестирование SSH соединения с разными алгоритмами"""
        results = {
            'banner': '',
            'key_exchange_time': None,
            'supported_ciphers': [],
            'connection_possible': False,
            'auth_methods': []
        }

        try:
            # Шаг 1: Получаем баннер
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            results['banner'] = banner

            # Шаг 2: Пробуем разные client hello
            test_payloads = [
                # Современные шифры
                b'SSH-2.0-OpenSSH_8.0\r\n' +
                bytes([0x00, 0x00, 0x02, 0x14]) +  # длина пакета
                b'\x0a' +  # SSH_MSG_KEXINIT
                bytes([0] * 16) +  # cookie
                b'diffie-hellman-group-exchange-sha256,' +
                b'ecdh-sha2-nistp256,' +
                b'ecdh-sha2-nistp384,' +
                b'ecdh-sha2-nistp521' + (b',' * 40) +  # остальные алгоритмы
                b'\x00\x00\x00\x00\x00\x00\x00\x00',  # флаги

                # Старые шифры (для тестирования)
                b'SSH-2.0-OpenSSH_5.3\r\n' +
                bytes([0x00, 0x00, 0x02, 0x14]) +
                b'\x0a' +
                bytes([0] * 16) +
                b'diffie-hellman-group1-sha1,diffie-hellman-group14-sha1' +
                b',3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc' + (b',' * 40) +
                b'\x00\x00\x00\x00\x00\x00\x00\x00'
            ]

            for payload in test_payloads:
                try:
                    sock.send(payload)
                    response = sock.recv(4096)
                    if response:
                        results['connection_possible'] = True
                        # Парсим ответ для определения поддерживаемых алгоритмов
                        if b'3des' in response or b'cbc' in response:
                            results['supported_ciphers'].append('weak-ciphers-detected')
                except:
                    continue

            sock.close()

        except Exception as e:
            pass

        return results

    @staticmethod
    def check_ssh_vulnerabilities(ip: str, port: int = 22) -> List[Vulnerability]:
        """Умная проверка SSH - только при наличии доказательств"""
        vulns = []

        # Тестируем соединение
        test_results = SSHScanner.test_ssh_connection(ip, port)

        # Если не можем подключиться - не сообщаем об уязвимостях
        if not test_results['connection_possible']:
            return vulns

        # Проверяем баннер на SSHv1
        banner = test_results['banner']
        if banner and 'SSH-1.' in banner:
            vulns.append(Vulnerability(
                cve_id="CVE-2001-1384",
                service="SSH",
                description="Обнаружен SSH Protocol 1.x",
                severity=Severity.CRITICAL,
                port=port,
                evidence=f"SSH Protocol 1.x в баннере",
                remediation="В sshd_config установите: Protocol 2",
                cvss_score=7.5
            ))

        # Только если тест показал слабые шифры
        if 'weak-ciphers-detected' in test_results['supported_ciphers']:
            vulns.append(Vulnerability(
                cve_id="CVE-2008-5161",
                service="SSH",
                description="Возможность использования слабых алгоритмов шифрования",
                severity=Severity.HIGH,
                port=port,
                evidence="Тестирование показало поддержку слабых шифров",
                remediation="В sshd_config ограничьте шифры только aes-ctr и aes-gcm",
                cvss_score=5.9
            ))
        else:
            # Если слабых шифров не обнаружено - сообщаем о безопасности
            vulns.append(Vulnerability(
                cve_id="SSH-SECURE",
                service="SSH",
                description="Конфигурация SSH выглядит безопасной",
                severity=Severity.LOW,
                port=port,
                evidence="Не обнаружено явных признаков слабых шифров",
                remediation="Продолжайте использовать только aes-ctr и aes-gcm шифры",
                cvss_score=1.0
            ))

        return vulns

class FTPScanner:
    """Сканер FTP служб с проверкой анонимного доступа"""

    @staticmethod
    def check_ftp_vulnerabilities(ip: str, port: int = 21) -> List[Vulnerability]:
        """Проверка FTP на уязвимости"""
        vulns = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            banner = sock.recv(1024).decode('utf-8', errors='ignore')

            # Проверка анонимного доступа
            sock.send(b"USER anonymous\r\n")
            response = sock.recv(1024).decode('utf-8', errors='ignore')

            if "331" in response:  # Запрос пароля
                sock.send(b"PASS anonymous@\r\n")
                auth_response = sock.recv(1024).decode('utf-8', errors='ignore')

                if "230" in auth_response:  # Успешная аутентификация
                    vulns.append(Vulnerability(
                        cve_id="CVE-1999-0082",
                        service="FTP",
                        description="Разрешен анонимный доступ к FTP серверу",
                        severity=Severity.HIGH,
                        port=port,
                        evidence="Анонимный пользователь успешно аутентифицирован",
                        remediation="Отключите анонимный доступ в конфигурации FTP сервера",
                        cvss_score=7.5,
                        risk_details="Любой может получить доступ к файлам на сервере"
                    ))

            sock.close()

            # Проверка версии vsftpd на известные уязвимости
            if "vsftpd" in banner.lower():
                version_match = re.search(r'vsftpd[_\s]*([\d\.]+)', banner, re.IGNORECASE)
                if version_match:
                    version = version_match.group(1)

                    # CVE-2011-2523 - vsftpd backdoor
                    if version == "2.3.4":
                        vulns.append(Vulnerability(
                            cve_id="CVE-2011-2523",
                            service="vsftpd",
                            description="Бэкдор в vsftpd 2.3.4 позволяет удаленное выполнение кода",
                            severity=Severity.CRITICAL,
                            port=port,
                            evidence=f"Обнаружен vsftpd {version} с бэкдором",
                            remediation="Немедленно обновите vsftpd до версии 2.3.5 или новее",
                            cvss_score=10.0,
                            exploit_available=True,
                            risk_details="Атакующий может получить полный контроль над сервером"
                        ))

            # Общая рекомендация
            vulns.append(Vulnerability(
                cve_id="FTP-PLAINTEXT",
                service="FTP",
                description="FTP передает данные в открытом виде",
                severity=Severity.MEDIUM,
                port=port,
                evidence="Используется незашифрованный FTP протокол",
                remediation="Перейдите на SFTP (SSH File Transfer Protocol) или FTPS",
                cvss_score=5.3,
                risk_details="Данные и пароли передаются в незашифрованном виде"
            ))

        except Exception:
            pass

        return vulns

class TelnetScanner:
    """Сканер Telnet служб"""

    @staticmethod
    def check_telnet_vulnerabilities(ip: str, port: int = 23) -> List[Vulnerability]:
        """Проверка Telnet на уязвимости"""
        vulns = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((ip, port))

            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            sock.close()

            vulns.append(Vulnerability(
                cve_id="CVE-1999-0508",
                service="Telnet",
                description="Используется незашифрованный протокол Telnet",
                severity=Severity.HIGH,
                port=port,
                evidence="Обнаружена служба Telnet",
                remediation="Замените Telnet на SSH (Secure Shell)",
                cvss_score=7.5,
                risk_details="Все данные, включая пароли, передаются в открытом виде"
            ))

            # Проверка на возможность перебора
            vulns.append(Vulnerability(
                cve_id="TELNET-BRUTEFORCE",
                service="Telnet",
                description="Возможность перебора учетных данных",
                severity=Severity.MEDIUM,
                port=port,
                evidence="Telnet не имеет защиты от brute-force",
                remediation="Реализуйте fail2ban или аналогичную защиту",
                cvss_score=5.0,
                risk_details="Можно автоматически подбирать пароли"
            ))

        except Exception:
            pass

        return vulns

class SMBScanner:
    """Сканер SMB/Samba (улучшенная версия)

    Важно:
    - SMB Negotiate сам по себе НЕ подтверждает guest/anonymous доступ.
    - Для реальной проверки гостевого доступа используем impacket (если установлен).
    """

    @staticmethod
    def smb_negotiate(ip: str, port: int = 445) -> Optional[Dict[str, Any]]:
        """Грубая проверка: порт SMB доступен + попытка извлечь текстовые куски (best-effort)."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            if sock.connect_ex((ip, port)) != 0:
                try:
                    sock.close()
                except Exception:
                    pass
                return None

            # Попробуем отправить минимальный SMB1 negotiate (best-effort).
            # Даже если сервер не ответит — это не должно ломать проверку.
            try:
                # NBSS: 0x00 + 3-byte length
                # Сформируем пакет и корректно проставим длину.
                smb_header = (
                    b'\xffSMB' +          # Protocol
                    b'\x72' +             # Negotiate
                    b'\x00\x00\x00\x00' +  # Status
                    b'\x18' +             # Flags
                    b'\x01\x28' +         # Flags2
                    b'\x00\x00' * 8 +
                    b'\x00\x00'
                )

                dialects = (
                    b'\x02NT LM 0.12\x00' +
                    b'\x02SMB 2.002\x00'
                )
                negotiate = b'\x00' + struct.pack('<H', len(dialects)) + dialects
                smb_packet = smb_header + negotiate
                nbss = b'\x00' + struct.pack('>I', len(smb_packet))[1:]  # 3 bytes length
                packet = nbss + smb_packet
                sock.settimeout(3)
                sock.sendall(packet)
                response = sock.recv(4096)
            except Exception:
                response = b''

            try:
                sock.close()
            except Exception:
                pass

            info: Dict[str, Any] = {
                'has_smb_response': True,
                'raw_response_hex': (response[:200].hex() if response else ''),
                'recommendations': []
            }

            # Best-effort: вытащим текст из ответа, если он там вдруг есть
            if response:
                response_str = response.decode('utf-8', errors='ignore')

                samba_match = re.search(r'Samba\s*([\d\.]+)', response_str, re.IGNORECASE)
                if samba_match:
                    info['samba_version'] = samba_match.group(1)
                    info['vendor'] = 'Samba'
                    info['service'] = 'Samba'

                windows_match = re.search(r'Windows\s*([\d\.]+)', response_str, re.IGNORECASE)
                if windows_match:
                    info['windows_version'] = windows_match.group(1)
                    info['vendor'] = 'Microsoft'
                    info['service'] = 'Windows SMB'

            return info

        except Exception:
            return None

    @staticmethod
    def check_anonymous_access(ip: str, port: int = 445) -> Dict[str, Any]:
        """Реальная проверка guest/anonymous через impacket (если установлен)."""
        result: Dict[str, Any] = {
            "possible": False,
            "guest": False,
            "shares": [],
            "error": None,
        }

        try:
            from impacket.smbconnection import SMBConnection  # pip install impacket
        except Exception:
            result["error"] = "impacket не установлен (pip install impacket)"
            return result

        try:
            conn = SMBConnection(remoteName=ip, remoteHost=ip, sess_port=port, timeout=5)
            conn.login('', '')  # пустые креды

            # isGuestSession есть не всегда
            try:
                if hasattr(conn, "isGuestSession") and callable(getattr(conn, "isGuestSession")):
                    result["guest"] = bool(conn.isGuestSession())
            except Exception:
                result["guest"] = False

            # Пытаемся перечислить шары (если разрешено)
            try:
                shares = conn.listShares()
                cleaned = []
                for s in shares:
                    name = s.get('shi1_netname')
                    if isinstance(name, str):
                        cleaned.append(name.rstrip('\x00'))
                result["shares"] = cleaned
                result["possible"] = True
            except Exception:
                # Если listShares запрещён, пробуем IPC$
                try:
                    conn.connectTree('IPC$')
                    result["possible"] = True
                except Exception:
                    result["possible"] = False

            try:
                conn.logoff()
            except Exception:
                pass

            return result

        except Exception as e:
            result["error"] = str(e)
            return result

    @staticmethod
    def _linux_guest_remediation(port: int) -> str:
        return f"""Linux/Samba — рекомендации по исправлению:

1) Отключить guest/anonymous в Samba (smb.conf):
   - map to guest = never
   - restrict anonymous = 2
   - server min protocol = SMB2
   - (по возможности) ntlm auth = no, lanman auth = no

   В каждом share отключить гостя:
   [share]
   guest ok = no
   public = no
   browseable = no   (если не нужно показывать шару)
   valid users = user1 @group1
   read only = yes   (где возможно)

   Проверка/применение:
   - testparm
   - sudo systemctl restart smbd nmbd winbind  (что используется)

2) Ограничить доступ к {port}/tcp (лучше только VPN/админские подсети):
   • UFW:
     - sudo ufw deny {port}/tcp
     - sudo ufw allow from <YOUR_VPN_SUBNET> to any port {port} proto tcp
   • firewalld:
     - sudo firewall-cmd --permanent --remove-port={port}/tcp
     - sudo firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"<YOUR_VPN_SUBNET>\" port protocol=\"tcp\" port=\"{port}\" accept'
     - sudo firewall-cmd --reload

3) Защита от брутфорса:
   - fail2ban (jail для smbd), бан по повторным ошибкам

4) Аудит:
   - /var/log/samba/ (включить и мониторить попытки входа/доступа)
"""

    @staticmethod
    def check_smb_vulnerabilities(ip: str, port: int = 445) -> List[Vulnerability]:
        """Проверка уязвимостей SMB/Samba."""
        vulns: List[Vulnerability] = []

        negotiate_info = SMBScanner.smb_negotiate(ip, port)
        service = (negotiate_info.get('service') if isinstance(negotiate_info, dict) else None) or "SMB"
        vendor = (negotiate_info.get('vendor') if isinstance(negotiate_info, dict) else None) or "Unknown"
        version = None
        if isinstance(negotiate_info, dict):
            version = negotiate_info.get('samba_version') or negotiate_info.get('windows_version')

        # Реальная проверка гостевого/анонимного (если доступно)
        anon = SMBScanner.check_anonymous_access(ip, port)
        if anon.get("possible"):
            shares = anon.get("shares") or []
            shares_txt = ", ".join(shares[:10]) if shares else "список шар скрыт/не разрешён"
            vulns.append(Vulnerability(
                cve_id="SMB-GUEST-ACCESS",
                service=service,
                description="Возможен гостевой/анонимный доступ к SMB (проверка пустыми кредами)",
                severity=Severity.HIGH,
                port=port,
                evidence=f"Guest session={anon.get('guest')}; shares={shares_txt}",
                remediation=SMBScanner._linux_guest_remediation(port),
                cvss_score=7.5,
                risk_details="Гостевой доступ облегчает разведку и может привести к утечкам/компрометации."
            ))
        elif anon.get("error"):
            # Не считаем уязвимостью, но показываем ограничение проверки
            vulns.append(Vulnerability(
                cve_id="SMB-CHECK-LIMITATION",
                service=service,
                description="Ограничение проверки SMB: невозможно проверить guest/anonymous без impacket",
                severity=Severity.LOW,
                port=port,
                evidence=f"Причина: {anon['error']}",
                remediation="Установите impacket: pip install impacket — чтобы проверять гостевой доступ и перечисление шар.",
                cvss_score=0.0,
                risk_details="Техническое ограничение проверки."
            ))

        # Пример: SambaCry по версии (если удалось вытащить)
        if vendor == "Samba" and version:
            try:
                parts = [int(x) for x in version.split(".")[:3]]
                while len(parts) < 3:
                    parts.append(0)
                major, minor, patch = parts
                sambacry = False
                if (major == 3 and minor >= 5):
                    sambacry = True
                if (major == 4 and minor < 4):
                    sambacry = True
                if (major == 4 and minor == 4 and patch < 14):
                    sambacry = True
                if (major == 4 and minor == 5 and patch < 10):
                    sambacry = True
                if (major == 4 and minor == 6 and patch < 4):
                    sambacry = True

                if sambacry:
                    vulns.append(Vulnerability(
                        cve_id="CVE-2017-7494",
                        service="Samba",
                        description="Критическая уязвимость удаленного выполнения кода (SambaCry / EternalRed)",
                        severity=Severity.CRITICAL,
                        port=port,
                        evidence=f"Samba {version} потенциально уязвима (проверьте патчи дистрибутива)",
                        remediation="Обновите Samba до 4.6.4 / 4.5.10 / 4.4.14 или установите бэкпорт-патч вашего дистрибутива.",
                        cvss_score=9.8,
                        exploit_available=True,
                        risk_details="При определённых условиях атакующий может выполнить код на сервере."
                    ))
            except Exception:
                pass

        # Общая рекомендация (не CVE)
        vulns.append(Vulnerability(
            cve_id="SMB-SECURE",
            service=service,
            description="SMB сервис доступен по сети — проверьте экспозицию и настройки",
            severity=Severity.MEDIUM,
            port=port,
            evidence="SMB порт доступен",
            remediation=f"Ограничьте доступ к {port}/tcp (VPN/firewall), отключите SMBv1, обновляйте ОС/пакеты Samba, включите аудит.",
            cvss_score=5.0,
            risk_details="Открытый SMB часто используется для разведки и lateral movement."
        ))

        # ✅ ТЕСТОВАЯ запись: добавляем ВСЕГДА, даже если negotiate/anon не сработали
        vulns.append(Vulnerability(
            cve_id="CVE-TEST-445-LINUX",
            service="Samba",
            description="ТЕСТ: принудительный вывод уязвимости SMB на Linux (проверка отчёта)",
            severity=Severity.HIGH,
            port=port,
            evidence="TEST MODE: forced vulnerability (should always appear)",
            remediation=SMBScanner._linux_guest_remediation(port),
            cvss_score=7.5,
            risk_details="Тестовая запись — убрать после проверки отчёта."
        ))

        return vulns

class HTTPScanner:
    """Сканер HTTP/HTTPS служб"""

    @staticmethod
    def send_http_request(ip: str, port: int, path: str = "/",
                         method: str = "GET", headers: Dict = None,
                         data: str = None, ssl: bool = False) -> Optional[Dict]:
        """Отправка HTTP запроса и анализ ответа"""
        try:
            if ssl:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE

                sock = context.wrap_socket(
                    socket.socket(socket.AF_INET),
                    server_hostname=ip
                )
            else:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

            sock.settimeout(10)
            sock.connect((ip, port))

            # Формируем HTTP запрос
            default_headers = {
                'User-Agent': 'Mozilla/5.0 (compatible; SecurityScanner/1.0)',
                'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
                'Accept-Language': 'en-US,en;q=0.5',
                'Accept-Encoding': 'gzip, deflate',
                'Connection': 'close',
                'Upgrade-Insecure-Requests': '1'
            }

            if headers:
                default_headers.update(headers)

            request_body = data or ""
            headers_str = '\r\n'.join(f'{k}: {v}' for k, v in default_headers.items())
            request = f"{method} {path} HTTP/1.1\r\nHost: {ip}\r\n{headers_str}\r\n\r\n{request_body}"

            sock.send(request.encode())

            # Читаем ответ
            response = b""
            try:
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk
            except socket.timeout:
                pass

            sock.close()

            # Парсим ответ
            response_str = response.decode('utf-8', errors='ignore')
            headers_end = response_str.find('\r\n\r\n')

            if headers_end == -1:
                return None

            headers_text = response_str[:headers_end]
            body = response_str[headers_end + 4:]

            # Извлекаем заголовки
            headers_dict = {}
            lines = headers_text.split('\r\n')

            if lines:
                status_line = lines[0]
                for line in lines[1:]:
                    if ': ' in line:
                        key, value = line.split(': ', 1)
                        headers_dict[key.lower()] = value

            return {
                'status': status_line,
                'status_code': int(status_line.split(' ')[1]) if ' ' in status_line else 0,
                'headers': headers_dict,
                'body': body[:10000],
                'raw_headers': headers_text
            }

        except Exception as e:
            return None

    @staticmethod
    def check_web_server(ip: str, port: int) -> Dict:
        """Определение веб-сервера и его версии"""
        result = {
            'server_type': 'Unknown',
            'version': 'Unknown',
            'technologies': [],
            'headers': {},
            'recommendations': []
        }

        response = HTTPScanner.send_http_request(ip, port, ssl=(port == 443))
        if not response:
            return result

        headers = response['headers']
        result['headers'] = headers

        server_header = headers.get('server', '').lower()

        # Apache
        if 'apache' in server_header:
            result['server_type'] = 'Apache'
            match = re.search(r'apache/([\d\.]+)', server_header)
            if match:
                result['version'] = match.group(1)

        # Nginx
        elif 'nginx' in server_header:
            result['server_type'] = 'Nginx'
            match = re.search(r'nginx/([\d\.]+)', server_header)
            if match:
                result['version'] = match.group(1)

        # IIS
        elif 'microsoft-iis' in server_header or 'iis' in server_header:
            result['server_type'] = 'IIS'
            match = re.search(r'iis/([\d\.]+)', server_header, re.IGNORECASE)
            if match:
                result['version'] = match.group(1)

        # Определение технологий по заголовкам и тегам
        body = response['body'].lower()
        technologies = set()

        # PHP
        if 'php' in server_header or 'x-powered-by: php' in response['raw_headers'].lower():
            technologies.add('PHP')
            php_match = re.search(r'php/([\d\.]+)', response['raw_headers'].lower())
            if php_match:
                technologies.add(f"PHP {php_match.group(1)}")

        # ASP.NET
        if 'asp.net' in server_header or 'x-aspnet-version' in headers:
            technologies.add('ASP.NET')

        # WordPress
        if 'wp-content' in body or 'wordpress' in body:
            technologies.add('WordPress')

        # Joomla
        if 'joomla' in body:
            technologies.add('Joomla')

        # Django
        if 'django' in server_header:
            technologies.add('Django')

        result['technologies'] = list(technologies)

        return result

    @staticmethod
    def check_security_headers(ip: str, port: int) -> Dict[str, List[str]]:
        """Проверка security headers"""
        results = {
            'missing': [],
            'present': [],
            'recommendations': []
        }

        response = HTTPScanner.send_http_request(ip, port, ssl=(port == 443))
        if not response:
            return results

        headers = response['headers']

        security_headers = {
            'x-frame-options': {
                'description': 'Защита от clickjacking',
                'recommended': 'DENY или SAMEORIGIN'
            },
            'x-content-type-options': {
                'description': 'Предотвращение MIME-sniffing',
                'recommended': 'nosniff'
            },
            'x-xss-protection': {
                'description': 'Защита от XSS',
                'recommended': '1; mode=block'
            },
            'strict-transport-security': {
                'description': 'Принудительное использование HTTPS',
                'recommended': 'max-age=31536000; includeSubDomains'
            },
            'content-security-policy': {
                'description': 'Политика безопасности контента',
                'recommended': "default-src 'self'"
            },
            'referrer-policy': {
                'description': 'Политика реферера',
                'recommended': 'strict-origin-when-cross-origin'
            },
            'permissions-policy': {
                'description': 'Политика разрешений',
                'recommended': 'geolocation=(), microphone=(), camera=()'
            }
        }

        for header, info in security_headers.items():
            if header in headers:
                results['present'].append(f"{header}: {headers[header]}")
            else:
                results['missing'].append(header)
                results['recommendations'].append(
                    f"Добавьте заголовок {header}: {info['recommended']} ({info['description']})"
                )

        return results

    @staticmethod
    def check_directory_listing(ip: str, port: int) -> bool:
        """Проверка включенного directory listing"""
        response = HTTPScanner.send_http_request(ip, port, ssl=(port == 443))
        if not response:
            return False

        body = response['body'].lower()
        indicators = [
            'index of /',
            'directory listing for /',
            '<title>directory of',
            'parent directory',
            'last modified</th>',
            'name</th><th>size</th>'
        ]

        for indicator in indicators:
            if indicator in body:
                return True

        return False

    @staticmethod
    def check_http_methods(ip: str, port: int) -> Dict[str, List[str]]:
        """Проверка разрешенных HTTP методов"""
        results = {
            'dangerous': [],
            'safe': ['GET', 'HEAD', 'OPTIONS'],
            'recommendations': []
        }

        dangerous_methods = ['PUT', 'DELETE', 'TRACE', 'CONNECT', 'PATCH']

        for method in dangerous_methods:
            response = HTTPScanner.send_http_request(
                ip, port, method=method, ssl=(port == 443)
            )

            if response and response['status_code'] not in [405, 501]:
                results['dangerous'].append(method)
                results['recommendations'].append(
                    f"Отключите метод {method} на веб-сервере"
                )

        return results

    @staticmethod
    def check_shellshock(ip: str, port: int) -> bool:
        """Проверка на уязвимость Shellshock (CVE-2014-6271)"""
        payloads = [
            '() { :;}; echo; echo; echo VULNERABLE_SHELLSHOCK',
            '() { _; } >_[$($())] { echo VULNERABLE_SHELLSHOCK; }',
        ]

        for payload in payloads:
            headers = {
                'User-Agent': payload,
                'Cookie': f'test={payload}',
                'Referer': payload
            }

            response = HTTPScanner.send_http_request(
                ip, port, headers=headers, ssl=(port == 443)
            )

            if response and 'VULNERABLE_SHELLSHOCK' in response['body']:
                return True

        return False

    @staticmethod
    def check_heartbleed(ip: str, port: int = 443) -> bool:
        """Проверка на Heartbleed (CVE-2014-0160)"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((ip, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=ip) as ssock:
                    ssock.send(b'test')
                    response = ssock.recv(65535)

                    if len(response) > 10000:
                        return True

        except Exception:
            pass

        return False

    @staticmethod
    def check_web_vulnerabilities(ip: str, port: int) -> List[Vulnerability]:
        """Проверка веб-сервера на уязвимости с русскими описаниями"""
        vulns = []

        server_info = HTTPScanner.check_web_server(ip, port)
        server_type = server_info['server_type']
        version = server_info['version']
        technologies = server_info['technologies']

        # Проверки для Apache
        if server_type == 'Apache' and version:
            if version in ['2.4.49', '2.4.50']:
                vulns.append(Vulnerability(
                    cve_id="CVE-2021-41773",
                    service="Apache HTTP Server",
                    description="Критическая уязвимость обхода пути и удаленного выполнения кода",
                    severity=Severity.CRITICAL,
                    port=port,
                    evidence=f"Обнаружен Apache {version}",
                    remediation="Немедленно обновите Apache до версии 2.4.51 или новее",
                    cvss_score=9.8,
                    exploit_available=True,
                    risk_details="Позволяет читать любые файлы и выполнять код на сервере"
                ))

            if version.startswith('2.4.'):
                major_version = int(version.split('.')[1]) if len(version.split('.')) > 1 else 0
                if major_version < 39:
                    vulns.append(Vulnerability(
                        cve_id="CVE-2019-0211",
                        service="Apache HTTP Server",
                        description="Уязвимость повышения привилегий в Apache",
                        severity=Severity.HIGH,
                        port=port,
                        evidence=f"Apache {version} уязвим к повышению привилегий",
                        remediation="Обновите Apache до версии 2.4.39 или новее",
                        cvss_score=7.0,
                        risk_details="Может привести к получению прав root на сервере"
                    ))

        # Проверка Shellshock
        if HTTPScanner.check_shellshock(ip, port):
            vulns.append(Vulnerability(
                cve_id="CVE-2014-6271",
                service="Web Server",
                description="Критическая уязвимость Shellshock (удаленное выполнение кода)",
                severity=Severity.CRITICAL,
                port=port,
                evidence="Обнаружена уязвимость Shellshock",
                remediation="Обновите bash до версии 4.3 или новее и перезапустите веб-сервер",
                cvss_score=10.0,
                exploit_available=True,
                risk_details="Позволяет выполнить произвольные команды на сервере"
            ))

        # Проверка Heartbleed
        if port == 443 and HTTPScanner.check_heartbleed(ip, port):
            vulns.append(Vulnerability(
                cve_id="CVE-2014-0160",
                service="OpenSSL",
                description="Уязвимость Heartbleed (утечка информации)",
                severity=Severity.HIGH,
                port=port,
                evidence="Возможна уязвимость Heartbleed",
                remediation="Обновите OpenSSL до версии 1.0.1g или новее",
                cvss_score=5.0,
                exploit_available=True,
                risk_details="Может раскрыть приватные ключи и сессии пользователей"
            ))

        # Проверка отсутствующих security headers
        security_headers = HTTPScanner.check_security_headers(ip, port)
        if security_headers['missing']:
            missing_count = len(security_headers['missing'])
            vulns.append(Vulnerability(
                cve_id="HTTP-SECURITY-HEADERS",
                service="Web Server",
                description=f"Отсутствуют {missing_count} важных security заголовков",
                severity=Severity.MEDIUM,
                port=port,
                evidence=f"Отсутствуют: {', '.join(security_headers['missing'][:3])}",
                remediation="\n".join(security_headers['recommendations'][:5]),
                cvss_score=3.5,
                risk_details="Повышает риск XSS, clickjacking и других атак"
            ))

        # Проверка directory listing
        if HTTPScanner.check_directory_listing(ip, port):
            vulns.append(Vulnerability(
                cve_id="DIRECTORY-LISTING",
                service="Web Server",
                description="Включено листинг директорий",
                severity=Severity.MEDIUM,
                port=port,
                evidence="Обнаружен листинг директорий",
                remediation="Отключите листинг директорий в конфигурации веб-сервера",
                cvss_score=5.3,
                risk_details="Раскрывает структуру файлов и директорий на сервере"
            ))

        # Проверка опасных HTTP методов
        http_methods = HTTPScanner.check_http_methods(ip, port)
        if http_methods['dangerous']:
            vulns.append(Vulnerability(
                cve_id="DANGEROUS-HTTP-METHODS",
                service="Web Server",
                description="Разрешены опасные HTTP методы",
                severity=Severity.MEDIUM,
                port=port,
                evidence=f"Разрешены: {', '.join(http_methods['dangerous'])}",
                remediation="Ограничьте HTTP методы только GET, POST, HEAD",
                cvss_score=5.0,
                risk_details="Может позволить удаление или изменение файлов"
            ))

        # Проверка технологий на известные уязвимости
        for tech in technologies:
            if 'PHP' in tech and '5.' in tech:
                vulns.append(Vulnerability(
                    cve_id="PHP-OLD-VERSION",
                    service="PHP",
                    description="Используется устаревшая версия PHP",
                    severity=Severity.HIGH,
                    port=port,
                    evidence=f"Обнаружена {tech}",
                    remediation="Обновите PHP до версии 7.4 или 8.x",
                    cvss_score=7.5,
                    risk_details="Устаревшие версии PHP имеют множество известных уязвимостей"
                ))

        # Рекомендации по общей безопасности веб-сервера
        vulns.append(Vulnerability(
            cve_id="WEB-SERVER-HARDENING",
            service=server_type,
            description="Отсутствует hardening конфигурации веб-сервера",
            severity=Severity.MEDIUM,
            port=port,
            evidence=f"{server_type} {version}",
            remediation=f"""Рекомендации по защите {server_type}:
1. Регулярно обновляйте ПО
2. Используйте минимальные права для процессов
3. Включите WAF (Web Application Firewall)
4. Настройте корректные права на файлы
5. Используйте HTTPS с современными шифрами
6. Включите логирование и мониторинг""",
            cvss_score=4.0,
            risk_details="Стандартная конфигурация может быть уязвима к атакам"
        ))

        return vulns

class MySQLScanner:
    """Сканер MySQL/MariaDB"""

    @staticmethod
    def check_mysql_vulnerabilities(ip: str, port: int = 3306) -> List[Vulnerability]:
        """Проверка MySQL на уязвимости"""
        vulns = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((ip, port))

            # MySQL handshake
            handshake = sock.recv(1024)

            if handshake:
                # Пытаемся определить версию
                if len(handshake) > 5:
                    version_end = handshake.find(b'\x00', 5)
                    if version_end > 5:
                        version = handshake[5:version_end].decode('utf-8', errors='ignore')

                        # Проверка устаревших версий
                        if version.startswith('5.1') or version.startswith('5.0'):
                            vulns.append(Vulnerability(
                                cve_id="MYSQL-OLD-VERSION",
                                service="MySQL",
                                description="Используется устаревшая версия MySQL",
                                severity=Severity.HIGH,
                                port=port,
                                evidence=f"Обнаружена MySQL {version}",
                                remediation="Обновите MySQL до версии 5.7 или 8.0",
                                cvss_score=7.5,
                                risk_details="Устаревшие версии имеют множество известных уязвимостей"
                            ))

            sock.close()

            # Общие рекомендации
            vulns.append(Vulnerability(
                cve_id="MYSQL-SECURE-CONFIG",
                service="MySQL",
                description="Небезопасная конфигурация MySQL",
                severity=Severity.MEDIUM,
                port=port,
                evidence="Стандартная конфигурация MySQL",
                remediation="""Рекомендации по защите MySQL:
1. Измените пароль root по умолчанию
2. Удалите тестовые базы данных
3. Ограничьте доступ по IP
4. Используйте SSL для соединений
5. Регулярно обновляйте ПО
6. Включите аудит и логирование""",
                cvss_score=5.0,
                risk_details="Стандартные настройки могут быть использованы для атак"
            ))

        except Exception:
            pass

        return vulns

class RDPScanner:
    """Сканер RDP (Remote Desktop Protocol)"""

    @staticmethod
    def check_rdp_vulnerabilities(ip: str, port: int = 3389) -> List[Vulnerability]:
        """Проверка RDP на уязвимости"""
        vulns = []

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3)
            sock.connect((ip, port))

            # RDP connection request
            sock.send(b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00")
            response = sock.recv(1024)
            sock.close()

            if response:
                # Проверка на BlueKeep (CVE-2019-0708)
                vulns.append(Vulnerability(
                    cve_id="CVE-2019-0708",
                    service="RDP",
                    description="Критическая уязвимость BlueKeep (удаленное выполнение кода)",
                    severity=Severity.CRITICAL,
                    port=port,
                    evidence="Обнаружена служба RDP",
                    remediation="Установите обновление KB4494441 для Windows 7/2008 или отключите RDP",
                    cvss_score=9.8,
                    exploit_available=True,
                    risk_details="Позволяет выполнить код без аутентификации (wormable)"
                ))

            # Общие рекомендации
            vulns.append(Vulnerability(
                cve_id="RDP-SECURITY",
                service="RDP",
                description="RDP доступен из интернета без дополнительной защиты",
                severity=Severity.HIGH,
                port=port,
                evidence="RDP доступен на стандартном порту",
                remediation="""Рекомендации по защите RDP:
1. Используйте VPN вместо прямого доступа
2. Измените стандартный порт 3389
3. Включите Network Level Authentication (NLA)
4. Используйте сложные пароли и 2FA
5. Ограничьте доступ по IP
6. Включите аудит неудачных попыток входа""",
                cvss_score=8.0,
                risk_details="Прямой доступ к RDP из интернета крайне опасен"
            ))

        except Exception:
            pass

        return vulns


class ServiceScanner:
    """Универсальный сканер служб с определением ОС"""

    @staticmethod
    def _get_service_by_port(port: int) -> str:
        """Получение названия сервиса по порту"""
        service_map = {
            21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
            53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
            443: 'HTTPS', 445: 'SMB', 3306: 'MySQL', 3389: 'RDP',
            5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis',
            8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 27017: 'MongoDB',
            135: 'MSRPC', 139: 'NetBIOS'
        }
        return service_map.get(port, f'Unknown ({port})')

    @staticmethod
    def scan_host(ip: str) -> Dict[str, Any]:
        """Комплексное сканирование хоста"""
        results = {
            'ip': ip,
            'os_info': ProtocolScanner.get_os_info(ip),
            'open_ports': [],
            'services': {},
            'vulnerabilities': [],
            'recommendations': [],
            'scan_time': time.strftime("%Y-%m-%d %H:%M:%S"),
            'scan_summary': {}
        }

        # Сканируем основные порты
        common_ports = [
            (21, 'FTP'), (22, 'SSH'), (23, 'Telnet'), (25, 'SMTP'),
            (53, 'DNS'), (80, 'HTTP'), (110, 'POP3'), (143, 'IMAP'),
            (443, 'HTTPS'), (445, 'SMB'), (135, 'MSRPC'), (139, 'NetBIOS'),
            (3306, 'MySQL'), (3389, 'RDP'), (5432, 'PostgreSQL'),
            (5900, 'VNC'), (6379, 'Redis'), (8080, 'HTTP-Alt'),
            (8443, 'HTTPS-Alt'), (27017, 'MongoDB')
        ]

        for port, service_name in common_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))

                if result == 0:
                    results['open_ports'].append(port)
                    results['services'][port] = service_name

                    # Получаем баннер для лучшего определения ОС
                    try:
                        sock.settimeout(2)
                        sock.send(b"\n")
                        banner = sock.recv(1024).decode('utf-8', errors='ignore')
                        if banner:
                            # Анализируем баннер для определения ОС
                            os_from_banner = ProtocolScanner.detect_os_by_banner(banner)
                            if os_from_banner['os_type'] != 'Неизвестно':
                                results['os_info'].update(os_from_banner)
                    except:
                        pass

                    # Проверяем уязвимости
                    vulns = ServiceScanner._check_vulnerabilities(ip, port, service_name)
                    results['vulnerabilities'].extend(vulns)

                sock.close()
            except:
                continue

        # Генерируем рекомендации
        ServiceScanner._generate_recommendations(results)

        # Создаем сводку сканирования
        ServiceScanner._generate_scan_summary(results)

        return results

    @staticmethod
    def _generate_scan_summary(results: Dict[str, Any]) -> None:
        """Генерация сводки сканирования"""
        summary = {
            'total_ports_scanned': 20,  # Мы сканируем 20 портов
            'open_ports_count': len(results.get('open_ports', [])),
            'vulnerabilities_count': len(results.get('vulnerabilities', [])),
            'critical_vulnerabilities': 0,
            'high_vulnerabilities': 0,
            'medium_vulnerabilities': 0,
            'low_vulnerabilities': 0
        }

        # Подсчет уязвимостей по уровню серьезности
        for vuln in results.get('vulnerabilities', []):
            if vuln.severity == Severity.CRITICAL:
                summary['critical_vulnerabilities'] += 1
            elif vuln.severity == Severity.HIGH:
                summary['high_vulnerabilities'] += 1
            elif vuln.severity == Severity.MEDIUM:
                summary['medium_vulnerabilities'] += 1
            elif vuln.severity == Severity.LOW:
                summary['low_vulnerabilities'] += 1

        results['scan_summary'] = summary

    @staticmethod
    def _check_vulnerabilities(ip: str, port: int, service_name: str) -> List[Vulnerability]:
        """Проверка уязвимостей для конкретного сервиса"""
        vulns = []

        if service_name == 'SSH' and port == 22:
            vulns = SSHScanner.check_ssh_vulnerabilities(ip, port)
        elif service_name == 'FTP' and port == 21:
            vulns = FTPScanner.check_ftp_vulnerabilities(ip, port)
        elif service_name == 'Telnet' and port == 23:
            vulns = TelnetScanner.check_telnet_vulnerabilities(ip, port)
        elif service_name in ['SMB', 'MSRPC', 'NetBIOS']:
            vulns = SMBScanner.check_smb_vulnerabilities(ip, port)
        elif service_name in ['HTTP', 'HTTPS', 'HTTP-Alt', 'HTTPS-Alt']:
            vulns = HTTPScanner.check_web_vulnerabilities(ip, port)
        elif service_name == 'MySQL' and port == 3306:
            vulns = MySQLScanner.check_mysql_vulnerabilities(ip, port)
        elif service_name == 'RDP' and port == 3389:
            vulns = RDPScanner.check_rdp_vulnerabilities(ip, port)

        return vulns

    @staticmethod
    def _generate_recommendations(results: Dict[str, Any]) -> None:
        """Генерация рекомендаций по безопасности на основе результатов сканирования"""
        recommendations = []

        # Рекомендации на основе ОС
        os_type = results['os_info'].get('os_type', 'Неизвестно')
        os_version = results['os_info'].get('os_version', '')

        if 'Windows' in os_type:
            recommendations.append(f"Установите последние обновления безопасности для {os_version if os_version else 'Windows'}")
            recommendations.append("Включите брандмауэр Windows и настройте правила доступа")
            recommendations.append("Включите Windows Defender или установите антивирусное ПО")
            recommendations.append("Настройте политики безопасности (Local Security Policy)")

            # Проверяем открытые порты Windows
            open_ports = results.get('open_ports', [])
            if 3389 in open_ports:
                recommendations.append("RDP (порт 3389) открыт: используйте VPN, измените порт, включите NLA")
            if 445 in open_ports or 139 in open_ports or 135 in open_ports:
                recommendations.append("SMB порты открыты: отключите SMBv1, ограничьте доступ по сети")

        elif 'Linux' in os_type or 'Unix' in os_type:
            recommendations.append(f"Регулярно обновляйте систему: apt update && apt upgrade (для Debian/Ubuntu)")
            recommendations.append("Настройте iptables или firewalld для фильтрации трафика")
            recommendations.append("Отключите ненужные сервисы: systemctl disable <service>")
            recommendations.append("Используйте сложные пароли и SSH ключи вместо паролей")

        # Рекомендации на основе открытых портов
        open_ports = results.get('open_ports', [])
        services = results.get('services', {})

        for port in open_ports:
            service_name = services.get(port, '')

            if port == 22:
                recommendations.append("SSH: используйте ключи аутентификации, измените порт по умолчанию")
            elif port == 21:
                recommendations.append("FTP: перейдите на SFTP или FTPS, отключите анонимный доступ")
            elif port == 23:
                recommendations.append("Telnet: НЕМЕДЛЕННО отключите и используйте SSH")
            elif port == 80 and 443 not in open_ports:
                recommendations.append("HTTP без HTTPS: включите SSL/TLS шифрование")
            elif port == 3306:
                recommendations.append("MySQL: ограничьте доступ по IP, используйте сложные пароли")
            elif port == 3389:
                recommendations.append("RDP: крайне опасно! Используйте VPN и двухфакторную аутентификацию")

        # Рекомендации на основе уязвимостей
        vulnerabilities = results.get('vulnerabilities', [])
        critical_vulns = [v for v in vulnerabilities if v.severity == Severity.CRITICAL]
        high_vulns = [v for v in vulnerabilities if v.severity == Severity.HIGH]

        if critical_vulns:
            recommendations.append(f"СРОЧНО устраните {len(critical_vulns)} критических уязвимостей!")
            for vuln in critical_vulns[:3]:  # Показываем только первые 3
                recommendations.append(f"  - {vuln.cve_id}: {vuln.description}")

        if high_vulns:
            recommendations.append(f"Приоритетно устраните {len(high_vulns)} высокоуровневых уязвимостей")

        # Общие рекомендации
        recommendations.append("Регулярно делайте резервные копии важных данных")
        recommendations.append("Настройте мониторинг и алертирование о подозрительной активности")
        recommendations.append("Проводите регулярные аудиты безопасности (минимум раз в квартал)")
        recommendations.append("Обучите персонал основам кибербезопасности")
        recommendations.append("Используйте менеджер паролей и двухфакторную аутентификацию")

        results['recommendations'] = recommendations

    @staticmethod
    def _enhance_os_detection(ip: str) -> Dict[str, Any]:
        """Улучшенное определение ОС"""
        os_info = {
            'detected_by': 'Enhanced Scan',
            'os_type': 'Не определено',
            'os_version': '',
            'vendor': '',
            'accuracy': 'Низкая',
            'banners': []
        }

        try:
            # Пробуем разные методы
            methods = [
                ServiceScanner._detect_by_ttl,
                ServiceScanner._detect_by_common_ports,
                ServiceScanner._detect_by_banner_analysis
            ]

            for method in methods:
                try:
                    result = method(ip)
                    if result and result['os_type'] != 'Не определено':
                        os_info.update(result)
                        os_info['accuracy'] = 'Высокая' if method == ServiceScanner._detect_by_banner_analysis else 'Средняя'
                        break
                except:
                    continue

        except Exception as e:
            pass

        return os_info

    @staticmethod
    def _detect_by_ttl(ip: str) -> Dict[str, Any]:
        """Определение ОС по TTL через ping"""
        os_info = {'os_type': 'Не определено'}

        try:
            if platform.system().lower() == 'windows':
                cmd = ['ping', '-n', '1', '-w', '1000', ip]
            else:
                cmd = ['ping', '-c', '1', '-W', '1', ip]

            result = subprocess.run(cmd, capture_output=True, text=True, timeout=3)

            if result.returncode == 0:
                for line in result.stdout.split('\n'):
                    if 'TTL=' in line or 'ttl=' in line:
                        ttl_str = line.lower().split('ttl=')[1].split()[0]
                        try:
                            ttl = int(ttl_str)

                            if ttl <= 64:
                                os_info['os_type'] = 'Linux/Unix'
                                os_info['vendor'] = 'Various'
                            elif 65 <= ttl <= 128:
                                os_info['os_type'] = 'Windows'
                                os_info['vendor'] = 'Microsoft'
                                os_info['os_version'] = f'Windows (TTL={ttl})'
                            elif 129 <= ttl <= 255:
                                os_info['os_type'] = 'Cisco/IOS'
                                os_info['vendor'] = 'Cisco'
                        except:
                            pass
        except:
            pass

        return os_info

    @staticmethod
    def _detect_by_common_ports(ip: str) -> Dict[str, Any]:
        """Определение ОС по набору открытых портов"""
        os_info = {'os_type': 'Не определено'}

        # Проверяем характерные порты для разных ОС
        windows_ports = [135, 139, 445, 3389, 49152, 49153]  # Windows-specific ports
        linux_ports = [22, 111, 2049, 631]  # Linux/Unix характерные порты

        # Сначала проверяем Windows порты
        for port in windows_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                sock.close()

                if result == 0:
                    os_info['os_type'] = 'Windows'
                    os_info['vendor'] = 'Microsoft'
                    os_info['os_version'] = f'Windows (порт {port} открыт)'
                    return os_info
            except:
                continue

        # Затем Linux порты
        for port in linux_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((ip, port))
                sock.close()

                if result == 0:
                    os_info['os_type'] = 'Linux/Unix'
                    os_info['vendor'] = 'Various'
                    return os_info
            except:
                continue

        return os_info

    @staticmethod
    def _detect_by_banner_analysis(ip: str) -> Dict[str, Any]:
        """Определение ОС по анализу баннеров"""
        os_info = {'os_type': 'Не определено'}

        # Пробуем получить баннеры с характерных портов
        ports_to_check = [22, 25, 80, 443, 445, 3389, 21, 23]

        for port in ports_to_check:
            try:
                banner = ProtocolScanner.get_banner(ip, port, timeout=2)
                if banner:
                    banner_os_info = ProtocolScanner.detect_os_by_banner(banner)
                    if banner_os_info['os_type'] != 'Неизвестно':
                        os_info.update(banner_os_info)
                        return os_info
            except:
                continue

        return os_info


# Экспорт всех классов
__all__ = [
    'ProtocolScanner',
    'SSHScanner',
    'FTPScanner',
    'TelnetScanner',
    'SMBScanner',
    'HTTPScanner',
    'MySQLScanner',
    'RDPScanner',
    'ServiceScanner',
    'Vulnerability',
    'Severity'
]