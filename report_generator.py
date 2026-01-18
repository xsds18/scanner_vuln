"""
Генератор отчетов на русском языке
"""

import json
import datetime
from typing import Dict, List, Any
from protocol_scanners import Vulnerability, Severity


class ReportGenerator:
    """Генератор отчетов на русском языке"""

    @staticmethod
    def generate_html_report(scan_results: Dict[str, Any]) -> str:
        """Генерация HTML отчета на русском языке"""

        html = f"""
        <!DOCTYPE html>
        <html lang="ru">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>Отчет сканирования уязвимостей</title>
            <style>
                body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; padding: 20px; background: #f5f5f5; color: #333; }}
                .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
                .header {{ text-align: center; border-bottom: 3px solid #007acc; padding-bottom: 20px; margin-bottom: 30px; }}
                .header h1 {{ color: #007acc; margin: 0; }}
                .summary {{ background: #e8f4fc; padding: 20px; border-radius: 5px; margin-bottom: 30px; }}
                .summary-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; }}
                .summary-item {{ background: white; padding: 15px; border-radius: 5px; text-align: center; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }}
                .summary-item.critical {{ background: #ffe6e6; border-left: 4px solid #dc3545; }}
                .summary-item.high {{ background: #fff3cd; border-left: 4px solid #fd7e14; }}
                .summary-item.medium {{ background: #fff3cd; border-left: 4px solid #ffc107; }}
                .summary-item.low {{ background: #d4edda; border-left: 4px solid #28a745; }}
                .section {{ margin-bottom: 30px; }}
                .section-title {{ color: #007acc; border-bottom: 2px solid #007acc; padding-bottom: 10px; margin-bottom: 20px; }}
                table {{ width: 100%; border-collapse: collapse; margin-bottom: 20px; }}
                th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
                th {{ background-color: #007acc; color: white; }}
                tr:hover {{ background-color: #f5f5f5; }}
                .critical-row {{ background-color: #ffe6e6; }}
                .high-row {{ background-color: #fff3cd; }}
                .medium-row {{ background-color: #e8f4fc; }}
                .low-row {{ background-color: #d4edda; }}
                .severity {{ padding: 5px 10px; border-radius: 3px; font-weight: bold; }}
                .severity-critical {{ background: #dc3545; color: white; }}
                .severity-high {{ background: #fd7e14; color: white; }}
                .severity-medium {{ background: #ffc107; color: black; }}
                .severity-low {{ background: #28a745; color: white; }}
                .recommendation {{ background: #f8f9fa; padding: 15px; border-left: 4px solid #007acc; margin-bottom: 10px; border-radius: 3px; }}
                .timestamp {{ color: #666; font-size: 0.9em; margin-top: 30px; padding-top: 20px; border-top: 1px solid #ddd; }}
                .os-badge {{ display: inline-block; padding: 3px 8px; background: #6c757d; color: white; border-radius: 12px; font-size: 0.8em; margin-left: 5px; }}
                .windows-badge {{ background: #0078d4; }}
                .linux-badge {{ background: #1793d1; }}
                .unknown-badge {{ background: #6c757d; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>📊 Отчет сканирования уязвимостей</h1>
                    <p>Дата сканирования: {scan_results.get('start_time', 'Неизвестно')}</p>
                    <p>Цель: {scan_results.get('target', 'Не указано')}</p>
                </div>
        """

        # Сводка
        summary = scan_results.get('summary', {})
        html += f"""
                <div class="section">
                    <h2 class="section-title">📈 Сводка результатов</h2>
                    <div class="summary-grid">
                        <div class="summary-item">
                            <h3>Всего хостов</h3>
                            <p style="font-size: 24px; font-weight: bold;">{summary.get('total_hosts', 0)}</p>
                        </div>
                        <div class="summary-item">
                            <h3>Активных хостов</h3>
                            <p style="font-size: 24px; font-weight: bold;">{summary.get('alive_hosts', 0)}</p>
                        </div>
                        <div class="summary-item">
                            <h3>Обнаружено ОС</h3>
                            <p style="font-size: 24px; font-weight: bold;">{len(summary.get('os_detected', {}))}</p>
                        </div>
                        <div class="summary-item">
                            <h3>Открытых портов</h3>
                            <p style="font-size: 24px; font-weight: bold;">{summary.get('open_ports', 0)}</p>
                        </div>
                        <div class="summary-item critical">
                            <h3>Критических уязвимостей</h3>
                            <p style="font-size: 24px; font-weight: bold;">{summary.get('critical_vulns', 0)}</p>
                        </div>
                        <div class="summary-item high">
                            <h3>Высоких уязвимостей</h3>
                            <p style="font-size: 24px; font-weight: bold;">{summary.get('high_vulns', 0)}</p>
                        </div>
                    </div>
                </div>
        """

        # Обнаруженные ОС
        if 'os_detected' in summary and summary['os_detected']:
            html += """
                <div class="section">
                    <h2 class="section-title">🖥️ Обнаруженные операционные системы</h2>
                    <table>
                        <thead>
                            <tr>
                                <th>Тип ОС</th>
                                <th>Количество хостов</th>
                                <th>Процент</th>
                            </tr>
                        </thead>
                        <tbody>
            """

            total_hosts = summary.get('alive_hosts', 1)
            for os_type, count in summary['os_detected'].items():
                percentage = (count / total_hosts) * 100
                badge_class = ""
                if 'windows' in os_type.lower():
                    badge_class = "windows-badge"
                elif 'linux' in os_type.lower():
                    badge_class = "linux-badge"
                else:
                    badge_class = "unknown-badge"

                html += f"""
                            <tr>
                                <td><span class="os-badge {badge_class}">{os_type}</span></td>
                                <td>{count}</td>
                                <td>{percentage:.1f}%</td>
                            </tr>
                """

            html += """
                        </tbody>
                    </table>
                </div>
            """

        # Обнаруженные хосты
        html += """
                <div class="section">
                    <h2 class="section-title">🔍 Обнаруженные хосты</h2>
                    <table>
                        <thead>
                            <tr>
                                <th>IP адрес</th>
                                <th>Статус</th>
                                <th>ОС</th>
                                <th>Портов</th>
                                <th>Уязвимостей</th>
                            </tr>
                        </thead>
                        <tbody>
        """

        for host in scan_results.get('hosts', []):
            if host.get('alive'):
                status = "✅ Активен"
                status_class = ""
            else:
                status = "❌ Неактивен"
                status_class = ""

            os_type = host.get('os_info', {}).get('os_type', 'Не определено')
            ports_count = len(host.get('open_ports', []))
            vulns_count = len(host.get('vulnerabilities', []))

            html += f"""
                            <tr>
                                <td><strong>{host.get('ip', '')}</strong></td>
                                <td>{status}</td>
                                <td>{os_type}</td>
                                <td>{ports_count}</td>
                                <td>{vulns_count}</td>
                            </tr>
            """

        html += """
                        </tbody>
                    </table>
                </div>
        """

        # Уязвимости
        all_vulns = []
        for host in scan_results.get('hosts', []):
            for vuln in host.get('vulnerabilities', []):
                vuln['host_ip'] = host.get('ip')
                vuln['os_info'] = host.get('os_info', {}).get('os_type', 'Неизвестно')
                all_vulns.append(vuln)

        if all_vulns:
            # Группируем по критичности
            html += """
                <div class="section">
                    <h2 class="section-title">⚠️ Обнаруженные уязвимости</h2>
            """

            # Сортируем по критичности
            severity_order = {'КРИТИЧЕСКИЙ': 0, 'ВЫСОКИЙ': 1, 'СРЕДНИЙ': 2, 'НИЗКИЙ': 3}
            all_vulns.sort(key=lambda x: severity_order.get(x.get('severity', 'НИЗКИЙ'), 3))

            for vuln in all_vulns:
                severity = vuln.get('severity', 'НЕИЗВЕСТНО')
                severity_class = f"severity-{severity.lower().replace('ий', '').replace('ий', '')}"

                row_class = ""
                if severity == 'КРИТИЧЕСКИЙ':
                    row_class = "critical-row"
                elif severity == 'ВЫСОКИЙ':
                    row_class = "high-row"
                elif severity == 'СРЕДНИЙ':
                    row_class = "medium-row"
                else:
                    row_class = "low-row"

                html += f"""
                    <div class="recommendation {row_class}">
                        <h4>
                            <span class="severity {severity_class}">{severity}</span>
                            {vuln.get('cve_id', 'Без CVE')} - {vuln.get('host_ip', '')}:{vuln.get('port', '')}
                            <small>(ОС: {vuln.get('os_info', 'Неизвестно')})</small>
                        </h4>
                        <p><strong>Описание:</strong> {vuln.get('description', '')}</p>
                        <p><strong>Риск:</strong> {vuln.get('risk_details', 'Не указан')}</p>
                        <p><strong>Рекомендации по исправлению:</strong><br>{vuln.get('remediation', '').replace('/n', '<br>')}</p>
                """

                if vuln.get('exploit_available'):
                    html += '<p><strong>⚠️ ДОСТУПНЫ ЭКСПЛОЙТЫ!</strong></p>'

                html += """
                    </div>
                """

            html += """
                </div>
            """

        # Общие рекомендации
        html += """
                <div class="section">
                    <h2 class="section-title">🛡️ Общие рекомендации по безопасности</h2>
                    <div class="recommendation">
                        <h4>1. Регулярное обновление ПО</h4>
                        <p>Устанавливайте обновления безопасности для всех операционных систем и приложений.</p>
                    </div>
                    <div class="recommendation">
                        <h4>2. Настройка межсетевого экрана</h4>
                        <p>Ограничьте доступ к сервисам только с доверенных IP адресов.</p>
                    </div>
                    <div class="recommendation">
                        <h4>3. Использование сложных паролей</h4>
                        <p>Применяйте политики сложных паролей и двухфакторную аутентификацию.</p>
                    </div>
                    <div class="recommendation">
                        <h4>4. Мониторинг и логирование</h4>
                        <p>Настройте централизованное логирование и мониторинг сетевой активности.</p>
                    </div>
                    <div class="recommendation">
                        <h4>5. Резервное копирование</h4>
                        <p>Регулярно создавайте и тестируйте резервные копии критически важных данных.</p>
                    </div>
                    <div class="recommendation">
                        <h4>6. Обучение сотрудников</h4>
                        <p>Проводите регулярное обучение сотрудников по вопросам информационной безопасности.</p>
                    </div>
                </div>
        """

        # Время сканирования
        html += f"""
                <div class="timestamp">
                    <p>Отчет сгенерирован: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
                    <p>Длительность сканирования: {scan_results.get('duration', 0):.1f} секунд</p>
                    <p>Сканер: Network Vulnerability Scanner v2.0</p>
                </div>
            </div>
        </body>
        </html>
        """

        return html

    @staticmethod
    def generate_text_report(scan_results: Dict[str, Any]) -> str:
        """Генерация текстового отчета на русском языке"""
        report = []
        report.append("=" * 70)
        report.append("               ОТЧЕТ СКАНИРОВАНИЯ УЯЗВИМОСТЕЙ")
        report.append("=" * 70)
        report.append(f"Дата сканирования: {scan_results.get('start_time', 'Неизвестно')}")
        report.append(f"Цель: {scan_results.get('target', 'Не указано')}")
        report.append(f"Длительность: {scan_results.get('duration', 0):.1f} секунд")
        report.append("")

        # Сводка
        summary = scan_results.get('summary', {})
        report.append("СВОДКА РЕЗУЛЬТАТОВ")
        report.append("-" * 70)
        report.append(f"Всего хостов: {summary.get('total_hosts', 0)}")
        report.append(f"Активных хостов: {summary.get('alive_hosts', 0)}")
        report.append(f"Открытых портов: {summary.get('open_ports', 0)}")
        report.append(f"Уязвимостей: {summary.get('vulnerabilities', 0)}")
        report.append(f"Критических уязвимостей: {summary.get('critical_vulns', 0)}")
        report.append("")

        # Обнаруженные ОС
        if 'os_detected' in summary and summary['os_detected']:
            report.append("ОБНАРУЖЕННЫЕ ОПЕРАЦИОННЫЕ СИСТЕМЫ")
            report.append("-" * 70)
            for os_type, count in summary['os_detected'].items():
                report.append(f"  {os_type}: {count} хостов")
            report.append("")

        # Детали по хостам
        report.append("ДЕТАЛИ ПО ХОСТАМ")
        report.append("-" * 70)

        for host in scan_results.get('hosts', []):
            if not host.get('alive'):
                continue

            report.append(f"\nХост: {host.get('ip', '')}")
            report.append(f"  ОС: {host.get('os_info', {}).get('os_type', 'Не определено')}")
            report.append(f"  Открытые порты: {len(host.get('open_ports', []))}")

            if host.get('services'):
                report.append("  Службы:")
                for port, service in host.get('services', {}).items():
                    report.append(f"    {port}/tcp: {service}")

            vulns = host.get('vulnerabilities', [])
            if vulns:
                report.append(f"  Уязвимости: {len(vulns)}")
                for vuln in vulns[:3]:  # Показываем первые 3
                    severity = vuln.get('severity', 'НЕИЗВЕСТНО')
                    report.append(
                        f"    [{severity}] {vuln.get('cve_id', 'Без CVE')}: {vuln.get('description', '')[:50]}...")

        # Детали по уязвимостям
        all_vulns = []
        for host in scan_results.get('hosts', []):
            for vuln in host.get('vulnerabilities', []):
                vuln['host_ip'] = host.get('ip')
                all_vulns.append(vuln)

        if all_vulns:
            report.append("\n" + "=" * 70)
            report.append("ДЕТАЛИ УЯЗВИМОСТЕЙ")
            report.append("=" * 70)

            # Группируем по критичности
            critical_vulns = [v for v in all_vulns if v.get('severity') == 'КРИТИЧЕСКИЙ']
            high_vulns = [v for v in all_vulns if v.get('severity') == 'ВЫСОКИЙ']
            medium_vulns = [v for v in all_vulns if v.get('severity') == 'СРЕДНИЙ']
            low_vulns = [v for v in all_vulns if v.get('severity') == 'НИЗКИЙ']

            if critical_vulns:
                report.append("\nКРИТИЧЕСКИЕ УЯЗВИМОСТИ:")
                report.append("-" * 50)
                for vuln in critical_vulns:
                    report.append(f"\n[{vuln.get('cve_id')}] {vuln.get('host_ip')}:{vuln.get('port')}")
                    report.append(f"  Описание: {vuln.get('description')}")
                    report.append(f"  Рекомендации: {vuln.get('remediation', '')[:100]}...")
                    if vuln.get('exploit_available'):
                        report.append("  ⚠️  ДОСТУПНЫ ЭКСПЛОЙТЫ!")

            if high_vulns:
                report.append("\nВЫСОКИЕ УЯЗВИМОСТИ:")
                report.append("-" * 50)
                for vuln in high_vulns[:5]:  # Показываем первые 5
                    report.append(f"\n[{vuln.get('cve_id')}] {vuln.get('host_ip')}:{vuln.get('port')}")
                    report.append(f"  Описание: {vuln.get('description')[:80]}...")

        # Рекомендации
        report.append("\n" + "=" * 70)
        report.append("ОБЩИЕ РЕКОМЕНДАЦИИ ПО БЕЗОПАСНОСТИ")
        report.append("=" * 70)
        report.append("1. Немедленно исправьте критические уязвимости")
        report.append("2. Регулярно обновляйте все программное обеспечение")
        report.append("3. Используйте межсетевые экраны для ограничения доступа")
        report.append("4. Настройте мониторинг и оповещения")
        report.append("5. Проводите регулярные сканирования уязвимостей")
        report.append("6. Обучайте сотрудников основам безопасности")
        report.append("\n" + "=" * 70)
        report.append("Конец отчета")
        report.append("=" * 70)

        return "\n".join(report)