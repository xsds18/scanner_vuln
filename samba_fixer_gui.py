"""
Графический интерфейс для исправления уязвимостей Samba
"""

import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import sys
import os


class SambaFixerGUI:
    """GUI для исправления уязвимостей Samba"""

    def __init__(self, parent):
        self.parent = parent
        self.window = tk.Toplevel(parent)
        self.window.title("Исправление уязвимостей Samba")
        self.window.geometry("700x600")

        # Пытаемся загрузить модуль
        self.fix_func = None
        try:
            from samba_fix import fix_samba_vulnerabilities
            self.fix_func = fix_samba_vulnerabilities
            self.module_loaded = True
        except ImportError as e:
            messagebox.showerror(
                "Ошибка",
                f"Не удалось загрузить модуль samba_fix:\n{str(e)}\n\n"
                "Убедитесь, что файл samba_fix.py находится в папке проекта."
            )
            self.window.destroy()
            return

        self.setup_styles()
        self.create_widgets()
        self.center_window()

        self.log_message("⚠ ВНИМАНИЕ: Будут внесены реальные изменения в конфигурацию Samba!")
        self.log_message("Будет исправлен гостевой доступ (guest access) в smb.conf")
        self.log_message("Установлено: map to guest = never\n")

    def setup_styles(self):
        """Настройка стилей"""
        self.window.configure(bg='#2b2b2b')
        self.style = ttk.Style()
        self.style.theme_use('clam')

        self.colors = {
            'bg': '#2b2b2b',
            'fg': '#ffffff',
            'accent': '#007acc',
            'danger': '#dc3545',
            'warning': '#ffc107',
            'success': '#28a745',
            'panel': '#3c3c3c',
            'text': '#cccccc'
        }

    def center_window(self):
        """Центрирование окна"""
        self.window.update_idletasks()
        width = self.window.winfo_width()
        height = self.window.winfo_height()
        x = (self.window.winfo_screenwidth() // 2) - (width // 2)
        y = (self.window.winfo_screenheight() // 2) - (height // 2)
        self.window.geometry(f'{width}x{height}+{x}+{y}')

    def create_widgets(self):
        """Создание виджетов"""
        # Основной фрейм
        main_frame = ttk.Frame(self.window, padding="10")
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Заголовок
        header_frame = ttk.Frame(main_frame)
        header_frame.pack(fill=tk.X, pady=(0, 10))

        tk.Label(
            header_frame,
            text="🔧 ИСПРАВЛЕНИЕ УЯЗВИМОСТЕЙ SAMBA",
            font=('Arial', 14, 'bold'),
            fg=self.colors['warning'],
            bg=self.colors['bg']
        ).pack()

        tk.Label(
            header_frame,
            text="Исправление гостевого доступа и других уязвимостей Samba",
            font=('Arial', 10),
            fg=self.colors['text'],
            bg=self.colors['bg']
        ).pack()

        # Описание
        desc_frame = ttk.LabelFrame(main_frame, text="Что будет исправлено", padding="10")
        desc_frame.pack(fill=tk.X, pady=(0, 10))

        fixes = [
            "• map to guest = never (отключение гостевого доступа)",
            "• guest ok = no (в общих ресурсах)",
            "• public = no (публичный доступ)",
            "• Исправление небезопасных прав доступа",
            "• Проверка конфигурации на валидность"
        ]

        for fix in fixes:
            tk.Label(
                desc_frame,
                text=fix,
                font=('Arial', 9),
                fg=self.colors['text'],
                bg=self.colors['bg'],
                anchor=tk.W
            ).pack(fill=tk.X, pady=2)

        # Фрейм для ввода данных
        input_frame = ttk.LabelFrame(main_frame, text="Подключение к серверу", padding="15")
        input_frame.pack(fill=tk.X, pady=(0, 10))

        # Создаем сетку
        input_frame.grid_columnconfigure(1, weight=1)

        # Хост
        row = 0
        tk.Label(input_frame, text="Хост/IP:", font=('Arial', 9, 'bold')).grid(
            row=row, column=0, sticky=tk.W, pady=5)
        self.host_var = tk.StringVar(value="localhost")
        ttk.Entry(input_frame, textvariable=self.host_var, width=30).grid(
            row=row, column=1, sticky=tk.W, pady=5, padx=10)

        # Порт
        row += 1
        tk.Label(input_frame, text="Порт SSH:", font=('Arial', 9, 'bold')).grid(
            row=row, column=0, sticky=tk.W, pady=5)
        self.port_var = tk.IntVar(value=22)
        ttk.Spinbox(input_frame, from_=1, to=65535, textvariable=self.port_var, width=10).grid(
            row=row, column=1, sticky=tk.W, pady=5, padx=10)

        # Пользователь
        row += 1
        tk.Label(input_frame, text="Имя пользователя:", font=('Arial', 9, 'bold')).grid(
            row=row, column=0, sticky=tk.W, pady=5)
        self.user_var = tk.StringVar(value="root")
        ttk.Entry(input_frame, textvariable=self.user_var, width=30).grid(
            row=row, column=1, sticky=tk.W, pady=5, padx=10)

        # Пароль
        row += 1
        tk.Label(input_frame, text="Пароль:", font=('Arial', 9, 'bold')).grid(
            row=row, column=0, sticky=tk.W, pady=5)
        self.pass_var = tk.StringVar()
        ttk.Entry(input_frame, textvariable=self.pass_var, show="●", width=30).grid(
            row=row, column=1, sticky=tk.W, pady=5, padx=10)

        # Кнопки
        button_frame = ttk.Frame(main_frame)
        button_frame.pack(fill=tk.X, pady=(0, 10))

        self.fix_button = tk.Button(
            button_frame,
            text="▶ ИСПРАВИТЬ УЯЗВИМОСТИ SAMBA",
            command=self.start_fix,
            bg=self.colors['danger'],
            fg='white',
            font=('Arial', 10, 'bold'),
            padx=20,
            pady=8,
            cursor='hand2'
        )
        self.fix_button.pack(side=tk.LEFT, padx=(0, 10))

        tk.Button(
            button_frame,
            text="✖ ОТМЕНА",
            command=self.window.destroy,
            bg=self.colors['panel'],
            fg=self.colors['fg'],
            font=('Arial', 10),
            padx=20,
            pady=8,
            cursor='hand2'
        ).pack(side=tk.LEFT)

        # Фрейм для вывода
        output_frame = ttk.LabelFrame(main_frame, text="Ход выполнения", padding="5")
        output_frame.pack(fill=tk.BOTH, expand=True)

        # Текстовое поле
        self.output_text = scrolledtext.ScrolledText(
            output_frame,
            wrap=tk.WORD,
            font=('Consolas', 9),
            bg=self.colors['panel'],
            fg=self.colors['text'],
            insertbackground=self.colors['text'],
            height=12
        )
        self.output_text.pack(fill=tk.BOTH, expand=True)

        # Статус бар
        self.status_var = tk.StringVar(value="Готов к работе")
        status_bar = tk.Label(
            self.window,
            textvariable=self.status_var,
            relief=tk.SUNKEN,
            anchor=tk.W,
            bg=self.colors['panel'],
            fg=self.colors['fg']
        )
        status_bar.pack(side=tk.BOTTOM, fill=tk.X)

        # Прогресс бар
        self.progress = ttk.Progressbar(
            self.window,
            mode='indeterminate',
            length=100
        )
        self.progress.pack(side=tk.BOTTOM, fill=tk.X)

    def log_message(self, message: str, color: str = None):
        """Добавление сообщения в лог"""
        tags = {
            'success': ('#28a745', self.colors['success']),
            'error': ('#dc3545', self.colors['danger']),
            'warning': ('#ffc107', self.colors['warning']),
            'info': ('#007acc', self.colors['accent'])
        }

        if color in tags:
            tag_name, tag_color = tags[color]
            if tag_name not in self.output_text.tag_names():
                self.output_text.tag_config(tag_name, foreground=tag_color)
            self.output_text.insert(tk.END, message + "\n", tag_name)
        else:
            self.output_text.insert(tk.END, message + "\n")

        self.output_text.see(tk.END)
        self.window.update_idletasks()

    def update_status(self, message: str):
        """Обновление статуса"""
        self.status_var.set(message)
        self.window.update_idletasks()

    def start_fix(self):
        """Начало исправления"""
        # Получаем данные
        host = self.host_var.get().strip()
        port = self.port_var.get()
        user = self.user_var.get().strip()
        password = self.pass_var.get()

        # Валидация
        if not all([host, user, password]):
            messagebox.showwarning("Ошибка", "Заполните все обязательные поля")
            return

        # Подтверждение
        confirm = messagebox.askyesno(
            "Подтверждение",
            f"Вы уверены, что хотите исправить уязвимости Samba на хосте {host}?\n\n"
            "Будет изменен файл /etc/samba/smb.conf\n"
            "Будет отключен гостевой доступ (guest access)\n"
            "Рекомендуется создать резервную копию."
        )

        if not confirm:
            return

        # Очищаем лог
        self.output_text.delete(1.0, tk.END)

        # Блокируем кнопку
        self.fix_button.config(state=tk.DISABLED, text="ВЫПОЛНЯЕТСЯ...")

        # Запускаем прогресс бар
        self.progress.start()
        self.update_status(f"Исправление уязвимостей Samba на {host}...")

        # Запускаем в отдельном потоке
        thread = threading.Thread(
            target=self.run_fix,
            args=(host, port, user, password),
            daemon=True
        )
        thread.start()

    def run_fix(self, host: str, port: int, user: str, password: str):
        """Запуск процесса исправления"""
        try:
            self.log_message("=" * 60, 'info')
            self.log_message("НАЧАЛО ИСПРАВЛЕНИЯ УЯЗВИМОСТЕЙ SAMBA", 'info')
            self.log_message(f"Хост: {host}:{port}", 'info')
            self.log_message(f"Пользователь: {user}", 'info')
            self.log_message("=" * 60 + "\n", 'info')

            # Вызываем функцию исправления
            results = self.fix_func(host, user, password, port)

            # Обрабатываем результаты
            self.window.after(0, lambda: self.process_results(results))

        except Exception as e:
            self.window.after(0, lambda: self.log_message(f"Критическая ошибка: {str(e)}", 'error'))

        finally:
            self.window.after(0, self.fix_complete)

    def process_results(self, results: dict):
        """Обработка результатов"""
        self.log_message("\n" + "=" * 60, 'info')
        self.log_message("РЕЗУЛЬТАТЫ ИСПРАВЛЕНИЯ SAMBA:", 'info')
        self.log_message("=" * 60 + "\n", 'info')

        # Отображаем статусы
        statuses = [
            ('connected', 'Подключение'),
            ('samba_installed', 'Samba установлен'),
            ('config_found', 'Конфигурация найдена'),
            ('config_analyzed', 'Конфигурация проанализирована'),
            ('backup_created', 'Резервная копия создана'),
            ('changes_made', 'Изменения внесены'),
            ('config_uploaded', 'Конфигурация загружена'),
            ('config_tested', 'Конфигурация протестирована'),
            ('service_restarted', 'Сервис перезапущен'),
            ('fix_verified', 'Исправление проверено')
        ]

        for key, name in statuses:
            if key in results:
                if results[key]:
                    self.log_message(f"✓ {name}", 'success')
                else:
                    self.log_message(f"✗ {name}", 'error')

        # Показываем изменения
        if results.get('changes'):
            self.log_message("\nВнесенные изменения:", 'info')
            for change in results['changes']:
                self.log_message(f"  • {change}", 'info')

        # Итоговое сообщение
        if results.get('fix_verified'):
            self.log_message("\n✅ УЯЗВИМОСТИ SAMBA УСПЕШНО ИСПРАВЛЕНЫ!", 'success')
            self.log_message("   • Гостевой доступ отключен", 'success')
            self.log_message("   • map to guest = never установлен", 'success')
            self.log_message("   • Конфигурация безопасна", 'success')
        elif results.get('error'):
            self.log_message(f"\n❌ Ошибка: {results['error']}", 'error')
        else:
            self.log_message("\n⚠ Исправление не завершено", 'warning')

    def fix_complete(self):
        """Завершение процесса"""
        self.progress.stop()
        self.fix_button.config(state=tk.NORMAL, text="▶ ИСПРАВИТЬ УЯЗВИМОСТИ SAMBA")
        self.update_status("Готово")
        self.log_message("\n" + "=" * 60, 'info')
        self.log_message("ПРОЦЕСС ЗАВЕРШЕН", 'info')