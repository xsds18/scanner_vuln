# check_env.py
import sys
import os

print("=== ИНФОРМАЦИЯ О СРЕДЕ ===")
print(f"Python: {sys.executable}")
print(f"Версия Python: {sys.version}")
print(f"Текущая директория: {os.getcwd()}")
print(f"Файл скрипта: {__file__}")

print("\n=== ПУТИ ИМПОРТА ===")
for i, path in enumerate(sys.path, 1):
    print(f"{i:2}. {path}")

print("\n=== ПРОВЕРКА БИБЛИОТЕК ===")

# Проверяем paramiko
try:
    import paramiko
    print(f"✓ paramiko: {paramiko.__file__}")
except ImportError as e:
    print(f"✗ paramiko: {e}")

# Проверяем cryptography
try:
    import cryptography
    print(f"✓ cryptography: {cryptography.__file__}")
except ImportError as e:
    print(f"✗ cryptography: {e}")

# Проверяем другие важные библиотеки
libraries = ['tkinter', 'socket', 'json', 'threading', 'datetime']
for lib in libraries:
    try:
        __import__(lib)
        print(f"✓ {lib}")
    except ImportError:
        print(f"✗ {lib}")

print("\n=== ОКРУЖЕНИЕ ===")
for key, value in os.environ.items():
    if 'PYTHON' in key.upper() or 'PATH' in key.upper() or 'VIRTUAL' in key.upper():
        print(f"{key}: {value}")