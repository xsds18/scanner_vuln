"""
Модуль для шифрования баз данных и конфиденциальных данных
"""

import os
import json
import base64
import hashlib
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import sqlite3
from typing import Optional, Dict, Any
import pickle


class DatabaseEncryptor:
    """Шифрование баз данных SQLite"""

    def __init__(self, password: str, salt: Optional[bytes] = None):
        """
        Инициализация шифратора

        Args:
            password: Пароль для шифрования
            salt: Соль для ключа (если None - генерируется новая)
        """
        self.password = password.encode()

        if salt is None:
            self.salt = os.urandom(16)
        else:
            self.salt = salt

        self.key = self._derive_key()
        self.cipher = Fernet(self.key)

    def _derive_key(self) -> bytes:
        """Производный ключ из пароля"""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.salt,
            iterations=100000,
        )
        return base64.urlsafe_b64encode(kdf.derive(self.password))

    def get_salt(self) -> bytes:
        """Получить соль"""
        return self.salt

    def encrypt_data(self, data: bytes) -> bytes:
        """Шифрование данных"""
        return self.cipher.encrypt(data)

    def decrypt_data(self, encrypted_data: bytes) -> bytes:
        """Расшифровка данных"""
        return self.cipher.decrypt(encrypted_data)

    def encrypt_string(self, text: str) -> str:
        """Шифрование строки"""
        encrypted = self.cipher.encrypt(text.encode())
        return base64.b64encode(encrypted).decode()

    def decrypt_string(self, encrypted_text: str) -> str:
        """Расшифровка строки"""
        encrypted_bytes = base64.b64decode(encrypted_text)
        return self.cipher.decrypt(encrypted_bytes).decode()

    def encrypt_dict(self, data_dict: Dict[str, Any]) -> str:
        """Шифрование словаря"""
        json_str = json.dumps(data_dict, ensure_ascii=False)
        return self.encrypt_string(json_str)

    def decrypt_dict(self, encrypted_text: str) -> Dict[str, Any]:
        """Расшифровка словаря"""
        json_str = self.decrypt_string(encrypted_text)
        return json.loads(json_str)


class SQLiteEncryptedConnection:
    """Зашифрованное соединение с SQLite базой данных"""

    def __init__(self, db_path: str, password: str, salt: Optional[bytes] = None):
        """
        Инициализация зашифрованного соединения

        Args:
            db_path: Путь к файлу базы данных
            password: Пароль для шифрования
            salt: Соль (если None, будет загружена из файла или сгенерирована)
        """
        self.db_path = db_path
        self.encryptor = DatabaseEncryptor(password, salt)

        # Файл для хранения соли
        self.salt_file = db_path + '.salt'

        # Загружаем или сохраняем соль
        self._manage_salt()

    def _manage_salt(self):
        """Управление солью"""
        if os.path.exists(self.salt_file):
            # Загружаем существующую соль
            with open(self.salt_file, 'rb') as f:
                saved_salt = f.read()

            # Проверяем пароль
            test_encryptor = DatabaseEncryptor("test", saved_salt)
            try:
                # Пробуем расшифровать тестовые данные если они есть
                test_file = self.db_path + '.test'
                if os.path.exists(test_file):
                    with open(test_file, 'r') as f:
                        test_data = f.read()
                    test_encryptor.decrypt_string(test_data)
            except:
                raise ValueError("Неверный пароль для базы данных")

            self.encryptor = DatabaseEncryptor(self.encryptor.password.decode(), saved_salt)
        else:
            # Сохраняем новую соль
            with open(self.salt_file, 'wb') as f:
                f.write(self.encryptor.get_salt())

            # Сохраняем тестовые данные для проверки пароля
            test_data = self.encryptor.encrypt_string("test")
            with open(self.db_path + '.test', 'w') as f:
                f.write(test_data)

    def get_connection(self) -> sqlite3.Connection:
        """Получить соединение с базой данных"""
        conn = sqlite3.connect(self.db_path)

        # Устанавливаем обработчики для шифрования/расшифровки
        conn.create_function("encrypt", 1, self._encrypt_sql)
        conn.create_function("decrypt", 1, self._decrypt_sql)

        return conn

    def _encrypt_sql(self, text: str) -> str:
        """Функция для SQL шифрования"""
        if text is None:
            return None
        return self.encryptor.encrypt_string(str(text))

    def _decrypt_sql(self, encrypted_text: str) -> str:
        """Функция для SQL расшифровки"""
        if encrypted_text is None:
            return None
        return self.encryptor.decrypt_string(encrypted_text)


class FileEncryptor:
    """Шифрование файлов"""

    @staticmethod
    def encrypt_file(input_file: str, output_file: str, password: str):
        """Шифрование файла"""
        encryptor = DatabaseEncryptor(password)

        with open(input_file, 'rb') as f:
            data = f.read()

        encrypted = encryptor.encrypt_data(data)

        with open(output_file, 'wb') as f:
            # Сохраняем соль и данные
            f.write(encryptor.get_salt())
            f.write(encrypted)

    @staticmethod
    def decrypt_file(input_file: str, output_file: str, password: str) -> bool:
        """Расшифровка файла"""
        try:
            with open(input_file, 'rb') as f:
                salt = f.read(16)
                encrypted_data = f.read()

            encryptor = DatabaseEncryptor(password, salt)
            decrypted = encryptor.decrypt_data(encrypted_data)

            with open(output_file, 'wb') as f:
                f.write(decrypted)

            return True
        except Exception as e:
            print(f"Ошибка расшифровки: {e}")
            return False


class ConfigEncryptor:
    """Шифрование конфигурационных данных"""

    def __init__(self, config_file: str = "config.enc"):
        self.config_file = config_file
        self.master_password = self._get_master_password()
        self.encryptor = DatabaseEncryptor(self.master_password)

    def _get_master_password(self) -> str:
        """Получение мастер-пароля"""
        # В реальном приложении нужно запрашивать у пользователя
        # или хранить в безопасном месте
        default_password = "default_master_password_123!"

        # Пробуем прочитать из файла
        if os.path.exists("master.key"):
            try:
                with open("master.key", "rb") as f:
                    encrypted_password = f.read()

                # Простая защита - XOR с фиксированным ключом
                key = b"scanner_master_key_2024!"
                decrypted = bytes([encrypted_password[i] ^ key[i % len(key)]
                                   for i in range(len(encrypted_password))])
                return decrypted.decode()
            except:
                pass

        return default_password

    def save_config(self, config_data: Dict[str, Any]):
        """Сохранение зашифрованной конфигурации"""
        encrypted = self.encryptor.encrypt_dict(config_data)

        with open(self.config_file, 'w') as f:
            f.write(encrypted)

    def load_config(self) -> Dict[str, Any]:
        """Загрузка и расшифровка конфигурации"""
        if not os.path.exists(self.config_file):
            return {}

        with open(self.config_file, 'r') as f:
            encrypted = f.read()

        try:
            return self.encryptor.decrypt_dict(encrypted)
        except:
            return {}

    def save_database_password(self, db_name: str, password: str):
        """Сохранение пароля базы данных"""
        config = self.load_config()

        if 'database_passwords' not in config:
            config['database_passwords'] = {}

        config['database_passwords'][db_name] = self.encryptor.encrypt_string(password)
        self.save_config(config)

    def get_database_password(self, db_name: str) -> Optional[str]:
        """Получение пароля базы данных"""
        config = self.load_config()

        if 'database_passwords' not in config:
            return None

        encrypted_password = config['database_passwords'].get(db_name)
        if encrypted_password:
            return self.encryptor.decrypt_string(encrypted_password)

        return None


# Утилиты для работы с паролями
class PasswordManager:
    """Управление паролями"""

    @staticmethod
    def hash_password(password: str, salt: Optional[bytes] = None) -> tuple:
        """
        Хеширование пароля

        Returns:
            tuple: (хеш, соль)
        """
        if salt is None:
            salt = os.urandom(32)

        key = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt,
            100000,
            dklen=128
        )

        return key, salt

    @staticmethod
    def verify_password(stored_hash: bytes, salt: bytes, password: str) -> bool:
        """Проверка пароля"""
        new_hash, _ = PasswordManager.hash_password(password, salt)
        return stored_hash == new_hash

    @staticmethod
    def generate_strong_password(length: int = 16) -> str:
        """Генерация сильного пароля"""
        import secrets
        import string

        alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
        password = ''.join(secrets.choice(alphabet) for _ in range(length))
        return password