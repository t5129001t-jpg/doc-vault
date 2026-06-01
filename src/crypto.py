import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

# Параметры безопасности
SALT_SIZE = 16        # Байт для "соли" (уникальна для каждого файла)
NONCE_SIZE = 12       # Байт для AES-GCM (уникальна для каждой операции)
ITERATIONS = 100_000  # Итераций KDF (замедляет подбор PIN)

def derive_key(pin: str, salt: bytes) -> bytes:
    """
    Превращает человеческий PIN в 32-байтный криптографический ключ.
    Использует PBKDF2-HMAC-SHA256 для защиты от перебора.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return kdf.derive(pin.encode('utf-8'))

def encrypt_file(data: bytes, pin: str) -> tuple[bytes, bytes, bytes]:
    """
    Шифрует байты файла.
    Возвращает кортеж: (salt, nonce, зашифрованные_данные)
    """
    salt = os.urandom(SALT_SIZE)
    key = derive_key(pin, salt)
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_SIZE)
    
    # AES-GCM автоматически добавляет тег целостности
    ciphertext = aesgcm.encrypt(nonce, data, None)
    return salt, nonce, ciphertext

def decrypt_file(salt: bytes, nonce: bytes, ciphertext: bytes, pin: str) -> bytes:
    """
    Расшифровывает данные.
    Выбрасывает ValueError, если PIN неверный или файл повреждён.
    """
    key = derive_key(pin, salt)
    aesgcm = AESGCM(key)
    
    try:
        return aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        # cryptography выбрасывает разные исключения при ошибке тега/ключа
        # Мы ловим их все и выдаём понятную ошибку
        raise ValueError("Неверный PIN-код или данные повреждены")