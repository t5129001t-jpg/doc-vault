import os
import secrets
import tempfile

def get_vault_path():
    """Возвращает путь к корневой папке хранилища (в Документах)."""
    # os.path.expanduser("~") превращает ~ в /Users/egorskuratov
    base_dir = os.path.join(os.path.expanduser("~"), "Documents", "DocVault")
    return base_dir

def ensure_vault_structure():
    """Проверяет, существует ли хранилище. Если нет — создает папки."""
    path = get_vault_path()
    files_dir = os.path.join(path, "files")
    
    # Если папки нет, создаем её с правами доступа только для владельца (700)
    if not os.path.exists(files_dir):
        os.makedirs(files_dir, mode=0o700)
        
    return path, files_dir

def generate_secure_filename(original_name: str) -> str:
    """Создает случайное имя для зашифрованного файла, сохраняя расширение."""
    # Берем расширение (например, .pdf)
    _, ext = os.path.splitext(original_name)
    # Генерируем случайный ID
    random_id = secrets.token_hex(8)
    # Возвращаем имя вида: a1b2c3d4e5f6g7h8.pdf.enc
    return f"{random_id}{ext}.enc"

def secure_delete_temp_file(file_path: str):
    """Безопасно удаляет временный файл (перезаписывает мусором перед удалением)."""
    if not os.path.exists(file_path):
        return
    
    try:
        # Перезаписываем файл случайными данными, чтобы нельзя было восстановить
        with open(file_path, "wb") as f:
            f.write(os.urandom(os.path.getsize(file_path)))
            f.flush()
            os.fsync(f.fileno())
        
        # Теперь удаляем
        os.remove(file_path)
    except Exception as e:
        # Если файл заблокирован (например, открыт в Preview), просто удаляем
        try:
            os.remove(file_path)
        except:
            print(f"️ Не удалось безопасно удалить {file_path}: {e}")