import sqlite3
import os

def get_db_connection(vault_path: str):
    """Создает соединение с базой данных SQLite."""
    db_path = os.path.join(vault_path, "vault.db")
    conn = sqlite3.connect(db_path)
    # row_factory позволяет обращаться к колонкам по имени: row['id']
    conn.row_factory = sqlite3.Row 
    return conn

def init_db(vault_path: str):
    """Создает таблицу, если её еще нет."""
    conn = get_db_connection(vault_path)
    cursor = conn.cursor()
    
    # Таблица для хранения метаданных документов
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS documents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            original_name TEXT NOT NULL,      -- Имя файла, как его назвал пользователь
            encrypted_filename TEXT NOT NULL UNIQUE, -- Случайное имя (uuid.enc)
            salt BLOB NOT NULL,               -- Соль для дешифровки
            nonce BLOB NOT NULL,              -- Nonce для дешифровки
            added_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_accessed TIMESTAMP,          -- Когда открывали последний раз
            access_count INTEGER DEFAULT 0    -- Сколько раз открывали
        )
    ''')
    
    conn.commit()
    conn.close()

def add_document(vault_path: str, original_name: str, encrypted_filename: str, salt: bytes, nonce: bytes):
    """Добавляет запись о новом файле в базу."""
    conn = get_db_connection(vault_path)
    try:
        conn.execute(
            'INSERT INTO documents (original_name, encrypted_filename, salt, nonce) VALUES (?, ?, ?, ?)',
            (original_name, encrypted_filename, salt, nonce)
        )
        conn.commit()
    finally:
        conn.close()

def get_document_by_id(vault_path: str, doc_id: int):
    """Ищет документ по его ID."""
    conn = get_db_connection(vault_path)
    doc = conn.execute('SELECT * FROM documents WHERE id = ?', (doc_id,)).fetchone()
    conn.close()
    return doc

def list_documents(vault_path: str):
    """Возвращает список всех документов."""
    conn = get_db_connection(vault_path)
    # Сортируем: новые сверху
    docs = conn.execute('SELECT id, original_name, added_at, access_count FROM documents ORDER BY added_at DESC').fetchall()
    conn.close()
    return docs

def update_access_log(vault_path: str, doc_id: int):
    """Обновляет время последнего доступа и увеличивает счетчик."""
    conn = get_db_connection(vault_path)
    conn.execute(
        'UPDATE documents SET last_accessed = CURRENT_TIMESTAMP, access_count = access_count + 1 WHERE id = ?',
        (doc_id,)
    )
    conn.commit()
    conn.close()

def delete_document(vault_path: str, doc_id: int):
    """Удаляет запись из БД и возвращает имя зашифрованного файла (чтобы удалить его с диска)."""
    conn = get_db_connection(vault_path)
    
    # Сначала узнаем имя файла
    doc = conn.execute('SELECT encrypted_filename FROM documents WHERE id = ?', (doc_id,)).fetchone()
    
    if doc:
        encrypted_filename = doc['encrypted_filename']
        # Теперь удаляем запись
        conn.execute('DELETE FROM documents WHERE id = ?', (doc_id,))
        conn.commit()
        conn.close()
        return encrypted_filename
    
    conn.close()
    return None