import click
import os
import subprocess
import tempfile
import sys
from src.utils import get_vault_path, ensure_vault_structure, generate_secure_filename, secure_delete_temp_file
from src.crypto import encrypt_file, decrypt_file
from src.db import init_db, add_document, list_documents, get_document_by_id, update_access_log, delete_document

@click.group()
def cli():
    """DocVault: Локальный сейф для документов."""
    pass

@cli.command()
def init():
    """Инициализировать хранилище (создать папки и БД)."""
    path, _ = ensure_vault_structure()
    init_db(path)
    click.echo("✅ Хранилище успешно создано.")

@cli.command()
@click.argument('filepath')
@click.option('--pin', prompt='Введите PIN-код', hide_input=True, confirmation_prompt=True)
def add(filepath, pin):
    """Добавить файл в сейф."""
    if not os.path.exists(filepath):
        click.echo("❌ Файл не найден.")
        return

    # Получаем структуру, если её нет
    vault_path, files_dir = ensure_vault_structure()
    
    # 1. Читаем файл
    with open(filepath, 'rb') as f:
        data = f.read()
    
    original_name = os.path.basename(filepath)
    click.echo(f"🔒 Шифрую '{original_name}'...")

    # 2. Шифруем
    try:
        salt, nonce, ciphertext = encrypt_file(data, pin)
    except Exception as e:
        click.echo(f"❌ Ошибка шифрования: {e}")
        return

    # 3. Сохраняем .enc файл
    enc_filename = generate_secure_filename(original_name)
    enc_path = os.path.join(files_dir, enc_filename)
    
    with open(enc_path, 'wb') as f:
        f.write(ciphertext)
        
    # 4. Пишем в БД
    add_document(vault_path, original_name, enc_filename, salt, nonce)
    click.echo(f"✅ Файл добавлен в сейф.")

@cli.command(name='list')
def list_docs():
    """Показать список файлов."""
    vault_path, _ = ensure_vault_structure()
    docs = list_documents(vault_path)
    
    if not docs:
        click.echo("📭 Сейф пуст.")
        return
        
    click.echo(f"\n{'ID':<5} {'Имя файла':<30} {'Добавлен':<25} {'Открытий':<10}")
    click.echo("-" * 70)
    for doc in docs:
        click.echo(f"{doc['id']:<5} {doc['original_name']:<30} {doc['added_at']:<25} {doc['access_count']:<10}")

@cli.command()
@click.argument('doc_id', type=int)
@click.option('--pin', prompt='Введите PIN-код для доступа', hide_input=True)
def quick_access(doc_id, pin):
    """Быстрый доступ к файлу с интерактивным меню."""
    vault_path, files_dir = ensure_vault_structure()
    
    # 1. Получаем метаданные
    doc = get_document_by_id(vault_path, doc_id)
    if not doc:
        click.echo("❌ Файл с таким ID не найден.")
        return

    enc_path = os.path.join(files_dir, doc['encrypted_filename'])
    if not os.path.exists(enc_path):
        click.echo("❌ Файл отсутствует на диске.")
        return

    # 2. Читаем и расшифровываем
    with open(enc_path, 'rb') as f:
        ciphertext = f.read()

    try:
        plaintext = decrypt_file(doc['salt'], doc['nonce'], ciphertext, pin)
    except ValueError:
        click.echo("❌ Неверный PIN-код.")
        return

    # 3. Создаем временный файл
    # Сохраняем оригинальное расширение, чтобы macOS понял, чем открывать
    suffix = os.path.splitext(doc['original_name'])[1]
    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    temp_file.write(plaintext)
    temp_file.close()
    
    # Обновляем статистику доступа
    update_access_log(vault_path, doc_id)

    click.echo(f"\n✅ Файл '{doc['original_name']}' готов к работе.")
    
    # 4. Интерактивное меню
    while True:
        choice = click.prompt(
            "\nВыберите действие:\n"
            "  [O] Открыть файл\n"
            "  [C] Скопировать путь в буфер обмена\n"
            "  [D] Удалить из сейфа навсегда\n"
            "  [Q] Выйти и очистить данные",
            type=click.Choice(['o', 'c', 'd', 'q'], case_sensitive=False),
            default='q'
        )

        if choice == 'o':
            # macOS команда для открытия файла в дефолтной программе
            subprocess.run(['open', temp_file.name])
            click.echo("📂 Файл открыт.")
            
        elif choice == 'c':
            # Копируем путь в буфер обмена (macOS pbcopy)
            subprocess.run(['pbcopy'], input=temp_file.name.encode())
            click.echo("📋 Путь скопирован в буфер обмена.")
            
        elif choice == 'd':
            confirm = click.confirm("️ Удалить файл из сейфа безвозвратно?", default=False)
            if confirm:
                # Удаляем запись из БД и получаем имя файла
                enc_name = delete_document(vault_path, doc_id)
                if enc_name:
                    # Удаляем физический .enc файл
                    full_enc_path = os.path.join(files_dir, enc_name)
                    if os.path.exists(full_enc_path):
                        os.remove(full_enc_path)
                click.echo(" Файл удален из сейфа.")
                # Так как файл удален, выходим из меню
                break

        elif choice == 'q':
            click.echo("👋 Завершение работы.")
            break

    # 5. Безопасная очистка временного файла
    secure_delete_temp_file(temp_file.name)
    if os.path.exists(temp_file.name):
        os.remove(temp_file.name)

# Этот блок нужен, чтобы мы могли запускать CLI как модуль
if __name__ == '__main__':
    cli()