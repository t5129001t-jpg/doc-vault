import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox
import os
import subprocess
import tempfile

# Импортируем нашу логику из src
from src.utils import get_vault_path, ensure_vault_structure, generate_secure_filename, secure_delete_temp_file
from src.crypto import encrypt_file, decrypt_file
from src.db import init_db, add_document, list_documents, get_document_by_id, update_access_log, delete_document

# Настройка темы (macOS style)
ctk.set_appearance_mode("System")  # Светлая/Темная тема как в системе
ctk.set_default_color_theme("blue")

class DocVaultApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("DocVault - Локальный Сейф")
        self.geometry("700x500")
        
        # Инициализация хранилища при запуске
        self.vault_path, self.files_dir = ensure_vault_structure()
        init_db(self.vault_path)

        # --- Интерфейс ---
        
        # Заголовок
        self.title_label = ctk.CTkLabel(self, text="🔒 Мои документы", font=ctk.CTkFont(size=24, weight="bold"))
        self.title_label.pack(pady=20)

        # Кнопка "Добавить файл"
        self.add_btn = ctk.CTkButton(self, text="+ Добавить новый документ", command=self.add_file, 
                                     fg_color="green", hover_color="darkgreen", font=ctk.CTkFont(size=16))
        self.add_btn.pack(pady=10)

        # Список файлов (Frame)
        self.list_frame = ctk.CTkScrollableFrame(self, width=600, height=300)
        self.list_frame.pack(pady=20, padx=20, fill="both", expand=True)

        # Кнопка обновления списка
        self.refresh_btn = ctk.CTkButton(self, text="🔄 Обновить список", command=self.refresh_list, width=150)
        self.refresh_btn.pack(pady=10)

        # Загружаем файлы при старте
        self.refresh_list()

    def refresh_list(self):
        """Очищает список и загружает актуальные данные из БД"""
        for widget in self.list_frame.winfo_children():
            widget.destroy()

        docs = list_documents(self.vault_path)

        if not docs:
            label = ctk.CTkLabel(self.list_frame, text="Сейф пуст. Добавьте первый документ.", text_color="gray")
            label.pack(pady=50)
            return

        for doc in docs:
            # Создаем строку для каждого файла
            row = ctk.CTkFrame(self.list_frame, corner_radius=10, fg_color=("#f0f0f0", "#2b2b2b"))
            row.pack(fill="x", padx=10, pady=5)

            # Имя файла
            name_label = ctk.CTkLabel(row, text=f"📄 {doc['original_name']}", width=250, anchor="w", justify="left")
            name_label.pack(side="left", padx=15, pady=10)

            # Дата
            date_label = ctk.CTkLabel(row, text=doc['added_at'].split(" ")[0], width=80, text_color="gray")
            date_label.pack(side="left", padx=10)

            # Кнопка "Открыть"
            open_btn = ctk.CTkButton(row, text="Открыть", width=80, 
                                     command=lambda d_id=doc['id']: self.quick_access_modal(d_id))
            open_btn.pack(side="right", padx=10, pady=10)
            
            # Кнопка "Удалить"
            del_btn = ctk.CTkButton(row, text="", width=40, fg_color="transparent", text_color="red", hover_color=("gray", "darkred"),
                                    command=lambda d_id=doc['id'], name=doc['original_name']: self.delete_file(d_id, name))
            del_btn.pack(side="right", padx=5, pady=10)

    def add_file(self):
        """Диалог выбора файла и добавления в сейф"""
        filepath = filedialog.askopenfilename(title="Выберите файл для добавления")
        if not filepath:
            return

        # Диалог ввода PIN
        pin_window = ctk.CTkInputDialog(text="Введите PIN-код для шифрования:", title="Безопасность")
        pin = pin_window.get_input()
        
        if not pin:
            return

        # Подтверждение PIN
        confirm_window = ctk.CTkInputDialog(text="Повторите PIN-код:", title="Подтверждение")
        confirm_pin = confirm_window.get_input()

        if pin != confirm_pin:
            messagebox.showerror("Ошибка", "PIN-коды не совпадают!")
            return

        try:
            # Логика шифрования (та же, что и в CLI)
            with open(filepath, 'rb') as f:
                data = f.read()
            
            original_name = os.path.basename(filepath)
            salt, nonce, ciphertext = encrypt_file(data, pin)
            
            enc_filename = generate_secure_filename(original_name)
            enc_path = os.path.join(self.files_dir, enc_filename)
            
            with open(enc_path, 'wb') as f:
                f.write(ciphertext)
                
            add_document(self.vault_path, original_name, enc_filename, salt, nonce)
            
            messagebox.showinfo("Успех", f"Файл '{original_name}' сохранен в сейф!")
            self.refresh_list()
            
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))

    def quick_access_modal(self, doc_id):
        """Окно ввода PIN для открытия файла"""
        pin_window = ctk.CTkInputDialog(text="Введите PIN для расшифровки:", title="Доступ")
        pin = pin_window.get_input()
        
        if not pin:
            return

        doc = get_document_by_id(self.vault_path, doc_id)
        if not doc: return

        enc_path = os.path.join(self.files_dir, doc['encrypted_filename'])
        with open(enc_path, 'rb') as f:
            ciphertext = f.read()

        try:
            plaintext = decrypt_file(doc['salt'], doc['nonce'], ciphertext, pin)
        except ValueError:
            messagebox.showerror("Ошибка", "Неверный PIN-код!")
            return

        # Создаем временный файл
        suffix = os.path.splitext(doc['original_name'])[1]
        temp_file = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
        temp_file.write(plaintext)
        temp_file.close()
        
        update_access_log(self.vault_path, doc_id)

        # Предложение действий
        action = messagebox.askquestion("Файл готов", f"Файл '{doc['original_name']}' расшифрован.\n\nОткрыть файл?")
        
        if action == 'yes':
            subprocess.run(['open', temp_file.name])
        
        # Копируем путь в буфер (всегда полезно)
        subprocess.run(['pbcopy'], input=temp_file.name.encode())
        messagebox.showinfo("Инфо", "Путь к файлу также скопирован в буфер обмена.")

        # Очистка
        secure_delete_temp_file(temp_file.name)
        if os.path.exists(temp_file.name):
            os.remove(temp_file.name)

    def delete_file(self, doc_id, name):
        """Удаление файла из сейфа"""
        if not messagebox.askyesno("Удаление", f"Удалить '{name}' безвозвратно?"):
            return
        
        enc_name = delete_document(self.vault_path, doc_id)
        if enc_name:
            full_path = os.path.join(self.files_dir, enc_name)
            if os.path.exists(full_path):
                os.remove(full_path)
            self.refresh_list()

if __name__ == "__main__":
    app = DocVaultApp()
    app.mainloop()