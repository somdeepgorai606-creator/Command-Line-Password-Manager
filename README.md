# Command-Line Password Manager (Python Lab Exam)

A simple, beginner-friendly **Command-Line Password Manager** written in Python using only the **standard library** (no external packages required). It stores passwords encrypted in `vault.json`, verifies a master password, and handles file read/write and authentication errors cleanly.

---

## 1. How It Works (Beginner Explanation)

Think of this program as a **locked diary** (`vault.json`) for your passwords:

1. **First Time Setup**: If `vault.json` does not exist, the program asks you to create a **Master Password** (the main key) and creates `vault.json`.
2. **Unlocking the Vault**: On future runs, you must enter your Master Password. You get **3 attempts** (`MAX_ATTEMPTS = 3`). Typing the wrong password 3 times raises `InvalidMasterPasswordError` and locks you out.
3. **Encryption**: When you save a password, the program scrambles (encrypts) it using a key derived from your Master Password + a random salt, plus a random nonce per entry. Even if someone opens `vault.json`, they cannot read your passwords.
4. **Decryption**: When you retrieve a password, the program checks data integrity (HMAC) and unscrambles it back to plain text.
5. **Masked Input**: When typing passwords on Windows, `masked_input()` prints `.` for each character so your password isn't visible on screen.

---

## 2. Total Workflow (Flowchart)

```mermaid
flowchart TD
    A["Start Program (main)"] --> B["Load vault.json (load_vault)"]
    B -->|File read / JSON error| ERR1["Raise VaultFileError & Exit"]
    B -->|Success| C{"Is vault empty?"}

    C -->|Yes| D["Create Master Password & Save vault.json"]
    C -->|No| E["Enter Master Password (up to 3 tries)"]
    E -->|3 wrong tries| ERR2["Raise InvalidMasterPasswordError & Exit"]
    E -->|Correct| F["Show CLI Menu (1-5)"]
    D --> F

    F --> G{"User Choice"}
    G -->|1. Add / Update| H["Encrypt password & Save vault.json"]
    G -->|2. Retrieve| I["Decrypt password & Display"]
    G -->|3. List Sites| J["Print all saved site names"]
    G -->|4. Delete| K["Remove entry & Save vault.json"]
    G -->|5. Exit| L["Goodbye! (End)"]

    H -->|Write error| ERR3["Catch VaultFileError & Print Message"]
    K -->|Write error| ERR3
    H --> F
    I --> F
    J --> F
    K --> F
    ERR3 --> F
```

---

## 3. Code Structure & Python Concepts Used

| Function / Class                    | Purpose                                                  | Python Concepts                                |
| :---------------------------------- | :------------------------------------------------------- | :--------------------------------------------- |
| `InvalidMasterPasswordError`        | Custom exception for 3 failed password attempts          | Classes, Inheritance (`Exception`)             |
| `VaultFileError`                    | Custom exception for file read/write/JSON errors         | Classes, Inheritance (`Exception`)             |
| `derive_key()`                      | Turns master password + salt into a 32-byte key          | `hashlib.pbkdf2_hmac`                          |
| `encrypt_text()` / `decrypt_text()` | Scrambles and unscrambles passwords with integrity check | `secrets`, `hmac`, `base64`, XOR               |
| `load_vault()` / `save_vault()`     | Reads and writes `vault.json` safely                     | `with open(...)`, `json`, `try/except OSError` |
| `masked_input()`                    | Shows `.` while typing passwords on Windows              | `msvcrt.getwch()`, `while True`                |
| `authenticate()`                    | Creates a new vault or checks master password (3 tries)  | `for` loop, `hmac.compare_digest`              |
| `main()`                            | Runs the interactive menu and handles exceptions         | `while True`, `if/elif/else`, `try/except`     |

---

## 4. How to Run

Open PowerShell in the project folder and run:

```powershell
python password_manager.py
```

---

## 5. Test Cases

### Test Case 1: First-Time Setup & Add/Retrieve Password

1. Ensure `vault.json` does not exist (delete it if needed).
2. Run `python password_manager.py`.
3. Set a master password (e.g., `1234`) and confirm it.
4. Choose **1** (Add / Update password): enter site `gmail`, username `user@gmail.com`, password `mySecretPassword`.
5. Choose **2** (Retrieve password): enter `gmail`.
6. **Expected**: It displays `mySecretPassword`. Opening `vault.json` shows only encrypted Base64 text.

### Test Case 2: Wrong Master Password (3 Attempts)

1. Run `python password_manager.py` (with an existing `vault.json`).
2. Enter a wrong master password 3 times.
3. **Expected**:

   ```text
   Wrong master password. Attempts remaining: 2
   Wrong master password. Attempts remaining: 1
   Wrong master password. Attempts remaining: 0

   Access denied: Too many failed master password attempts.
   ```

### Test Case 3: File Read Issue (Corrupted `vault.json`)

1. Put invalid text into `vault.json`:
   ```powershell
   "not valid json" | Set-Content vault.json
   ```
2. Run `python password_manager.py`.
3. **Expected**:
   ```text
   File error: Failed to read vault file 'vault.json': Expecting value: line 1 column 1 (char 0)
   ```
4. _(Delete `vault.json` afterward to reset.)_

### Test Case 4: File Write Issue (Read-Only `vault.json`)

1. Make `vault.json` read-only in Windows:
   ```powershell
   attrib +R vault.json
   ```
2. Run `python password_manager.py`, log in, and choose **1** to add a password.
3. **Expected**:
   ```text
   File error: Failed to write vault file 'vault.json': [Errno 13] Permission denied: 'vault.json'
   ```
4. Unlock `vault.json` when done:
   ```powershell
   attrib -R vault.json
   ```

---

## 6. What `vault.json` Looks Like Inside

When you save a password, `vault.json` stores:

- **`salt`**: A random 16-byte value (Base64-encoded) used so the same master password produces a different key.
- **`master_hash`**: A hashed version of your derived key (your actual master password is **never** stored).
- **`entries`**: A dictionary of saved sites, where each `password` is encrypted and unreadable.

```json
{
  "salt": "k9x...==",
  "master_hash": "7f3a...==",
  "entries": {
    "gmail": {
      "username": "user@gmail.com",
      "password": "base64_encrypted_nonce_ciphertext_and_mac=="
    }
  }
}
```
