import base64
import hashlib
import hmac
import json
import os
import secrets
import sys

VAULT_FILE = "vault.json"
MAX_ATTEMPTS = 3


class InvalidMasterPasswordError(Exception):
    """Raised when the entered master password does not match."""


class VaultFileError(Exception):
    """Raised when reading or writing the vault file fails."""


def derive_key(master_password: str, salt: bytes) -> bytes:
    """Derive a 32-byte encryption key from the master password and salt."""
    return hashlib.pbkdf2_hmac(
        "sha256", master_password.encode("utf-8"), salt, 100_000, dklen=32
    )


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    """Generate a deterministic keystream using SHA-256 in counter mode."""
    stream = bytearray()
    counter = 0
    while len(stream) < length:
        block = hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest()
        stream.extend(block)
        counter += 1
    return bytes(stream[:length])


def encrypt_text(plaintext: str, key: bytes) -> str:
    """Encrypt plaintext and return a base64-encoded nonce + ciphertext + MAC."""
    nonce = secrets.token_bytes(16)
    data = plaintext.encode("utf-8")
    stream = _keystream(key, nonce, len(data))
    ciphertext = bytes(a ^ b for a, b in zip(data, stream))
    mac = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    return base64.b64encode(nonce + ciphertext + mac).decode("ascii")


def decrypt_text(token: str, key: bytes) -> str:
    """Decrypt a base64-encoded token and verify its integrity."""
    raw = base64.b64decode(token.encode("ascii"))
    nonce, ciphertext, mac = raw[:16], raw[16:-32], raw[-32:]
    expected_mac = hmac.new(key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("Data integrity check failed or wrong key.")
    stream = _keystream(key, nonce, len(ciphertext))
    plaintext = bytes(a ^ b for a, b in zip(ciphertext, stream))
    return plaintext.decode("utf-8")


def load_vault(filepath: str = VAULT_FILE) -> dict:
    """Load the vault JSON file, handling file read and parse errors."""
    if not os.path.exists(filepath):
        return {}
    try:
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
            if not isinstance(data, dict):
                raise VaultFileError("Vault file is corrupted (invalid format).")
            return data
    except (OSError, json.JSONDecodeError) as exc:
        raise VaultFileError(f"Failed to read vault file '{filepath}': {exc}") from exc


def save_vault(vault: dict, filepath: str = VAULT_FILE) -> None:
    """Save the vault dictionary to disk, handling file write errors."""
    try:
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(vault, f, indent=2)
    except OSError as exc:
        raise VaultFileError(f"Failed to write vault file '{filepath}': {exc}") from exc


def masked_input(prompt: str, mask: str = ".") -> str:
    """Read a password from the terminal, printing a mask character for each key."""
    if sys.platform != "win32":
        return input(prompt)
    import msvcrt

    print(prompt, end="", flush=True)
    chars: list[str] = []
    while True:
        ch = msvcrt.getwch()
        if ch in ("\r", "\n"):
            print()
            break
        if ch == "\x03":
            raise KeyboardInterrupt
        if ch == "\x08":
            if chars:
                chars.pop()
                print("\b \b", end="", flush=True)
        else:
            chars.append(ch)
            print(mask, end="", flush=True)
    return "".join(chars)


def authenticate(vault: dict) -> tuple[bytes, dict]:
    """Verify the master password (or initialize a new vault) and return (key, vault)."""
    if not vault:
        print("No existing vault found. Creating a new password vault.")
        while True:
            master = masked_input("Set a master password: ")
            confirm = masked_input("Confirm master password: ")
            if not master:
                print("Master password cannot be empty.")
            elif master != confirm:
                print("Passwords do not match. Try again.")
            else:
                break

        salt = secrets.token_bytes(16)
        key = derive_key(master, salt)
        master_hash = hashlib.pbkdf2_hmac(
            "sha256", key, salt, 100_000, dklen=32
        )
        vault = {
            "salt": base64.b64encode(salt).decode("ascii"),
            "master_hash": base64.b64encode(master_hash).decode("ascii"),
            "entries": {},
        }
        save_vault(vault)
        print("Vault created successfully.\n")
        return key, vault

    salt = base64.b64decode(vault["salt"].encode("ascii"))
    stored_hash = base64.b64decode(vault["master_hash"].encode("ascii"))

    for attempt in range(1, MAX_ATTEMPTS + 1):
        master = masked_input("Enter master password: ")
        key = derive_key(master, salt)
        candidate_hash = hashlib.pbkdf2_hmac("sha256", key, salt, 100_000, dklen=32)
        if hmac.compare_digest(candidate_hash, stored_hash):
            print("Authentication successful.\n")
            return key, vault
        remaining = MAX_ATTEMPTS - attempt
        print(f"Wrong master password. Attempts remaining: {remaining}")

    raise InvalidMasterPasswordError("Too many failed master password attempts.")


def add_password(vault: dict, key: bytes) -> None:
    """Add or update an encrypted password entry."""
    site = input("Site / Service name: ").strip()
    if not site:
        print("Site name cannot be empty.")
        return
    username = input("Username / Email: ").strip()
    password = masked_input("Password: ")
    if not password:
        print("Password cannot be empty.")
        return

    vault["entries"][site] = {
        "username": username,
        "password": encrypt_text(password, key),
    }
    save_vault(vault)
    print(f"Saved encrypted password for '{site}'.")


def retrieve_password(vault: dict, key: bytes) -> None:
    """Retrieve and decrypt a password for a given site."""
    site = input("Enter site name to retrieve: ").strip()
    entry = vault["entries"].get(site)
    if not entry:
        print(f"No entry found for '{site}'.")
        return

    try:
        decrypted = decrypt_text(entry["password"], key)
        print(f"\nSite:     {site}")
        print(f"Username: {entry['username']}")
        print(f"Password: {decrypted}")
    except (ValueError, KeyError) as exc:
        print(f"Error decrypting entry for '{site}': {exc}")


def list_sites(vault: dict) -> None:
    """List all stored site names."""
    entries = vault.get("entries", {})
    if not entries:
        print("Vault is empty.")
        return
    print("\nSaved sites:")
    for idx, site in enumerate(sorted(entries), start=1):
        print(f"  {idx}. {site} ({entries[site]['username']})")


def delete_password(vault: dict) -> None:
    """Delete a saved password entry."""
    site = input("Enter site name to delete: ").strip()
    if site in vault["entries"]:
        del vault["entries"][site]
        save_vault(vault)
        print(f"Deleted entry for '{site}'.")
    else:
        print(f"No entry found for '{site}'.")


def main() -> None:
    print("=== Command-Line Password Manager ===")
    try:
        vault = load_vault()
        key, vault = authenticate(vault)
    except InvalidMasterPasswordError as exc:
        print(f"\nAccess denied: {exc}")
        return
    except VaultFileError as exc:
        print(f"\nFile error: {exc}")
        return

    while True:
        print("\nMenu:")
        print("  1. Add / Update password")
        print("  2. Retrieve password")
        print("  3. List saved sites")
        print("  4. Delete password")
        print("  5. Exit")

        choice = input("Choose an option (1-5): ").strip()
        try:
            if choice == "1":
                add_password(vault, key)
            elif choice == "2":
                retrieve_password(vault, key)
            elif choice == "3":
                list_sites(vault)
            elif choice == "4":
                delete_password(vault)
            elif choice == "5":
                print("Goodbye!")
                break
            else:
                print("Invalid choice. Please enter 1-5.")
        except VaultFileError as exc:
            print(f"File error: {exc}")


if __name__ == "__main__":
    main()

