from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from pathlib import Path
import os
_ENGINE_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _ENGINE_DIR.parent
for _p in (str(_ROOT_DIR), str(_ENGINE_DIR)):
    if _p not in __import__('sys').path:
        __import__('sys').path.insert(0, _p)
try:
    from engine.branding import display_brand
except ImportError:
    from branding import display_brand

def generate_dkim_keys():
    """Generates a new RSA key pair for DKIM and saves them to the dkim_keys directory."""
    print("[INFO] Generating new 2048-bit RSA key pair for DKIM...")

    # Define the directory to store keys, relative to this script's location
    key_dir = Path(__file__).resolve().parent.parent / "dkim_keys"
    os.makedirs(key_dir, exist_ok=True)

    private_key_path = key_dir / "dkim.private"
    public_key_path = key_dir / "dkim.public"
    dns_record_path = key_dir / "dkim.dns"

    # Generate a new private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )

    # Serialize the private key in PEM format
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # Get the public key
    public_key = private_key.public_key()

    # Serialize the public key in PEM format
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Save the private and public keys to files
    with open(private_key_path, "wb") as f:
        f.write(pem_private)
    print(f"[SUCCESS] Private key saved to {private_key_path}")

    with open(public_key_path, "wb") as f:
        f.write(pem_public)
    print(f"[SUCCESS] Public key saved to {public_key_path}")

    # The value for the DNS record needs to be formatted correctly.
    # It's the public key content, without headers/footers and newlines, prefixed with "v=DKIM1; k=rsa; p="
    public_key_dns_record = b"".join(pem_public.strip().split(b"\n")[1:-1])
    dns_record_value = f"v=DKIM1; k=rsa; p={public_key_dns_record.decode('utf-8')}"

    with open(dns_record_path, "w") as f:
        f.write(dns_record_value)
    print(f"[SUCCESS] DNS record value for the provisioner saved to {dns_record_path}")
    print("\n[IMPORTANT] The `dkim_keys` directory is in .gitignore and will NOT be committed.")
    print("            This is a critical security measure to protect your private key.")

if __name__ == "__main__":
    display_brand()
    generate_dkim_keys()