import argparse
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
import os

# ------------------------
# 1. Generar claves RSA
# ------------------------
def generar_claves():
    key = RSA.generate(2048)
    private_key = key.export_key()
    public_key = key.publickey().export_key()

    with open("private.pem", "wb") as priv_file:
        priv_file.write(private_key)

    with open("public.pem", "wb") as pub_file:
        pub_file.write(public_key)

    print("✅ Claves generadas: private.pem y public.pem")

# ------------------------
# 2. Cifrado híbrido (AES + RSA)
# ------------------------
def cifrar_archivo(archivo_in, archivo_out, archivo_clave, public_key_file):
    # Leer clave pública RSA
    with open(public_key_file, "rb") as f:
        public_key = RSA.import_key(f.read())
    cipher_rsa = PKCS1_OAEP.new(public_key)

    # Generar clave AES aleatoria
    clave_aes = get_random_bytes(32)  # AES-256
    cipher_aes = AES.new(clave_aes, AES.MODE_EAX)

    # Cifrar archivo completo con AES
    with open(archivo_in, "rb") as f:
        datos = f.read()
    cifrado, tag = cipher_aes.encrypt_and_digest(datos)

    # Guardar archivo cifrado AES
    with open(archivo_out, "wb") as f:
        f.write(cipher_aes.nonce + tag + cifrado)

    # Cifrar clave AES con RSA y guardar
    clave_aes_cifrada = cipher_rsa.encrypt(clave_aes)
    with open(archivo_clave, "wb") as f:
        f.write(clave_aes_cifrada)

    print(f"✅ Archivo cifrado: {archivo_out}")
    print(f"✅ Clave AES cifrada guardada en: {archivo_clave}")

# ------------------------
# 3. Descifrado híbrido
# ------------------------
def descifrar_archivo(archivo_in, archivo_out, archivo_clave, private_key_file):
    # Leer clave privada RSA
    with open(private_key_file, "rb") as f:
        private_key = RSA.import_key(f.read())
    cipher_rsa = PKCS1_OAEP.new(private_key)

    # Leer y descifrar clave AES
    with open(archivo_clave, "rb") as f:
        clave_aes_cifrada = f.read()
    clave_aes = cipher_rsa.decrypt(clave_aes_cifrada)

    # Leer archivo cifrado AES
    with open(archivo_in, "rb") as f:
        contenido = f.read()
    nonce = contenido[:16]
    tag = contenido[16:32]
    cifrado = contenido[32:]

    cipher_aes = AES.new(clave_aes, AES.MODE_EAX, nonce=nonce)
    datos_descifrados = cipher_aes.decrypt_and_verify(cifrado, tag)

    # Guardar archivo descifrado
    with open(archivo_out, "wb") as f:
        f.write(datos_descifrados)

    print(f"✅ Archivo descifrado: {archivo_out}")

# ------------------------
# 4. CLI en español
# ------------------------
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Criptosistema híbrido (RSA + AES) en Python")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # generar-claves
    parser_gen = subparsers.add_parser("generar-claves", help="Generar un par de claves RSA")

    # cifrar
    parser_enc = subparsers.add_parser("cifrar", help="Cifrar un archivo (AES + RSA)")
    parser_enc.add_argument("archivo_in", help="Archivo de entrada")
    parser_enc.add_argument("archivo_out", help="Archivo cifrado de salida")
    parser_enc.add_argument("archivo_clave", help="Archivo donde se guardará la clave AES cifrada")
    parser_enc.add_argument("pub", help="Clave pública (.pem)")

    # descifrar
    parser_dec = subparsers.add_parser("descifrar", help="Descifrar un archivo (AES + RSA)")
    parser_dec.add_argument("archivo_in", help="Archivo cifrado de entrada")
    parser_dec.add_argument("archivo_out", help="Archivo descifrado de salida")
    parser_dec.add_argument("archivo_clave", help="Archivo de clave AES cifrada")
    parser_dec.add_argument("priv", help="Clave privada (.pem)")

    args = parser.parse_args()

    if args.command == "generar-claves":
        generar_claves()
    elif args.command == "cifrar":
        cifrar_archivo(args.archivo_in, args.archivo_out, args.archivo_clave, args.pub)
    elif args.command == "descifrar":
        descifrar_archivo(args.archivo_in, args.archivo_out, args.archivo_clave, args.priv)
    else:
        parser.print_help()
