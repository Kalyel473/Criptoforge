# 🔐 CryptoForge v2.0

> Ferramenta avançada de criptografia multi-algoritmo em Python


## 📌 Sobre

O **CryptoForge v2.0** é uma ferramenta completa de criptografia desenvolvida em Python com suporte a múltiplos algoritmos modernos e clássicos.

Inclui:

* AES-256 (CBC/GCM)
* ChaCha20-Poly1305
* RSA-2048 / RSA-4096
* Fernet
* XOR / Vigenère / César / ROT13
* Hashing & HMAC
* Base64 / Base85 / Base32 / Hex
* KDFs modernos (PBKDF2, scrypt, Argon2id)
* Interface interativa
* CLI avançado

---

# ⚙️ Requisitos

* Python 3.8+
* pip

---

# 📦 Instalação

```bash
git clone https://github.com/kalyel473/cryptoforge.git
cd cryptoforge



Dependências principais:

```bash
pip install cryptography argon2-cffi
```

---

# 🚀 Executando

## Modo Interativo

```bash
python crypto.py --interactive
```

ou

```bash
python Cripto.py -i
```

---

# 🖥️ Exemplos CLI

## Hash SHA256

```bash
python crypto_tool.py hash --text "hello world" --algo sha256
```

---

## Hash de Arquivo

```bash
python crypto_tool.py hash --file arquivo.pdf --algo blake2b
```

---

## AES-256-GCM

### Criptografar

```bash
python crypto_tool.py aes enc --text "segredo" --mode gcm
```

### Descriptografar

```bash
python crypto_tool.py aes dec --json '{"mode":"AES-256-GCM"}' --mode gcm
```

---

## ChaCha20

```bash
python crypto_tool.py chacha enc --text "mensagem"
```

---

## RSA

### Gerar Chaves

```bash
python crypto_tool.py rsa gen --bits 4096
```

### Criptografar

```bash
python crypto_tool.py rsa enc --text "hello" --pub public_4096.pem
```

---

## Vigenère

```bash
python crypto_tool.py classic vigenere enc --text "HELLO" --key "KEY"
```

---

## Base64

```bash
python crypto_tool.py encode b64 enc --text "hello"
```

---

## Gerar Senha Forte

```bash
python crypto_tool.py keygen --type password --length 32
```

---

# 🔐 Algoritmos Suportados

| Categoria     | Suporte                       |
| ------------- | ----------------------------- |
| AES           | CBC / GCM                     |
| ChaCha20      | Poly1305                      |
| RSA           | 2048 / 4096                   |
| Fernet        | Sim                           |
| XOR           | Sim                           |
| Vigenère      | Sim                           |
| César / ROT13 | Sim                           |
| OTP (Vernam)  | Sim                           |
| PBKDF2        | Sim                           |
| Argon2id      | Sim                           |
| scrypt        | Sim                           |
| HMAC          | SHA256 / SHA512               |
| Hashing       | MD5, SHA1, SHA2, SHA3, BLAKE2 |

---

# 📂 Estrutura

```bash
crypto_tool.py
README.md
requirements.txt
```

---

# 🛡️ Segurança

* AES-256 com derivação forte de chave
* Argon2id e scrypt para KDF
* RSA com OAEP + SHA256
* Nonces aleatórios criptograficamente seguros
* Geração segura via `secrets`

---

# 📜 Licença

MIT License

