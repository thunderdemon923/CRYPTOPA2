# PA-2: Extracting ECC Parameters from a TLS Certificate

This repository contains a small Python tool that:

1. Takes a **website certificate file** (PEM) as input.
2. Uses `openssl` to parse the certificate.
3. Extracts the **elliptic curve name** used in the EC public key.
4. Prints the corresponding:
   - **Curve equation** \( y^2 = x^3 + ax + b \mod p \)
   - **Field characteristic** (the prime \(p\) defining \(\mathbb{F}_p\))

Currently supported standard NIST/SECG prime curves:

- `prime256v1` / `secp256r1` / `P-256`
- `secp384r1` / `P-384`
- `secp521r1` / `P-521`

Everything is implemented in **one file**: `ec_params.py`.

---

## 1. Prerequisites

- **Python 3.9+**
- **OpenSSL CLI** available in the environment (in GitHub Codespaces this is already installed).

You do **not** need any external Python libraries (`pip install` not required).

---

## 2. Getting a Certificate (PEM)

From a browser (example: Chrome / Edge):

1. Open `https://example.com` (or your chosen site using ECDSA).
2. Click the **lock icon** in the address bar → View Certificate / Connection is secure → Certificate.
3. Use the **export** or **copy to file** option.
4. Save as **Base64 / PEM** (e.g. `site_cert.pem`).

> For this tool, assume you have a PEM-encoded certificate file (starts with  
> `-----BEGIN CERTIFICATE-----`).

---

## 3. Usage

From the repo root:

```bash
python ec_params.py site_cert.pem
