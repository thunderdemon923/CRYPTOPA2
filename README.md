# PA-2: Extracting ECC Parameters from a TLS Certificate

This repository contains a small Python tool that:

1. Takes a **website certificate file** (PEM) as input.
2. Uses `openssl` to parse the certificate.
3. Extracts the **elliptic curve name** used in the EC public key.
4. Prints the corresponding:
   - **Curve equation** \( y^2 = x^3 + ax + b \mod p \)
   - **Field characteristic** (the prime \(p\) defining \(\mathbb{F}_p\))


## 1. Getting a Certificate (PEM)

From a browser (example: Chrome / Edge):

1. Open `https://example.com` (or your chosen site using ECDSA).
2. Click the **lock icon** in the address bar → View Certificate / Connection is secure → Certificate.
3. Use the **export** or **copy to file** option.
4. Save as **Base64 / PEM** (e.g. `site_cert.pem`).

> For this tool, assume you have a PEM-encoded certificate file (starts with  
> `-----BEGIN CERTIFICATE-----`).

---

## 2. Usage

From the repo root:

```bash
python ec_params.py site_cert.pem
