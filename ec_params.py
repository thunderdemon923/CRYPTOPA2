

import argparse
import subprocess
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional


# --------------------------------------------------------------------
# Curve parameters for common TLS prime curves
# --------------------------------------------------------------------


@dataclass
class CurveParams:
    canonical_name: str
    aliases: List[str]
    p_hex: str
    a_hex: str
    b_hex: str

    @property
    def bit_length(self) -> int:
        """Bit length of the prime p (approximately)."""
        # Convert hex to int and compute bit length
        return int(self.p_hex, 16).bit_length()



CURVES: Dict[str, CurveParams] = {
    # NIST P-256 / secp256r1 / prime256v1
    "prime256v1": CurveParams(
        canonical_name="prime256v1",
        aliases=["prime256v1", "secp256r1", "P-256"],
        p_hex=(
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"
        ),
        a_hex=(
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC"
        ),
        b_hex=(
            "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"
        ),
    ),

    # NIST P-384 / secp384r1
    "secp384r1": CurveParams(
        canonical_name="secp384r1",
        aliases=["secp384r1", "P-384"],
        p_hex=(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
            "FFFFFFFF0000000000000000FFFFFFFF"
        ),
        a_hex=(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
            "FFFFFFFF0000000000000000FFFFFFFC"
        ),
        b_hex=(
            "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
            "C656398D8A2ED19D2A85C8EDD3EC2AEF"
        ),
    ),

    # NIST P-521 / secp521r1
    "secp521r1": CurveParams(
        canonical_name="secp521r1",
        aliases=["secp521r1", "P-521"],
        p_hex=(
            "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
            "FF"
        ),
        a_hex=(
            "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
            "FC"
        ),
        b_hex=(
            "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF1"
            "09E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B50"
            "3F00"
        ),
    ),
}


def normalize_curve_name(raw: str) -> str:
   
    return raw.strip()


def map_to_known_curve(raw_name: str) -> Optional[CurveParams]:
    
    cleaned = normalize_curve_name(raw_name)

    # First, direct key lookup
    if cleaned in CURVES:
        return CURVES[cleaned]

    # Otherwise search aliases
    for params in CURVES.values():
        if cleaned in params.aliases:
            return params

    # Also try case-insensitive matching on aliases
    lower = cleaned.lower()
    for params in CURVES.values():
        if any(lower == alias.lower() for alias in params.aliases):
            return params

    return None



def parse_curve_from_cert(cert_path: str) -> Optional[str]:
   
    try:
        result = subprocess.run(
            ["openssl", "x509", "-in", cert_path, "-noout", "-text"],
            capture_output=True,
            text=True,
            check=True,
        )
    except FileNotFoundError:
        print("[!] Error: 'openssl' command not found. Is OpenSSL installed?",
              file=sys.stderr)
        return None
    except subprocess.CalledProcessError as e:
        print(f"[!] Error running openssl: {e}", file=sys.stderr)
        print(e.stderr, file=sys.stderr)
        return None

    stdout = result.stdout.splitlines()

    curve_name: Optional[str] = None

    for line in stdout:
        stripped = line.strip()

        # Lines often look like:
        #   ASN1 OID: prime256v1
        #   NIST CURVE: P-256
        lower = stripped.lower()
        if "asn1 oid" in lower:
            parts = stripped.split(":", 1)
            if len(parts) == 2:
                curve_name = parts[1].strip()
        elif "nist curve" in lower:
            parts = stripped.split(":", 1)
            if len(parts) == 2:
                # Prefer NIST curve alias if we don't yet have a name
                if curve_name is None:
                    curve_name = parts[1].strip()

    return curve_name



def print_curve_info(curve: CurveParams) -> None:
   
    print()
    aliases_str = ", ".join(curve.aliases)
    print(f"Curve: {curve.canonical_name} (aka {aliases_str})")
    print(f"Field: F_p  where p is a {curve.bit_length}-bit prime")
    print()
    print(f"p (hex) = {curve.p_hex}")
    print(f"a (hex) = {curve.a_hex}")
    print(f"b (hex) = {curve.b_hex}")
    print()
    print("Equation over F_p:")
    print("    y^2 = x^3 + a*x + b  (mod p)")
    print()
    print("Characteristic of the field = p")





def main() -> None:
    parser = argparse.ArgumentParser(
        description="Extract ECC curve parameters from a TLS certificate (PEM)."
    )
    parser.add_argument(
        "cert",
        help="Path to PEM-encoded certificate file (e.g. site_cert.pem).",
    )
    args = parser.parse_args()

    raw_curve = parse_curve_from_cert(args.cert)
    if raw_curve is None:
        print("[!] Could not find an EC curve in the certificate output.")
        sys.exit(1)

    print(f"[*] Parsed curve from certificate: {raw_curve}\n")

    params = map_to_known_curve(raw_curve)
    if params is None:
        print(f"[!] Curve '{raw_curve}' is not in the supported list.")
        print("    Raw curve identifier from certificate:", raw_curve)
        sys.exit(1)

    print_curve_info(params)


if __name__ == "__main__":
    main()
