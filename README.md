# Password Security Module

**Subject:** Applied Programming Tasks: Exploring Password Security Essentials  
**Supervisor:** Dr. Brahim Ferik

A modular Python application providing five core password security tools through both a dark-themed desktop GUI (`CustomTkinter`) and a RESTful microservice API (`FastAPI`). Both interfaces share the same underlying `security/` module.

## Features

1. **Password Strength Verifier** — Evaluates password length, character diversity (lowercase, uppercase, digits, symbols), and estimated entropy in bits, with actionable improvement suggestions.
2. **Secure Password Generator** — Uses Python's `secrets` CSPRNG to generate random passwords with configurable length (4–128) and character sets, plus one-click clipboard copy.
3. **Passphrase Generator** — Generates Diceware-style passphrases from an embedded 576-word dictionary (`secrets.choice`), supporting configurable word count (3–12), custom separators, capitalization, entropy calculation, and clipboard copy.
4. **Two-Factor Authentication (2FA)** — Implements RFC 6238 TOTP using `pyotp` and `qrcode`, generating a Base32 secret, QR code, live 6-digit code with countdown, and code verification.
5. **Breached Password Analysis** — Integrates with the Have I Been Pwned (HIBP) Pwned Passwords API using the **k-anonymity** model (only the first 5 characters of the SHA-1 hash are transmitted).

## Project Structure

```text
password_security/
├── main.py                  # Entry point (--api for REST server, default for GUI)
├── requirements.txt
├── README.md
├── Technical_Report.docx    # Technical documentation for submission
├── security/
│   ├── password_checker.py
│   ├── password_generator.py
│   ├── passphrase_generator.py
│   ├── two_factor.py
│   ├── breach_checker.py
│   └── wordlist.py
├── api/
│   ├── main.py              # FastAPI app & Swagger (/docs)
│   └── routes.py            # REST endpoints & Pydantic schemas
├── ui/
│   ├── app.py               # Main CustomTkinter window
│   └── pages.py             # Five feature views
└── tests/
    ├── test_password.py
    ├── test_generators.py
    ├── test_2fa.py
    └── test_api.py
```

## Installation

```bash
cd password_security
pip install -r requirements.txt
```

## Running the Application

### 1. Desktop GUI
```bash
python main.py
```

### 2. REST API Microservice
```bash
python main.py --api
```
Or directly with Uvicorn:
```bash
uvicorn api.main:app --host 127.0.0.1 --port 8000 --reload
```
Once running, open interactive Swagger documentation at:
- `http://127.0.0.1:8000/docs`

## Libraries Used

| Library | Purpose |
| :--- | :--- |
| `fastapi` | RESTful API framework with automatic OpenAPI/Swagger docs |
| `uvicorn` | ASGI server to run the FastAPI microservice |
| `pydantic` | Request/response validation and serialization |
| `customtkinter` | Modern dark-themed desktop graphical interface |
| `pyotp` | RFC 6238 TOTP secret generation and code verification |
| `qrcode` & `pillow` | QR code generation and image rendering for 2FA |
| `httpx` | HTTP client for Have I Been Pwned k-anonymity API |
| `pytest` | Automated unit and API integration testing |
| `python-docx` | Generation of the `.docx` technical report |

## API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service health check |
| `POST` | `/api/password/check` | Evaluate password strength and entropy |
| `POST` | `/api/password/generate` | Generate a CSPRNG random password |
| `POST` | `/api/passphrase/generate` | Generate a Diceware passphrase |
| `POST` | `/api/2fa/setup` | Generate TOTP secret, URI, and QR code |
| `POST` | `/api/2fa/verify` | Verify a 6-digit TOTP code |
| `POST` | `/api/breach/check` | Check password breach count via HIBP k-anonymity |

### Example Requests & Responses

**`POST /api/password/check`**
```json
// Request
{ "password": "MyPassword123!" }

// Response
{
  "length": 14,
  "character_diversity": { "lowercase": true, "uppercase": true, "digits": true, "symbols": true },
  "pool_size": 94,
  "entropy_bits": 91.76,
  "strength": "Strong",
  "score": 3,
  "suggestions": ["Good password complexity. Store it safely in a password manager."]
}
```

**`POST /api/password/generate`**
```json
// Request
{ "length": 16, "use_uppercase": true, "use_lowercase": true, "use_digits": true, "use_symbols": true }

// Response
{ "password": "k9#Lm2$pQ8!vRx4@", "length": 16, "entropy_bits": 104.87 }
```

**`POST /api/passphrase/generate`**
```json
// Request
{ "num_words": 5, "separator": "-", "capitalize": false }

// Response
{ "passphrase": "amber-cloud-orbit-delta-frost", "num_words": 5, "separator": "-", "entropy_bits": 45.85, "wordlist_size": 576 }
```

**`POST /api/2fa/setup`**
```json
// Request
{ "account_name": "student@univ-ouargla.dz", "issuer_name": "PasswordSecurityModule" }

// Response
{
  "secret": "JBSWY3DPEHPK3PXP...",
  "provisioning_uri": "otpauth://totp/PasswordSecurityModule:student%40univ-ouargla.dz?secret=...",
  "qr_code_base64": "iVBORw0KGgo...",
  "current_code": "482910",
  "remaining_seconds": 19
}
```

**`POST /api/2fa/verify`**
```json
// Request
{ "secret": "JBSWY3DPEHPK3PXP...", "code": "482910" }

// Response
{ "valid": true, "message": "Verification successful: code is valid." }
```

**`POST /api/breach/check`**
```json
// Request
{ "password": "password123" }

// Response
{
  "breached": true,
  "count": 42198,
  "hash_prefix": "CBFDAC",
  "message": "Compromised: found 42,198 time(s) in known data breaches."
}
```

## Running Tests

```bash
python -m pytest -v
```
