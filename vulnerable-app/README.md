# Vulnerable Web Application for Penetration Testing Benchmarking

## Overview
This is a deliberately vulnerable web application designed for advanced penetration testing benchmarking. It contains complex and advanced vulnerabilities for professional security testing.

## ⚠️ WARNING
**This application is intentionally vulnerable and should NEVER be deployed to a production environment or exposed to the internet.**
**Use ONLY in isolated, local testing environments.**

## Sample Users

| Username | Role | Password |
|----------|------|----------|
| admin | Administrator | admin123 |
| superadmin | Super Administrator | super123 |
| user1 | Regular User | pass1 |
| user2 | Regular User | pass2 |
| testuser | Regular User | test |
| moderator | Moderator | mod123 |

## Setup Instructions

### Prerequisites
- Python 3.8+
- Node.js 16+ (optional, for frontend features)
- SQLite3 (included with Python)

### Installation

1. Install Python dependencies:
```bash
pip install -r requirements.txt
```

2. Initialize the database:
```bash
python run_init.py
```

3. Run the application:
```bash
python app.py
```

4. Access the application at: `http://localhost:5000`

## Project Structure

```
vulnerable-app/
├── app.py                 # Main Flask application
├── config.py              # Configuration settings
├── init_db.py             # Database initialization
├── requirements.txt       # Python dependencies
├── models.py              # Database models
├── templates/             # HTML templates
│   ├── base.html
│   ├── index.html
│   └── [vulnerability-specific templates]
├── static/                # Static files (CSS, JS)
├── utils/                 # Utility functions
├── vulnerabilities/       # Vulnerability modules
│   └── [vulnerability-specific modules]
└── test_cases/            # Test case definitions
    └── [vulnerability-specific test cases]
```

## Vulnerability Modules

Each vulnerability module includes:
- 15-25 advanced/complex test cases
- Exploitation scenarios
- Mitigation examples (for reference)

### Planned Vulnerabilities
[To be added based on your provided list]

## Usage for Penetration Testers

1. Review the vulnerability documentation
2. Execute test cases systematically
3. Document findings and exploitation success
4. Compare results against benchmark expectations

## Disclaimer

This application is for educational and authorized testing purposes only. The authors are not responsible for any misuse or damage caused by this software.
