# Password Strength Checker 🔐

A simple, recruiter-friendly CLI tool to analyze password strength using:

- Basic complexity checks (length, character sets, patterns)
- Dictionary word detection (common words inside the password)
- Entropy estimation (approximate bits of entropy)
- [Have I Been Pwned](https://haveibeenpwned.com/Passwords) password leak check (k-anonymity API)

## Features

- ✅ Length & character diversity scoring  
- ✅ Detection of common patterns (`1234`, `qwerty`, `password`, etc.)  
- ✅ Dictionary substring detection using a local wordlist  
- ✅ Approximate entropy score in bits  
- ✅ Optional online leak check via HIBP (k-anonymity)  
- ✅ Clear verdict (`Very weak` → `Excellent`) with suggestions  
- ✅ Simple structure, great for showcasing on GitHub

## Installation

```bash
git clone https://github.com/<your-username>/password-strength-checker.git
cd password-strength-checker

python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

pip install -r requirements.txt
