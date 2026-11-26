import re
import secrets
import string
import hashlib

def check_password_strength(password: str) -> dict:
    """Evaluates password complexity and entropy indicators."""
    score = 0
    feedback = []

    if len(password) >= 12:
        score += 2
    elif len(password) >= 8:
        score += 1
    else:
        feedback.append("Use at least 12 characters.")

    if re.search(r"[A-Z]", password):
        score += 1
    else:
        feedback.append("Add uppercase letters.")

    if re.search(r"[a-z]", password):
        score += 1
    else:
        feedback.append("Add lowercase letters.")

    if re.search(r"\d", password):
        score += 1
    else:
        feedback.append("Include numeric digits.")

    if re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        score += 1
    else:
        feedback.append("Include special characters.")

    levels = {0: "Very Weak", 1: "Weak", 2: "Weak", 3: "Moderate", 4: "Strong", 5: "Very Strong", 6: "Excellent"}
    return {
        "strength": levels.get(score, "Unknown"),
        "score": f"{score}/6",
        "sha256_hash": hashlib.sha256(password.encode()).hexdigest(),
        "recommendations": feedback
    }

def generate_secure_password(length: int = 16) -> str:
    """Generates a cryptographically secure random password."""
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    return ''.join(secrets.choice(alphabet) for _ in range(length))

if __name__ == "__main__":
    print("--- Cybersecurity Password Audit & Generator ---")
    sample = generate_secure_password(16)
    print(f"Generated Password: {sample}")
    report = check_password_strength(sample)
    print(f"Strength: {report['strength']} ({report['score']})")
    print(f"SHA-256: {report['sha256_hash']}")
