import hashlib
import requests


class HibpError(Exception):
    pass


HIBP_RANGE_API = "https://api.pwnedpasswords.com/range/"


def sha1_hex(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def check_pwned_api(password: str) -> int:
    """
    Return number of times password appears in HIBP database.
    If 0, not found. Raises HibpError on networking issues.
    """
    if not password:
        return 0

    full_hash = sha1_hex(password)
    prefix, suffix = full_hash[:5], full_hash[5:]

    try:
        resp = requests.get(HIBP_RANGE_API + prefix, timeout=5)
    except requests.RequestException as exc:
        raise HibpError(f"Network error while contacting HIBP: {exc}") from exc

    if resp.status_code != 200:
        raise HibpError(f"HIBP API returned status {resp.status_code}")

    for line in resp.text.splitlines():
        if ":" not in line:
            continue
        h_suffix, count_str = line.split(":", 1)
        if h_suffix.strip().upper() == suffix:
            try:
                return int(count_str.strip())
            except ValueError:
                return 0

    return 0
