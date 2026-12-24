"""
passenger_wsgi.py — WSGI entry point for GoDaddy cPanel ("Setup Python App")
Phusion Passenger expects a callable named `application`.
"""
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

os.environ.setdefault("PUBLIC_URL", "https://afforise.com")
os.environ.setdefault("SESSION_COOKIE_SECURE", "1")

from server import app as application  # noqa: E402, F401
