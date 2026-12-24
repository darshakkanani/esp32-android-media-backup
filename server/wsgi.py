"""
wsgi.py — Production WSGI entry point for Gunicorn (GoDaddy VPS / Nginx)

Usage:
  gunicorn --workers 2 --threads 4 --timeout 600 --bind 127.0.0.1:8019 wsgi:app
"""
import os
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from server import app  # noqa: E402, F401
