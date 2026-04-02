#!/usr/bin/env python3
"""
Database initialization script for VulnerableApp

Run this script to initialize the database with sample data:
    python init_db.py
"""

from app import create_app
from init_db import init_database

if __name__ == '__main__':
    app = create_app()
    init_database(app)
