"""Intentionally vulnerable test files for Kraken scanner validation."""

# --- Python vulnerabilities ---
import os
import pickle
import hashlib
import random

password = "super_secret_123"
api_key = "sk-1234567890abcdef"

def get_user(user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

def run_cmd(cmd):
    os.system(cmd)

def load_data(raw):
    return pickle.loads(raw)

def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()

def generate_token():
    return random.randint(100000, 999999)

def read_file(filename):
    return open("/data/" + filename).read()

# --- API security issues ---
DEBUG = True

@app.route("/admin")
def admin_panel():
    return "admin panel"

# CORS wildcard
headers = {"Access-Control-Allow-Origin": "*"}

# Insecure HTTP
API_URL = "http://api.example.com/v1/users"
