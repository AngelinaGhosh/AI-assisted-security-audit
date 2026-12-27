"""Sample online-shop backend used to measure ThreatFlow's accuracy.

Every security-relevant line is labelled in demo/eval/labels.json with
the correct verdict. It deliberately mixes:
- real vulnerabilities reachable from HTTP routes
- look-alikes that are safe (constant input), which a good triage should
  mark as false positives
- two separate SQL injections in different routes, which must NOT be
  merged as duplicates
- one hardcoded secret flagged by two tools on the same line, which
  SHOULD be merged
"""
import hashlib
import os
import pickle
import sqlite3
import subprocess

import requests
import yaml
from flask import Flask, redirect, render_template_string, request, send_file

app = Flask(__name__)
DB = "shop.db"
PAYMENT_API_KEY = "sk-live-7f3a9c1e5b2d8f4a6c0e9b7d1f3a5c8e"


@app.route("/product")
def product():
    pid = request.args.get("id")
    conn = sqlite3.connect(DB)
    row = conn.execute("SELECT * FROM products WHERE id = " + pid).fetchone()
    return str(row)


@app.route("/search")
def search():
    term = request.args.get("q", "")
    conn = sqlite3.connect(DB)
    rows = conn.execute(f"SELECT * FROM products WHERE name LIKE '%{term}%'").fetchall()
    return f"<h1>Results for {term}</h1><p>{len(rows)} found</p>"


def top_sellers():
    conn = sqlite3.connect(DB)
    limit = 10  # fixed internal constant
    return conn.execute("SELECT * FROM products ORDER BY sold DESC LIMIT %d" % limit).fetchall()


@app.route("/invoice")
def invoice():
    name = request.args.get("file")
    return send_file(os.path.join("invoices", name))


@app.route("/thumbnail")
def thumbnail():
    url = request.args.get("url")
    return requests.get(url, timeout=5).content


@app.route("/login/next")
def after_login():
    return redirect(request.args.get("next", "/"))


@app.route("/cart/import", methods=["POST"])
def import_cart():
    cart = yaml.load(request.data, Loader=yaml.Loader)
    return str(len(cart))


@app.route("/cart/restore", methods=["POST"])
def restore_cart():
    return str(pickle.loads(request.data))


@app.route("/report")
def report():
    fmt = request.args.get("format", "pdf")
    subprocess.run(f"generate-report --format {fmt}", shell=True)
    return "ok"


def cleanup_cache():
    # fixed command, no user input
    subprocess.run("rm -rf /tmp/shop-cache", shell=True)


@app.route("/greeting")
def greeting():
    template = "Hello " + request.args.get("name", "guest")
    return render_template_string(template)


def password_hash(password):
    return hashlib.md5(password.encode()).hexdigest()


def etag(body):
    # only used as an HTTP cache validator, not for security
    return hashlib.md5(body).hexdigest()


def fetch_exchange_rates():
    return requests.get("https://rates.example.com/latest", verify=False, timeout=5).json()


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
