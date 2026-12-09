"""Minimal Flask application for the Vulnerability Intelligence dashboard."""
from flask import Flask, redirect

from cve_lookup import cve_bp

app = Flask(__name__)
app.register_blueprint(cve_bp)

@app.get("/")
def home():
    return redirect("/vulnerability-intel")

@app.get("/health")
def health():
    return {"status": "ok"}

if __name__ == "__main__":
    import os
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
