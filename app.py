import time
from collections import defaultdict

from flask import Flask, render_template, request

from scanner import ScanError, analyze, fetch

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 10_000
app.config["TRUSTED_HOSTS"] = ["127.0.0.1", "localhost"]

recent = defaultdict(list)


def too_many(client, limit=10, window=60):
    now = time.time()
    recent[client] = [t for t in recent[client] if now - t < window]
    recent[client].append(now)
    return len(recent[client]) > limit


@app.after_request
def secure_headers(response):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.route("/", methods=["GET", "POST"])
def index():
    context = {"url": "", "findings": None, "status": None, "error": None}
    if request.method == "POST":
        if request.headers.get("Sec-Fetch-Site", "same-origin") == "cross-site":
            return "Cross-site requests are not allowed.", 403
        context["url"] = request.form.get("url", "")
        if too_many(request.remote_addr):
            context["error"] = "Too many scans. Wait a minute."
            return render_template("index.html", **context), 429
        try:
            result = fetch(context["url"])
            context["status"] = result["status"]
            context["location"] = next(
                (v for k, v in result["headers"] if k.lower() == "location"), None)
            context["findings"] = analyze(result)
        except ScanError as error:
            context["error"] = str(error)
    return render_template("index.html", **context)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
