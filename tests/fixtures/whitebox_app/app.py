"""Tiny fixture app used only by the artex-mode tests."""
import os
import sqlite3
from flask import Flask, request, send_file

app = Flask(__name__)
DB = sqlite3.connect(":memory:")

API_SECRET = "sk-test-fixture-0123456789abcdef"  # fixture secret-like literal


@app.route("/api/users/<int:user_id>", methods=["GET"])
def get_user(user_id):
    # Deliberately vulnerable fixture: interpolates the path parameter.
    row = DB.execute("SELECT id, email, tenant FROM users WHERE id = " + str(user_id)).fetchone()
    return {"id": row[0], "email": row[1], "tenant": row[2]}


@app.get("/api/admin/export")
def admin_export():
    return send_file(request.args.get("path", "/tmp/export.csv"))


@app.post("/api/render")
def render():
    template = request.json.get("template", "")
    return render_template_string(template)


def run_cmd():
    return os.system(request.args.get("cmd", "true"))
