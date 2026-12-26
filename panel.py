"""Log Bekçisi paneli: python panel.py"""

import sqlite3
from pathlib import Path

from flask import Flask, render_template

DB = Path(__file__).with_name("uyarilar.db")
app = Flask(__name__)


@app.route("/")
def ana_sayfa():
    baglanti = sqlite3.connect(DB)
    baglanti.row_factory = sqlite3.Row  # Sütunlara adıyla erişmek için
    uyarilar = baglanti.execute("SELECT * FROM uyarilar ORDER BY zaman DESC").fetchall()
    baglanti.close()
    return render_template("index.html", uyarilar=uyarilar)


if __name__ == "__main__":
    app.run()