"""Log Bekçisi paneli: python panel.py"""

import sqlite3
from pathlib import Path

from flask import Flask, render_template, request

DB = Path(__file__).with_name("uyarilar.db")
app = Flask(__name__)
ONEMLER = ["Kritik", "Yüksek", "Orta"]

@app.route("/")
def ana_sayfa():
    secilen = request.args.get("onem", "")  # Adresteki ?onem=... değeri
    sorgu = "SELECT * FROM uyarilar"
    degerler = []
    if secilen in ONEMLER:
        sorgu += " WHERE onem = ?"
        degerler.append(secilen)
    sorgu += " ORDER BY zaman DESC"

    baglanti = sqlite3.connect(DB)
    baglanti.row_factory = sqlite3.Row  # Sütunlara adıyla erişmek için
    uyarilar = baglanti.execute(sorgu, degerler).fetchall()
    baglanti.close()
    return render_template("index.html", uyarilar=uyarilar, onemler=ONEMLER, secilen=secilen)


if __name__ == "__main__":
    app.run()