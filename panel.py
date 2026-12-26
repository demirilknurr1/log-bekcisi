"""Log Bekçisi paneli: python panel.py"""

import secrets
import sqlite3
from pathlib import Path

from flask import Flask, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

DB = Path(__file__).with_name("uyarilar.db")
KULLANICI_DB = Path(__file__).with_name("kullanicilar.db")
app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # Her başlatmada değişir, eski oturumlar kapanır
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
ONEMLER = ["Kritik", "Yüksek", "Orta"]


@app.before_request
def giris_zorunlu():
    if request.endpoint != "giris" and "kullanici" not in session:
        return redirect(url_for("giris"))


@app.route("/giris", methods=["GET", "POST"])
def giris():
    hata = None
    if request.method == "POST":
        ad = request.form.get("kullanici", "")
        baglanti = sqlite3.connect(KULLANICI_DB)
        satir = baglanti.execute(
            "SELECT parola_hash FROM kullanicilar WHERE ad = ?", (ad,)).fetchone()
        baglanti.close()
        if satir and check_password_hash(satir[0], request.form.get("parola", "")):
            session["kullanici"] = ad
            return redirect(url_for("ana_sayfa"))
        hata = "Kullanıcı adı veya parola hatalı."
    return render_template("giris.html", hata=hata)


@app.route("/cikis", methods=["POST"])
def cikis():
    session.clear()
    return redirect(url_for("giris"))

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