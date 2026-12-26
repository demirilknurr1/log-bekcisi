"""Panel kullanıcısı ekler veya parolasını değiştirir: python kullanici_ekle.py"""

import sqlite3
from getpass import getpass
from pathlib import Path

from werkzeug.security import generate_password_hash

DB = Path(__file__).with_name("kullanicilar.db")

ad = input("Kullanıcı adı: ").strip()
parola = getpass("Parola (yazarken görünmez): ")
if not ad or len(parola) < 12:
    raise SystemExit("Kullanıcı adı boş olamaz, parola en az 12 karakter olmalı.")
if parola != getpass("Parola tekrar: "):
    raise SystemExit("Parolalar aynı değil.")

baglanti = sqlite3.connect(DB)
with baglanti:
    baglanti.execute("CREATE TABLE IF NOT EXISTS kullanicilar (ad TEXT PRIMARY KEY, parola_hash TEXT)")
    baglanti.execute("INSERT OR REPLACE INTO kullanicilar VALUES (?, ?)",
                     (ad, generate_password_hash(parola)))
baglanti.close()
print("Kullanıcı kaydedildi.")