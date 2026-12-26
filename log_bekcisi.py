"""Log Bekçisi: SSH loglarında şüpheli girişleri bulur ve ISO 27001 kontrollerine bağlar.

Kullanım:
    python log_bekcisi.py ornek_auth.log --yil 2026
"""

import argparse
import re
import sqlite3
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta

# --- Ayarlar -----------------------------------------------------------------
ESIK = 5                              # Kaç başarısız deneme alarm üretsin?
PENCERE = timedelta(minutes=5)        # Denemeler hangi süre içinde sayılsın?
BASARI_SURESI = timedelta(minutes=10) # Saldırıdan sonra gelen giriş ne kadar süre şüpheli?
MESAI_BASLANGIC, MESAI_BITIS = 8, 19  # 08:00 - 18:59 arası mesai sayılır

# ISO/IEC 27001:2022 Ek A eşleştirmesi
KONTROLLER = {
    "KABA_KUVVET": "8.5 Güvenli kimlik doğrulama; 8.16 İzleme faaliyetleri",
    "SALDIRI_SONRASI_GIRIS": "5.25 Olayların değerlendirilmesi; 8.16 İzleme faaliyetleri",
    "MESAI_DISI_GIRIS": "5.15 Erişim kontrolü; 8.16 İzleme faaliyetleri",
    "YAVAS_SALDIRI": "8.5 Güvenli kimlik doğrulama; 8.16 İzleme faaliyetleri",
    "COKLU_KULLANICI": "8.5 Güvenli kimlik doğrulama; 8.16 İzleme faaliyetleri",
}


@dataclass
class Olay:
    zaman: datetime
    basarili: bool
    kullanici: str
    ip: str
    adet: int = 1


@dataclass
class Uyari:
    kural: str
    onem: str
    zaman: datetime
    ip: str
    kullanici: str
    detay: str


# --- 1. Logu okuma -----------------------------------------------------------
# İki tarih biçimi: "Dec 21 09:02:11" ve "2026-12-21T09:02:11.123+03:00"
SATIR = re.compile(
    r"^(?P<zaman>[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\S*"
    r" \S+ sshd(?:-session)?\[\d+\]: (?P<mesaj>.*)$"
)
TEKRAR = re.compile(r"^message repeated (?P<adet>\d+) times: \[ (?P<mesaj>.*)\]$")
GIRIS = re.compile(
    r"^(?P<sonuc>Failed|Accepted) \S+ for (?:invalid user )?(?P<kullanici>.*)"
    r" from (?P<ip>\S+) port \d+(?: ssh2.*)?$"
)


def satir_coz(satir, yil):
    """Bir log satırını Olay'a çevirir. İlgisiz satırlarda None döner."""
    m = SATIR.match(satir.strip())
    if not m:
        return None

    mesaj, adet = m["mesaj"], 1
    if tekrar := TEKRAR.match(mesaj):
        mesaj, adet = tekrar["mesaj"], int(tekrar["adet"])

    giris = GIRIS.match(mesaj)
    if not giris:
        return None

    if "T" in m["zaman"]:
        zaman = datetime.fromisoformat(m["zaman"])
    else:  # Klasik syslog biçiminde yıl yazmaz, dışarıdan ekliyoruz.
        zaman = datetime.strptime(f"{yil} {m['zaman']}", "%Y %b %d %H:%M:%S")

    return Olay(zaman, giris["sonuc"] == "Accepted", giris["kullanici"], giris["ip"], adet)


def log_oku(yol, yil):
    with open(yol, encoding="utf-8", errors="replace") as dosya:
        return [olay for satir in dosya if (olay := satir_coz(satir, yil))]


# --- 2. Tespit kuralları -----------------------------------------------------
def saldiri_bul(olaylar):
    """Kural 1 ve 2: kaba kuvvet denemesi ve ardından gelen başarılı giriş."""
    uyarilar = []
    denemeler = defaultdict(deque)  # ip -> pencere içindeki başarısız olaylar
    aktif = {}                      # ip -> süren saldırının uyarısı
    toplam = {}                     # ip -> süren saldırıdaki deneme sayısı
    son_saldiri = {}                # ip -> eşiğin üzerindeki son deneme zamanı

    for olay in sorted(olaylar, key=lambda o: o.zaman):
        ip = olay.ip

        if olay.basarili:
            if ip in son_saldiri and olay.zaman - son_saldiri[ip] <= BASARI_SURESI:
                uyarilar.append(Uyari(
                    "SALDIRI_SONRASI_GIRIS", "Kritik", olay.zaman, ip, olay.kullanici,
                    "Kaba kuvvet denemesinden sonra giriş başarılı oldu",
                ))
            continue

        pencere = denemeler[ip]
        pencere.append(olay)
        while olay.zaman - pencere[0].zaman > PENCERE:
            pencere.popleft()

        sayi = sum(o.adet for o in pencere)
        if sayi < ESIK:
            aktif.pop(ip, None)
            continue

        son_saldiri[ip] = olay.zaman
        if ip not in aktif:  # Her saldırı için tek uyarı üret, sonra sayısını güncelle.
            aktif[ip] = Uyari("KABA_KUVVET", "Yüksek", olay.zaman, ip, olay.kullanici, "")
            toplam[ip] = sayi
            uyarilar.append(aktif[ip])
        else:
            toplam[ip] += olay.adet
        aktif[ip].detay = f"{toplam[ip]} başarısız deneme"

    return uyarilar


def mesai_disi_bul(olaylar):
    """Kural 3: hafta sonu veya mesai saatleri dışında başarılı giriş."""
    return [
        Uyari("MESAI_DISI_GIRIS", "Orta", o.zaman, o.ip, o.kullanici, "Mesai dışı başarılı giriş")
        for o in olaylar
        if o.basarili
        and (o.zaman.weekday() >= 5 or not MESAI_BASLANGIC <= o.zaman.hour < MESAI_BITIS)
    ]

def yavas_saldiri_bul(olaylar):
    """Kural 4: 24 saatte en az 6 deneme, 1 saatten uzun süreye yayılmış."""
    uyarilar = []
    denemeler = defaultdict(deque)
    bildirilen = set()  # Her IP için tek uyarı

    for olay in sorted(olaylar, key=lambda o: o.zaman):
        if olay.basarili or olay.ip in bildirilen:
            continue
        pencere = denemeler[olay.ip]
        pencere.append(olay)
        while olay.zaman - pencere[0].zaman > timedelta(hours=24):
            pencere.popleft()
        sayi = sum(o.adet for o in pencere)
        if sayi >= 6 and olay.zaman - pencere[0].zaman > timedelta(hours=1):
            uyarilar.append(Uyari("YAVAS_SALDIRI", "Yüksek", olay.zaman, olay.ip,
                                  olay.kullanici, f"{sayi} yavaş deneme"))
            bildirilen.add(olay.ip)

    return uyarilar

def coklu_kullanici_bul(olaylar):
    """Kural 5: aynı IP'den 10 dakikada en az 4 farklı kullanıcı adı denemesi."""
    uyarilar = []
    denemeler = defaultdict(deque)
    bildirilen = set()

    for olay in sorted(olaylar, key=lambda o: o.zaman):
        if olay.basarili or olay.ip in bildirilen:
            continue
        pencere = denemeler[olay.ip]
        pencere.append(olay)
        while olay.zaman - pencere[0].zaman > timedelta(minutes=10):
            pencere.popleft()
        sayi = len(set(o.kullanici for o in pencere))
        if sayi >= 4:
            uyarilar.append(Uyari("COKLU_KULLANICI", "Yüksek", olay.zaman, olay.ip,
                                    olay.kullanici, f"{sayi} farklı kullanıcı"))
            bildirilen.add(olay.ip)

    return uyarilar



def analiz_et(olaylar):
    return sorted(saldiri_bul(olaylar) + mesai_disi_bul(olaylar) + yavas_saldiri_bul(olaylar) + coklu_kullanici_bul(olaylar),
        key=lambda u: u.zaman)


# --- 3. Kaydetme -------------------------------------------------------------
def kaydet(uyarilar, db_yolu):
    """Uyarıları SQLite'a yazar. Aynı log tekrar okunursa kayıtlar çoğalmaz."""
    baglanti = sqlite3.connect(db_yolu)
    try:
        with baglanti:
            baglanti.execute("""
                CREATE TABLE IF NOT EXISTS uyarilar (
                    id INTEGER PRIMARY KEY,
                    kural TEXT, onem TEXT, zaman TEXT, ip TEXT,
                    kullanici TEXT, detay TEXT, iso_kontrol TEXT,
                    UNIQUE (kural, zaman, ip, kullanici)
                )""")
            # Değerler ? ile verilir: loglar saldırganın yazdığı metni içerebilir (SQL injection).
            baglanti.executemany("""
                INSERT INTO uyarilar (kural, onem, zaman, ip, kullanici, detay, iso_kontrol)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (kural, zaman, ip, kullanici) DO UPDATE SET detay = excluded.detay
                """,
                [(u.kural, u.onem, u.zaman.isoformat(), u.ip, u.kullanici, u.detay,
                  KONTROLLER[u.kural]) for u in uyarilar])
    finally:
        baglanti.close()


def main():
    ap = argparse.ArgumentParser(description="SSH loglarında şüpheli girişleri bulur.")
    ap.add_argument("log", help="auth.log dosyasının yolu")
    ap.add_argument("--yil", type=int, default=datetime.now().year, help="Logun ait olduğu yıl")
    ap.add_argument("--db", default="uyarilar.db", help="SQLite dosyası")
    args = ap.parse_args()

    olaylar = log_oku(args.log, args.yil)
    uyarilar = analiz_et(olaylar)
    kaydet(uyarilar, args.db)

    print(f"{len(olaylar)} giriş olayı okundu, {len(uyarilar)} uyarı bulundu.\n")
    for u in uyarilar:
        print(f"[{u.onem}] {u.zaman:%d.%m.%Y %H:%M:%S}  {u.kural}")
        # !r, kullanıcı adına gizlenmiş kontrol karakterlerini zararsız gösterir.
        print(f"    IP: {u.ip}  Kullanıcı: {u.kullanici!r}  {u.detay}")
        print(f"    ISO 27001: {KONTROLLER[u.kural]}\n")


if __name__ == "__main__":
    main()
