"""Çalıştırmak için: python -m unittest -v"""

import os
import sqlite3
import tempfile
import unittest
from datetime import datetime, timedelta

from log_bekcisi import Olay, analiz_et, kaydet, log_oku, satir_coz

ORNEK = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ornek_auth.log")
SALI_OGLE = datetime(2026, 12, 22, 12, 0)


def denemeler(adet, aralik_sn=10, ip="203.0.113.1"):
    return [Olay(SALI_OGLE + timedelta(seconds=i * aralik_sn), False, "root", ip)
            for i in range(adet)]


class OkumaTestleri(unittest.TestCase):
    def test_iki_tarih_bicimi(self):
        son = "web01 sshd[1]: Failed password for root from 203.0.113.1 port 22 ssh2"
        eski = satir_coz(f"Dec 22 12:00:00 {son}", 2026)
        yeni = satir_coz(f"2026-12-22T12:00:00.123456+03:00 {son}", 2026)
        self.assertEqual(eski, yeni)
        self.assertEqual(eski.zaman, SALI_OGLE)

    def test_sahte_ip_iceren_kullanici_adi(self):
        """Saldırgan, kullanıcı adına IP yazarak suçu başkasına atamamalı."""
        olay = satir_coz(
            "Dec 22 12:00:00 web01 sshd[1]: Failed password for invalid user "
            "x from 192.0.2.1 port 22 ssh2 from 203.0.113.1 port 22 ssh2", 2026)
        self.assertEqual(olay.ip, "203.0.113.1")

    def test_ilgisiz_satir(self):
        self.assertIsNone(satir_coz("Dec 22 12:00:00 web01 cron[1]: merhaba", 2026))


class KuralTestleri(unittest.TestCase):
    def test_esik_altinda_uyari_yok(self):
        self.assertEqual(analiz_et(denemeler(4)), [])

    def test_saldiri_basina_tek_uyari(self):
        uyarilar = analiz_et(denemeler(60))  # Pencereden uzun süren saldırı
        self.assertEqual([u.kural for u in uyarilar], ["KABA_KUVVET"])
        self.assertIn("60 ", uyarilar[0].detay)

    def test_farkli_ipler_karismaz(self):
        olaylar = denemeler(3, ip="203.0.113.1") + denemeler(3, ip="203.0.113.2")
        self.assertEqual(analiz_et(olaylar), [])

    def test_ornek_log(self):
        kurallar = [u.kural for u in analiz_et(log_oku(ORNEK, 2026))]
        self.assertEqual(kurallar, ["KABA_KUVVET", "COKLU_KULLANICI", "KABA_KUVVET",
                                    "SALDIRI_SONRASI_GIRIS", "MESAI_DISI_GIRIS",
                                    "YAVAS_SALDIRI"])

    def test_coklu_kullanici(self):
        olaylar = [Olay(SALI_OGLE + timedelta(minutes=i), False, ad, "203.0.113.1")
            for i, ad in enumerate(["root", "admin", "test", "oracle"])]
        self.assertEqual([u.kural for u in analiz_et(olaylar)], ["COKLU_KULLANICI"])

    def test_coklu_kullanici_esik_altinda(self):
        olaylar = [Olay(SALI_OGLE + timedelta(minutes=i), False, ad, "203.0.113.1")
            for i, ad in enumerate(["root", "admin", "test", "root"])]
        self.assertEqual([u.kural for u in analiz_et(olaylar)], [])

    def test_yavas_saldiri(self):
        uyarilar = analiz_et(denemeler(6, aralik_sn=1200))  # 20 dakikada bir
        self.assertEqual([u.kural for u in uyarilar], ["YAVAS_SALDIRI"])

    def test_yavas_saldiri_esik_altinda(self):
        self.assertEqual(analiz_et(denemeler(5, aralik_sn=1200)), [])


class KayitTestleri(unittest.TestCase):
    def test_tekrar_calistirinca_cogalmaz(self):
        with tempfile.TemporaryDirectory() as klasor:
            db = os.path.join(klasor, "test.db")
            uyarilar = analiz_et(denemeler(6))
            kaydet(uyarilar, db)
            kaydet(uyarilar, db)
            baglanti = sqlite3.connect(db)
            sayi = baglanti.execute("SELECT COUNT(*) FROM uyarilar").fetchone()[0]
            baglanti.close()
            self.assertEqual(sayi, 1)


if __name__ == "__main__":
    unittest.main()
