import unittest

from scamshield import analyze, extract_urls


def codes(result):
    return {f.code for f in result.findings}


class TestBenign(unittest.TestCase):
    def test_benign_message_is_low(self):
        r = analyze("Halo, besok kita meeting jam 10 di kantor ya. Terima kasih!")
        self.assertEqual(r.risk_level, "low")
        self.assertLess(r.score, 25)

    def test_official_bank_domain_not_impersonation(self):
        r = analyze("Info resmi ada di https://www.bca.co.id ya")
        self.assertNotIn("brand_impersonation", codes(r))

    def test_legit_otp_delivery_not_request(self):
        # A bank sending you a code (without asking you to share it back)
        # must not trigger the critical OTP-request finding.
        r = analyze("Kode OTP Anda adalah 123456. Jangan berikan kode ini ke siapa pun.")
        self.assertNotIn("otp_pin_request", codes(r))

    def test_negated_otp_warning_not_flagged(self):
        r = analyze("Jangan berikan kode OTP Anda kepada siapa pun, termasuk petugas bank.")
        self.assertNotIn("otp_pin_request", codes(r))
        r = analyze("Never share your PIN with anyone.")
        self.assertNotIn("otp_pin_request", codes(r))


class TestCritical(unittest.TestCase):
    def test_otp_request_is_critical_id(self):
        r = analyze("Segera kirimkan kode OTP Anda ke nomor ini untuk verifikasi")
        self.assertIn("otp_pin_request", codes(r))
        self.assertEqual(r.risk_level, "critical")

    def test_pin_request_en(self):
        r = analyze("Please send your PIN and password to verify your account")
        self.assertIn("otp_pin_request", codes(r))
        self.assertEqual(r.risk_level, "critical")


class TestUrls(unittest.TestCase):
    def test_ip_address_host(self):
        r = analyze("Login di http://192.168.10.5/login sekarang")
        self.assertIn("url_ip_host", codes(r))

    def test_punycode_host(self):
        r = analyze("Kunjungi https://xn--bca-9ua.example.com untuk info")
        self.assertIn("url_punycode", codes(r))

    def test_brand_impersonation_subdomain(self):
        r = analyze("Verifikasi di https://bca.aman-login.xyz/verifikasi")
        self.assertIn("brand_impersonation", codes(r))

    def test_brand_impersonation_path(self):
        r = analyze("Cek https://login-aman.example.com/bca/verify")
        self.assertIn("brand_impersonation", codes(r))

    def test_url_shortener(self):
        r = analyze("Klik https://bit.ly/abc123 untuk klaim")
        self.assertIn("url_shortener", codes(r))

    def test_suspicious_tld(self):
        r = analyze("Buka https://hadiah-gratis.click sekarang")
        self.assertIn("url_suspicious_tld", codes(r))

    def test_at_sign_in_url(self):
        r = analyze("Login https://www.bca.co.id@evil.example.com/")
        self.assertIn("url_at_sign", codes(r))

    def test_excessive_subdomains(self):
        r = analyze("Buka https://a.b.c.d.example.com/login")
        self.assertIn("url_many_subdomains", codes(r))

    def test_extract_urls(self):
        urls = extract_urls("Lihat https://example.com/a dan www.example.org")
        self.assertEqual(len(urls), 2)


class TestContent(unittest.TestCase):
    def test_apk_mention(self):
        r = analyze("Unduh undangan pernikahan.apk untuk melihat detail acara")
        self.assertIn("apk_file", codes(r))

    def test_prize_bait(self):
        r = analyze("Selamat Anda menang undian berhadiah Rp100 juta!")
        self.assertIn("prize_bait", codes(r))

    def test_transfer_request(self):
        r = analyze("Silakan transfer ke rekening berikut untuk biaya admin")
        self.assertIn("transfer_request", codes(r))

    def test_urgency_and_threat(self):
        r = analyze("Segera verifikasi sekarang, akun Anda akan diblokir dalam 24 jam")
        self.assertIn("urgency", codes(r))
        self.assertIn("threat", codes(r))

    def test_sender_claim(self):
        r = analyze("Halo, saya CS BCA resmi, ada kendala pada akun Anda")
        self.assertIn("sender_claim", codes(r))

    def test_score_capped_at_100(self):
        r = analyze(
            "CS BCA: segera kirimkan kode OTP, akun akan diblokir! "
            "Menang hadiah, transfer biaya admin, unduh file.apk, "
            "klik https://bca.login.xyz/x"
        )
        self.assertLessEqual(r.score, 100)
        self.assertEqual(r.risk_level, "critical")


class TestInputValidation(unittest.TestCase):
    def test_empty_input_raises(self):
        with self.assertRaises(ValueError):
            analyze("")

    def test_whitespace_input_raises(self):
        with self.assertRaises(ValueError):
            analyze("   \n\t ")

    def test_oversized_input_raises(self):
        with self.assertRaises(ValueError):
            analyze("a" * 100_001)

    def test_non_string_raises(self):
        with self.assertRaises(TypeError):
            analyze(123)  # type: ignore[arg-type]


if __name__ == "__main__":
    unittest.main()
