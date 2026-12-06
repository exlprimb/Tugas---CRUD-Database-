# Tugas Sesi 6: Implementasi Kriptografi Simetris

Aplikasi baris perintah berbasis Python untuk latihan CRUD (Create, Read, Update, Delete) pada
MySQL (My Structured Query Language). Kolom yang berisi data pribadi (nama, email, nomor HP,
alamat) disimpan sebagai ciphertext hasil stream cipher dengan operasi XOR (eXclusive OR). Kolom
`nim` tetap plaintext karena dipakai sebagai kunci pencarian.

## Isi folder

| Berkas | Keterangan |
|---|---|
| `app.py` | Seluruh aplikasi: cipher, koneksi database, dan perintah CRUD |
| `db_dump.sql` | Dump database `kripto_db` dari `mariadb-dump` |
| `requirements.txt` | Dependensi Python (`mysql-connector-python`) |
| `ss/` | Screenshot terminal saat aplikasi dijalankan |
| `README.md` | Dokumen ini |

## Cara kerja Stream XOR

Enkripsi menghasilkan keystream sepanjang plaintext, lalu tiap byte plaintext di-XOR dengan byte keystream yang sejajar. Sumber byte acak untuk keystream adalah HMAC (Hash-based Message Authentication Code) dengan SHA-256 sebagai fungsi hash-nya.

```
keystream[i] = HMAC-SHA256(ENC_KEY, nonce || counter)
ciphertext   = plaintext XOR keystream
```

Urutan kerjanya begini.

1. `XOR_KEY` diturunkan menjadi dua kunci terpisah, `ENC_KEY` dan `MAC_KEY`, memakai HMAC-SHA256
   dengan label `enc` dan `mac`.
2. Setiap enkripsi memakai nonce acak 16 byte. Plaintext yang sama tetap menghasilkan ciphertext
   berbeda, jadi pola data tidak bocor lewat pengulangan.
3. Data disimpan bersama tag HMAC 16 byte. Saat dekripsi, tag dihitung ulang dan dicocokkan
   lebih dulu. Kalau isi tabel diubah orang lain, aplikasi menolak mendekripsi dan melempar
   `ValueError`.
4. Isi kolom di database berupa base64 dari susunan `nonce(16) || tag(16) || ciphertext`.

XOR dengan kunci pendek yang diulang, misalnya `key[i % len(key)]`, gampang dipecahkan karena
keystream-nya berulang. Di sini keystream dibangkitkan HMAC-SHA256, jadi operasi intinya tetap
XOR per byte, tetapi byte penyusunnya tidak berpola.

Isi tabel setelah aplikasi dijalankan:

```
SELECT nim, LEFT(nama_enc, 60) FROM mahasiswa;
231001 | aV7SeC7Y3wqrK9uyMXQUh+6hHZR9DW/1WXXdCxAImZ5potnaTaKlWNs7/r7V
```

## Menyiapkan MySQL

Cara tercepat memakai Docker, MariaDB 11 langsung siap dengan database kosong:

```bash
docker run -d --name kripto-mysql \
  -e MARIADB_ROOT_PASSWORD=root -e MARIADB_DATABASE=kripto_db \
  -p 3306:3306 mariadb:11
```

Kalau sudah punya MySQL atau MariaDB lokal, cukup buat database-nya:

```bash
mysql -uroot -p -e "CREATE DATABASE kripto_db"
```

Dump juga bisa dipulihkan langsung. Isinya 20 baris contoh mahasiswa dengan alamat di
Balikpapan, dan semuanya masih bisa didekripsi dengan `XOR_KEY` bawaan:

```bash
mysql -uroot -p < db_dump.sql
```

## Menyiapkan Python

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Konfigurasi

Semua variabel lingkungan punya nilai bawaan, jadi aplikasi langsung jalan bila MySQL memakai
pengaturan standar di atas.

| Variabel | Bawaan |
|---|---|
| `DB_HOST` | `127.0.0.1` |
| `DB_PORT` | `3306` |
| `DB_USER` | `root` |
| `DB_PASS` | `root` |
| `DB_NAME` | `kripto_db` |
| `XOR_KEY` | `kunci-rahasia-stream-xor` |

`XOR_KEY` harus sama saat menulis dan membaca data. Kalau nilainya diganti, data lama tidak
bisa dibuka karena tag HMAC tidak cocok.

## Perintah

```bash
python app.py init          # membuat tabel, aman dijalankan berulang

# Create
python app.py add --nim 221001 --nama "Budi Santoso" \
  --email budi@kampus.ac.id --no-hp 081234567890 --alamat "Jl. Mawar No. 5, Depok"

# Read
python app.py list          # semua baris, didekripsi
python app.py show 1        # satu baris

# Update
python app.py update 1 --alamat "Jl. Melati 12, Jakarta"

# Delete
python app.py delete 1
```

Untuk melihat bahwa isi database benar-benar terenkripsi:

```bash
mysql -uroot -p kripto_db -e "SELECT * FROM mahasiswa\G"
```

Kolom `nama_enc`, `email_enc`, `no_hp_enc`, dan `alamat_enc` berisi base64 acak. Hanya `app.py`
yang bisa mengembalikannya ke teks asli, dan hanya dengan `XOR_KEY` yang benar.

## Struktur tabel

```sql
CREATE TABLE mahasiswa (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nim VARCHAR(20) NOT NULL UNIQUE,          -- plaintext, kunci pencarian
  nama_enc TEXT NOT NULL,                   -- ciphertext
  email_enc TEXT NOT NULL,                  -- ciphertext
  no_hp_enc TEXT NOT NULL,                  -- ciphertext
  alamat_enc TEXT NOT NULL,                 -- ciphertext
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);
```

## Screenshot

Kedua gambar diambil dari terminal saat aplikasi berjalan.

| Berkas | Isi |
|---|---|
| `ss/1-crud.png` | `init`, tambah data, baca semua 21 baris, baca satu, ubah, hapus, lalu cek sisa data |
| `ss/2-database.png` | Isi tabel langsung dari MySQL, memperlihatkan kolom `*_enc` berisi base64 acak |

## Pengujian

Aplikasi dicoba langsung ke MariaDB 11 dengan alur `init`, tambah baris, daftar, tampilkan,
ubah, hapus, lalu pulihkan dari `db_dump.sql`. Setelah enkripsi, teks terbaca lagi lewat
`list` dan `show`, sedangkan isi tabel tetap berupa ciphertext. Nonce acak membuat dua baris
dengan nama sama menghasilkan ciphertext berbeda, dan perubahan satu bit pada ciphertext
ditolak dengan `ValueError`.
