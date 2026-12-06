#!/usr/bin/env python3
"""Simulasi CRUD MySQL dengan kriptografi simetris Stream XOR.

Kriptografi:
  - Keystream dibangkitkan HMAC-SHA256(key, nonce || counter) -> XOR per byte.
    (Stream cipher berbasis XOR; bukan XOR kunci berulang yang lemah.)
  - Setiap record memakai nonce acak 16 byte, jadi pola ciphertext tidak berulang.
  - Tag HMAC-SHA256 16 byte disimpan untuk mendeteksi modifikasi data.
  - Format tersimpan (base64): nonce(16) || tag(16) || ciphertext.

Konfigurasi (env, semua ada default-nya):
  DB_HOST=127.0.0.1 DB_PORT=3306 DB_USER=root DB_PASS=root
  DB_NAME=kripto_db XOR_KEY=kunci-rahasia-stream-xor
"""

import argparse
import base64
import hmac
import os
import secrets
import struct
import sys

import mysql.connector

NONCE_LEN = 16
TAG_LEN = 16

CONFIG = {
    "host": os.getenv("DB_HOST", "127.0.0.1"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASS", "root"),
    "database": os.getenv("DB_NAME", "kripto_db"),
}

MASTER = os.getenv("XOR_KEY", "kunci-rahasia-stream-xor").encode()
ENC_KEY = hmac.new(MASTER, b"enc", "sha256").digest()
MAC_KEY = hmac.new(MASTER, b"mac", "sha256").digest()


def keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out, counter = bytearray(), 0
    while len(out) < length:
        out += hmac.new(key, nonce + struct.pack(">I", counter), "sha256").digest()
        counter += 1
    return bytes(out[:length])


def encrypt(plain: str) -> str:
    data = plain.encode()
    nonce = secrets.token_bytes(NONCE_LEN)
    ct = bytes(a ^ b for a, b in zip(data, keystream(ENC_KEY, nonce, len(data))))
    tag = hmac.new(MAC_KEY, nonce + ct, "sha256").digest()[:TAG_LEN]
    return base64.b64encode(nonce + tag + ct).decode()


def decrypt(blob: str) -> str:
    raw = base64.b64decode(blob)
    nonce, tag, ct = raw[:NONCE_LEN], raw[NONCE_LEN:NONCE_LEN + TAG_LEN], raw[NONCE_LEN + TAG_LEN:]
    if not hmac.compare_digest(tag, hmac.new(MAC_KEY, nonce + ct, "sha256").digest()[:TAG_LEN]):
        raise ValueError("Ciphertext rusak/dimanipulasi (tag HMAC tidak cocok)")
    return bytes(a ^ b for a, b in zip(ct, keystream(ENC_KEY, nonce, len(ct)))).decode()


def connect():
    return mysql.connector.connect(**CONFIG)


COLUMNS = ("nama", "email", "no_hp", "alamat")  # kolom yang dienkripsi

DDL = f"""
CREATE TABLE IF NOT EXISTS mahasiswa (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nim VARCHAR(20) NOT NULL UNIQUE,
  {", ".join(f"{c}_enc TEXT NOT NULL" for c in COLUMNS)},
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
"""


def cmd_init(_):
    with connect() as db, db.cursor() as cur:
        cur.execute(DDL)
        db.commit()
    print("Tabel mahasiswa siap.")


def cmd_add(a):
    vals = [a.nim] + [encrypt(getattr(a, c) or "") for c in COLUMNS]
    sql = f"INSERT INTO mahasiswa (nim, {', '.join(c + '_enc' for c in COLUMNS)}) VALUES ({', '.join(['%s'] * (len(COLUMNS) + 1))})"
    with connect() as db, db.cursor() as cur:
        cur.execute(sql, vals)
        db.commit()
        print(f"Ditambahkan, id={cur.lastrowid}")


def row_out(row):
    return {"id": row[0], "nim": row[1], **{c: decrypt(row[2 + i]) for i, c in enumerate(COLUMNS)}}


def cmd_list(_):
    with connect() as db, db.cursor() as cur:
        cur.execute(f"SELECT id, nim, {', '.join(c + '_enc' for c in COLUMNS)} FROM mahasiswa ORDER BY id")
        rows = [row_out(r) for r in cur.fetchall()]
    if not rows:
        print("(kosong)")
    for r in rows:
        print(f"{r['id']:>3} | {r['nim']:<12} | {r['nama']:<20} | {r['email']:<34} | {r['no_hp']:<14} | {r['alamat']}")


def cmd_show(a):
    with connect() as db, db.cursor() as cur:
        cur.execute(f"SELECT id, nim, {', '.join(c + '_enc' for c in COLUMNS)} FROM mahasiswa WHERE id=%s", (a.id,))
        row = cur.fetchone()
    if not row:
        sys.exit(f"id {a.id} tidak ditemukan")
    for k, v in row_out(row).items():
        print(f"{k:>7}: {v}")


def cmd_update(a):
    fields = [(c, getattr(a, c)) for c in COLUMNS if getattr(a, c) is not None]
    if not fields:
        sys.exit("Tidak ada field yang diubah (pakai --nama/--email/--no-hp/--alamat)")
    sets = ", ".join(f"{c}_enc=%s" for c, _ in fields)
    sql = f"UPDATE mahasiswa SET {sets} WHERE id=%s"
    with connect() as db, db.cursor() as cur:
        cur.execute(sql, [encrypt(v) for _, v in fields] + [a.id])
        db.commit()
        print(f"{cur.rowcount} baris diperbarui." if cur.rowcount else f"id {a.id} tidak ditemukan")


def cmd_delete(a):
    with connect() as db, db.cursor() as cur:
        cur.execute("DELETE FROM mahasiswa WHERE id=%s", (a.id,))
        db.commit()
        print(f"{cur.rowcount} baris dihapus." if cur.rowcount else f"id {a.id} tidak ditemukan")


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="buat tabel").set_defaults(fn=cmd_init)
    sub.add_parser("list", help="baca semua").set_defaults(fn=cmd_list)

    a = sub.add_parser("add", help="tambah data")
    a.add_argument("--nim", required=True)
    for c in COLUMNS:
        a.add_argument(f"--{c.replace('_', '-')}", dest=c, default="")
    a.set_defaults(fn=cmd_add)

    s = sub.add_parser("show", help="baca satu data")
    s.add_argument("id", type=int)
    s.set_defaults(fn=cmd_show)

    u = sub.add_parser("update", help="ubah data")
    u.add_argument("id", type=int)
    for c in COLUMNS:
        u.add_argument(f"--{c.replace('_', '-')}", dest=c, default=None)
    u.set_defaults(fn=cmd_update)

    d = sub.add_parser("delete", help="hapus data")
    d.add_argument("id", type=int)
    d.set_defaults(fn=cmd_delete)

    args = p.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
