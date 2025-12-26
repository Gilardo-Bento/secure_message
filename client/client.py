import asyncio, os, struct
from crypto import *
from cryptography.hazmat.primitives import serialization, hashes
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding


CLIENT_ID = os.urandom(16)

async def main():
    reader, writer = await asyncio.open_connection("127.0.0.1", 9000)

    sk_c, pk_c = generate_ecdh_keypair()
    pk_c_bytes = pk_c.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )

    writer.write(CLIENT_ID + pk_c_bytes)
    await writer.drain()

    pk_s = await reader.readexactly(32)
    cert_len = struct.unpack(">H", await reader.readexactly(2))[0]
    cert = await reader.readexactly(cert_len)
    sig_len = struct.unpack(">H", await reader.readexactly(2))[0]
    signature = await reader.readexactly(sig_len)
    salt = await reader.readexactly(16)

    server_pub = x509.load_pem_x509_certificate(cert).public_key()

    transcript = pk_s + CLIENT_ID + pk_c_bytes + salt
    server_pub.verify(
        signature,
        transcript,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    Z = ecdh_shared_secret(sk_c, pk_s)
    key_c2s, key_s2c = derive_keys(Z, salt)

    print("[+] Handshake completo")
    print(f"[MEU ID]: {CLIENT_ID.hex()}")

    seq = 0

    async def receive():
        while True:
            nonce = await reader.readexactly(12)
            sender = await reader.readexactly(16)
            recipient = await reader.readexactly(16)
            seq_no = struct.unpack(">Q", await reader.readexactly(8))[0]
            msg_len = struct.unpack(">I", await reader.readexactly(4))[0]
            ciphertext = await reader.readexactly(msg_len)

            aad = sender + recipient + struct.pack(">Q", seq_no)
            msg = decrypt(key_s2c, nonce, ciphertext, aad)

            print(f"\n📩 Mensagem de {sender.hex()}: {msg.decode()}")

    asyncio.create_task(receive())

    while True:
        dst = await asyncio.to_thread(input, "Destinatário (hex 16B): ")
        msg = await asyncio.to_thread(input, "Mensagem: ")

        dst = dst.strip()

        # ===== Validação =====
        if len(dst) != 32:
            print("❌ Erro: o ID deve ter exatamente 32 caracteres hex.")
            continue

        try:
            dst_bytes = bytes.fromhex(dst)
        except ValueError:
            print("❌ Erro: o ID contém caracteres inválidos.")
            continue

        nonce = os.urandom(12)
        aad = CLIENT_ID + dst_bytes + struct.pack(">Q", seq)
        enc = encrypt(key_c2s, nonce, msg.encode(), aad)

        writer.write(
            nonce +
            CLIENT_ID +
            dst_bytes +
            struct.pack(">Q", seq) +
            struct.pack(">I", len(enc)) +
            enc
        )

        await writer.drain()
        seq += 1

asyncio.run(main())
