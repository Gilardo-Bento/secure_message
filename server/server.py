import asyncio, os, struct
from crypto import *
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding

sessions = {}

# ====== Carrega RSA ======
with open("certs/server_key.pem", "rb") as f:
    rsa_private = serialization.load_pem_private_key(f.read(), password=None)

with open("certs/server_cert.pem", "rb") as f:
    server_cert = f.read()

# ====== Handler ======
async def handle_client(reader, writer):
    client_id = await reader.readexactly(16)
    pk_c = await reader.readexactly(32)

    sk_s, pk_s = generate_ecdh_keypair()
    pk_s_bytes = pk_s.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw
    )

    salt = os.urandom(16)
    transcript = pk_s_bytes + client_id + pk_c + salt

    signature = rsa_private.sign(
        transcript,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )

    writer.write(
        pk_s_bytes +
        struct.pack(">H", len(server_cert)) + server_cert +
        struct.pack(">H", len(signature)) + signature +
        salt
    )
    await writer.drain()

    Z = ecdh_shared_secret(sk_s, pk_c)
    key_c2s, key_s2c = derive_keys(Z, salt)

    sessions[client_id] = {
        "writer": writer,
        "key_c2s": key_c2s,
        "key_s2c": key_s2c,
        "seq_recv": -1,
        "seq_send": 0
    }

    print(f"[+] Cliente conectado: {client_id.hex()}")

    while True:
        try:
            nonce = await reader.readexactly(12)
            sender = await reader.readexactly(16)
            recipient = await reader.readexactly(16)
            seq_no = struct.unpack(">Q", await reader.readexactly(8))[0]
            # ciphertext = await reader.read()
            msg_len = struct.unpack(">I", await reader.readexactly(4))[0]
            ciphertext = await reader.readexactly(msg_len)

            sess = sessions[sender]
            if seq_no <= sess["seq_recv"]:
                raise Exception("Replay detectado")

            sess["seq_recv"] = seq_no
            aad = sender + recipient + struct.pack(">Q", seq_no)
            plaintext = decrypt(sess["key_c2s"], nonce, ciphertext, aad)

            if recipient in sessions:
                dst = sessions[recipient]
                new_nonce = os.urandom(12)
                new_seq = dst["seq_send"]
                dst["seq_send"] += 1

                aad2 = sender + recipient + struct.pack(">Q", new_seq)
                enc = encrypt(dst["key_s2c"], new_nonce, plaintext, aad2)

                dst["writer"].write(
                    new_nonce + sender + recipient +
                    struct.pack(">Q", new_seq) +
                    struct.pack(">I", len(enc)) + enc
                )
                await dst["writer"].drain()

        except:
            print("[-] Cliente desconectado")
            sessions.pop(client_id, None)
            writer.close()
            break

async def main():
    server = await asyncio.start_server(handle_client, "127.0.0.1", 9000)
    print("[*] Servidor escutando na porta 9000")
    async with server:
        await server.serve_forever()

asyncio.run(main())
