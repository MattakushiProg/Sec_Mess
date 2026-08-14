import socket
import threading
import json
import base64

import crypto_utils


class User:
    def __init__(self, user_id, server_host,  server_port):
        self.user_id = user_id
        self.server_host = server_host
        self. server_port = server_port
        self.sock = None
        self.peer_id = None
        
        self.peer_public_key = None
        self.peer_verified = False  # fingerprint партнёра подтверждён вручную
        self.session_key = None  # симметричный ключ после обмена

        self._recv_thread = None
        self._running = False
        
        self.rsa_private_key, self.rsa_public_key = crypto_utils.generate_rsa_keypair()
        
    def connect(self):
        self.sock = socket.create_connection((self.server_host, self.server_port))
        self._send_raw({"type": "register", "from": self.user_id, "to": "", "payload": ""})
        self._running = True
        self._recv_thread = threading.Thread(target=self._listen_loop, daemon=True)
        self._recv_thread.start()
    
    def disconnect(self):
        self._running = False
        if self.sock:
            self.sock.close()
            
    def _send_raw(self, packet: dict):
        line = json.dumps(packet) + "\n"
        self.sock.sendall(line.encode("utf-8"))
        
    def _listen_loop(self):
        buffer = b""
        while self._running:
            try:
                chunk = self.sock.recv(4096)
            except OSError:
                break
            if not chunk:
                break
            buffer += chunk
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                packet = json.loads(line.decode("utf-8"))
                self._handle_packet(packet)
    
    def _handle_packet(self, packet: dict):
        ptype = packet["type"]
        if ptype == "pubkey":
            self._on_receive_pubkey(packet)
        elif ptype == "session_key":
            self._on_receive_session_key(packet)
        elif ptype == "message":
            self._on_receive_message(packet)
        elif ptype == "error":
            print(f"[!] Сервер отклонил пакет: {packet.get('payload')}")

    def send_public_key(self, to_id: str):
        pub_bytes = crypto_utils.serialize_public_key(self.rsa_public_key)
        self._send_raw({
            "type": "pubkey",
            "from": self.user_id,
            "to": to_id,
            "payload": base64.b64encode(pub_bytes).decode()
        })
        
    def send_session_key(self, to_id: str):
        if not self.peer_verified:
            raise RuntimeError(
                "Fingerprint партнёра не подтверждён — вызовите verify_peer_fingerprint() "
                "после ручной сверки, прежде чем отправлять session_key"
            )
        self.session_key = crypto_utils.generate_session_key()
        encrypted = crypto_utils.rsa_encrypt(self.peer_public_key, self.session_key)
        self._send_raw({
            "type": "session_key",
            "from": self.user_id,
            "to": to_id,
            "payload": base64.b64encode(encrypted).decode()
        })

    def _on_receive_pubkey(self, packet: dict):
        pub_bytes = base64.b64decode(packet["payload"])
        self.peer_public_key = crypto_utils.deserialize_public_key(pub_bytes)
        self.peer_id = packet["from"]
        # новый ключ партнёра — предыдущее подтверждение и сессионный ключ больше не действительны
        self.peer_verified = False
        self.session_key = None
        print(f"[!] Получен публичный ключ от {self.peer_id}. Fingerprint: {crypto_utils.fingerprint(self.peer_public_key)}")
        print("[!] Канал заблокирован до вызова verify_peer_fingerprint() после ручной сверки.")

    def verify_peer_fingerprint(self):
        """Вызывается пользователем после сверки fingerprint партнёра по независимому каналу."""
        if not self.peer_public_key:
            raise RuntimeError("Публичный ключ партнёра ещё не получен")
        self.peer_verified = True
        print(f"[!] Fingerprint {self.peer_id} подтверждён, канал разрешён.")

    def _on_receive_session_key(self, packet: dict):
        if not self.peer_verified:
            print(f"[!] Получен session_key от {packet.get('from')!r}, но fingerprint не подтверждён — пакет проигнорирован.")
            return
        encrypted = base64.b64decode(packet["payload"])
        self.session_key = crypto_utils.rsa_decrypt(self.rsa_private_key, encrypted)
        print("[!] Сессионный ключ установлен, канал готов.")

    def send_message(self, text: str):
        if not self.peer_verified:
            raise RuntimeError("Канал не установлен: fingerprint партнёра не подтверждён")
        if not self.session_key or not self.peer_id:
            raise RuntimeError("Канал не установлен: нет session_key или peer_id")
        nonce, ciphertext = crypto_utils.aead_encrypt(self.session_key, text.encode("utf-8"))
        payload = base64.b64encode(nonce + ciphertext).decode()
        self._send_raw({
            "type": "message",
            "from": self.user_id,
            "to": self.peer_id,
            "payload": payload
        })
    
    def _on_receive_message(self, packet: dict):
        raw = base64.b64decode(packet["payload"])
        nonce, ciphertext = raw[:12], raw[12:]
        plaintext = crypto_utils.aead_decrypt(self.session_key, nonce, ciphertext)
        print(f"[{packet['from']}]: {plaintext.decode('utf-8')}")

    def fingerprint(self, pub_key) -> str:
        return crypto_utils.fingerprint(pub_key)


def _print_help():
    print(
        "Команды:\n"
        "  pubkey <peer_id>  - отправить свой публичный ключ пользователю peer_id\n"
        "  verify            - подтвердить fingerprint партнёра (ТОЛЬКО после ручной сверки!)\n"
        "  session           - сгенерировать и отправить сессионный ключ партнёру\n"
        "  send <текст>      - отправить зашифрованное сообщение партнёру\n"
        "  help              - показать эту справку\n"
        "  quit / exit       - выйти"
    )


def _run_cli():
    import argparse

    parser = argparse.ArgumentParser(description="Клиент защищённого мессенджера")
    parser.add_argument("user_id", help="Ваш идентификатор пользователя")
    parser.add_argument("--host", default="127.0.0.1", help="Адрес сервера-ретранслятора")
    parser.add_argument("--port", type=int, default=8080, help="Порт сервера-ретранслятора")
    args = parser.parse_args()

    user = User(args.user_id, args.host, args.port)
    user.connect()
    print(f"[*] Подключен как '{args.user_id}' к {args.host}:{args.port}")
    _print_help()

    try:
        while True:
            try:
                line = input("> ").strip()
            except EOFError:
                break
            if not line:
                continue
            parts = line.split(maxsplit=1)
            cmd = parts[0].lower()
            arg = parts[1] if len(parts) > 1 else ""

            if cmd in ("quit", "exit"):
                break
            elif cmd == "help":
                _print_help()
            elif cmd == "pubkey":
                if not arg:
                    print("Использование: pubkey <peer_id>")
                    continue
                user.send_public_key(arg)
                print(f"[*] Публичный ключ отправлен {arg}")
            elif cmd == "verify":
                try:
                    user.verify_peer_fingerprint()
                except RuntimeError as e:
                    print(f"[!] {e}")
            elif cmd == "session":
                if not user.peer_id:
                    print("[!] Сначала обменяйтесь публичными ключами (pubkey)")
                    continue
                try:
                    user.send_session_key(user.peer_id)
                    print(f"[*] Сессионный ключ отправлен {user.peer_id}")
                except RuntimeError as e:
                    print(f"[!] {e}")
            elif cmd == "send":
                if not arg:
                    print("Использование: send <текст>")
                    continue
                try:
                    user.send_message(arg)
                except RuntimeError as e:
                    print(f"[!] {e}")
            else:
                print(f"Неизвестная команда: {cmd!r}. Введите 'help'.")
    finally:
        user.disconnect()
        print("[*] Отключено.")


if __name__ == "__main__":
    _run_cli()