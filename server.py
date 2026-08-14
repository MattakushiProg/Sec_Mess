import socket, threading, json

class Server:
    def __init__(self, host="127.0.0.1", port=8080):
        self.host = host
        self.port = port
        self.clients = {}
        self.lock = threading.Lock()
    
    def start(self):
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.host, self.port))
        listener.listen()
        # таймаут нужен, чтобы accept() периодически возвращал управление интерпретатору —
        # иначе на Windows Ctrl+C не доходит, пока не придёт новое подключение
        listener.settimeout(1.0)
        print(f"Сервер слушает {self.host}:{self.port}")
        try:
            while True:
                try:
                    conn, addr = listener.accept()
                except socket.timeout:
                    continue
                threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()
        except KeyboardInterrupt:
            print("\nОстановка сервера (Ctrl+C)...")
        finally:
            listener.close()

    def _handle_client(self, conn: socket.socket):
        user_id = None
        buffer = b""
        try:
            while True:
                try:
                    chunk = conn.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                buffer += chunk
                while b"\n" in buffer:
                    line, buffer = buffer.split(b"\n", 1)
                    packet = json.loads(line.decode("utf-8"))
                    
                    if packet["type"] == "register":
                        requested_id = packet["from"]
                        with self.lock:
                            taken = requested_id in self.clients
                            if not taken:
                                self.clients[requested_id] = conn
                        if taken:
                            print(f"Отклонена регистрация: {requested_id} уже занят другим соединением")
                            self._send_error(conn, f"user_id '{requested_id}' уже занят")
                            continue
                        user_id = requested_id
                        print(f"Зарегистрирован пользователь: {user_id}")
                        continue

                    # Пакеты без регистрации или с подделанным "from" не ретранслируются
                    if user_id is None or packet.get("from") != user_id:
                        print(f"Отклонён пакет с недостоверным from={packet.get('from')!r} (соединение: {user_id!r})")
                        continue

                    self._relay(packet)
        finally:
            if user_id:
                with self.lock:
                    if self.clients.get(user_id) is conn:
                        self.clients.pop(user_id, None)
            conn.close()

    def _send_error(self, conn: socket.socket, message: str):
        line = json.dumps({"type": "error", "payload": message}) + "\n"
        try:
            conn.sendall(line.encode("utf-8"))
        except OSError:
            pass

    def _relay(self, packet: dict):
        to_id = packet.get("to")
        with self.lock:
            target = self.clients.get(to_id)
        if target:
            line = json.dumps(packet) + "\n"
            try:
                target.sendall(line.encode("utf-8"))
            except OSError:
                pass


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Сервер-ретранслятор защищённого мессенджера")
    parser.add_argument("--host", default="127.0.0.1", help="Адрес для прослушивания")
    parser.add_argument("--port", type=int, default=8080, help="Порт для прослушивания")
    args = parser.parse_args()

    Server(host=args.host, port=args.port).start()