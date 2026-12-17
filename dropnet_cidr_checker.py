#!/usr/bin/env python3
# DROPNET SCANNER 4.1
# Diagnóstico HTTP e handshake WebSocket em redes IPv4 privadas/locais
# administradas pelo operador. Não transmite payloads de túnel.

import concurrent.futures
import hashlib
import base64
import ipaddress
import json
import os
import secrets
import socket
import ssl
import time
from datetime import datetime

VERSION = "4.1"
TIMEOUT = 5
MAX_WORKERS = 24
MAX_ADDRESSES = 4096

C = "\033[96m"
G = "\033[92m"
Y = "\033[93m"
R = "\033[91m"
M = "\033[95m"
X = "\033[0m"


def ask(label, default=None, required=False):
    while True:
        suffix = f" [{default}]" if default is not None else ""
        value = input(f"{Y}{label}{suffix}: {X}").strip()
        if not value and default is not None:
            return default
        if value or not required:
            return value
        print(R + "Campo obrigatório." + X)


def normalize_host(value):
    value = value.strip()
    if "://" in value:
        value = value.split("://", 1)[1]
    value = value.split("/", 1)[0]
    if value.startswith("[") and "]" in value:
        value = value[1:value.index("]")]
    elif value.count(":") == 1:
        value = value.rsplit(":", 1)[0]
    return value.strip()


def valid_host(value):
    if not value or len(value) > 253:
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        pass
    labels = value.rstrip(".").split(".")
    return all(
        label and len(label) <= 63
        and label[0].isalnum() and label[-1].isalnum()
        and all(ch.isalnum() or ch == "-" for ch in label)
        for label in labels
    )


def parse_network(value):
    try:
        net = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError(f"CIDR inválido: {exc}")
    if net.version != 4:
        raise ValueError("Somente IPv4 é aceito.")
    if not (net.is_private or net.is_loopback or net.is_link_local):
        raise ValueError(
            "Por segurança, esta versão aceita somente CIDRs privados, "
            "loopback ou link-local sob sua administração."
        )
    if net.num_addresses > MAX_ADDRESSES:
        raise ValueError(f"Limite: {MAX_ADDRESSES} endereços por execução.")
    return net


def open_connection(ip, port, sni):
    raw = socket.create_connection((str(ip), port), timeout=TIMEOUT)
    raw.settimeout(TIMEOUT)
    if port == 443:
        context = ssl.create_default_context()
        try:
            tls = context.wrap_socket(raw, server_hostname=sni)
        except Exception:
            raw.close()
            raise
        return tls, tls.version()
    return raw, None


def read_headers(sock, limit=16384):
    data = bytearray()
    while len(data) < limit:
        chunk = sock.recv(min(2048, limit - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        if b"\r\n\r\n" in data:
            break
    return bytes(data)


def parse_status(response):
    first = response.split(b"\r\n", 1)[0].decode(
        "iso-8859-1", errors="replace"
    )
    parts = first.split(" ", 2)
    if len(parts) >= 2 and parts[0].startswith("HTTP/"):
        try:
            return int(parts[1]), (parts[2] if len(parts) > 2 else "")
        except ValueError:
            pass
    return None, first


def http_check(ip, port, host, sni, path):
    result = {
        "ip": str(ip), "port": port, "type": "HTTP",
        "status": None, "reason": "", "tls": None,
        "latency_ms": None, "error": None
    }
    started = time.monotonic()
    conn = None
    try:
        conn, tls_version = open_connection(ip, port, sni)
        result["tls"] = tls_version
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "User-Agent: DROPNET-Scanner/4.1\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        )
        conn.sendall(request.encode("ascii"))
        response = read_headers(conn)
        result["status"], result["reason"] = parse_status(response)
        if result["status"] is None:
            result["error"] = "Resposta HTTP inválida ou ausente"
    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"certificado TLS não validado: {exc}"
    except socket.timeout:
        result["error"] = "timeout"
    except (OSError, ssl.SSLError, UnicodeError) as exc:
        result["error"] = str(exc)
    finally:
        if conn:
            try:
                conn.close()
            except OSError:
                pass
    result["latency_ms"] = round((time.monotonic() - started) * 1000, 1)
    return result


def websocket_check(ip, port, host, sni, path):
    """Executa somente o handshake padrão WebSocket (RFC 6455)."""
    result = {
        "ip": str(ip), "port": port, "type": "WEBSOCKET",
        "status": None, "reason": "", "tls": None,
        "valid_upgrade": False, "latency_ms": None, "error": None
    }
    started = time.monotonic()
    conn = None
    key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    expected_accept = base64.b64encode(
        hashlib.sha1(
            (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")
        ).digest()
    ).decode("ascii")

    try:
        conn, tls_version = open_connection(ip, port, sni)
        result["tls"] = tls_version
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n"
            "Origin: https://" + host + "\r\n"
            "User-Agent: DROPNET-Scanner/4.1\r\n\r\n"
        )
        conn.sendall(request.encode("ascii"))
        response = read_headers(conn)
        result["status"], result["reason"] = parse_status(response)

        if result["status"] == 101:
            headers = {}
            try:
                header_block = response.split(b"\r\n\r\n", 1)[0]
                for line in header_block.split(b"\r\n")[1:]:
                    if b":" in line:
                        name, value = line.split(b":", 1)
                        headers[name.decode("ascii", "ignore").strip().lower()] = (
                            value.decode("iso-8859-1").strip()
                        )
            except Exception:
                headers = {}

            upgrade_ok = headers.get("upgrade", "").lower() == "websocket"
            connection_ok = "upgrade" in headers.get("connection", "").lower()
            accept_ok = headers.get("sec-websocket-accept") == expected_accept
            result["valid_upgrade"] = upgrade_ok and connection_ok and accept_ok
            if not result["valid_upgrade"]:
                result["error"] = "101 recebido, mas handshake não passou na validação RFC 6455"
        elif result["status"] is None:
            result["error"] = "Resposta HTTP inválida ou ausente"
    except ssl.SSLCertVerificationError as exc:
        result["error"] = f"certificado TLS não validado: {exc}"
    except socket.timeout:
        result["error"] = "timeout"
    except (OSError, ssl.SSLError, UnicodeError) as exc:
        result["error"] = str(exc)
    finally:
        if conn:
            try:
                conn.close()
            except OSError:
                pass
    result["latency_ms"] = round((time.monotonic() - started) * 1000, 1)
    return result


def display_result(item):
    status = item["status"]
    if item["type"] == "WEBSOCKET" and status == 101 and item["valid_upgrade"]:
        label = G + "101 WEBSOCKET OK" + X
    elif item["type"] == "WEBSOCKET" and status == 101:
        label = Y + "101 recebido; handshake inválido" + X
    elif status == 200:
        label = G + "200 OK" + X
    elif status == 403:
        label = Y + "403 PROIBIDO" + X
    elif status is not None:
        label = Y + f"HTTP {status} {item['reason']}" + X
    else:
        label = R + (item["error"] or "sem resposta") + X
    print(
        f"[{item['ip']}:{item['port']}] "
        f"{item['type']} -> {label} "
        f"({item['latency_ms']} ms)"
    )


def save_report(results, network, host, sni, http_path, ws_path):
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_name = f"dropnet_scan_{stamp}.json"
    txt_name = f"dropnet_scan_{stamp}.txt"
    report = {
        "scanner": f"DROPNET SCANNER {VERSION}",
        "date": datetime.now().astimezone().isoformat(),
        "network": str(network),
        "host": host,
        "sni": sni,
        "http_path": http_path,
        "websocket_path": ws_path,
        "payload_transmitted": False,
        "results": results
    }
    with open(json_name, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    with open(txt_name, "w", encoding="utf-8") as f:
        f.write(f"DROPNET SCANNER {VERSION}\n")
        f.write(f"Data: {report['date']}\nRede: {network}\n")
        f.write(f"Host: {host}\nSNI: {sni}\n")
        f.write("Payload transmitida: NÃO\n\n")
        for r in results:
            f.write(
                f"{r['ip']}:{r['port']} | {r['type']} | "
                f"HTTP {r['status']} {r['reason']} | "
                f"TLS={r['tls']} | valid_upgrade={r.get('valid_upgrade', '-')}"
                f" | erro={r['error']}\n"
            )
    return txt_name, json_name


def main():
    os.system("cls" if os.name == "nt" else "clear")
    print(C + f"""
╔════════════════════════════════════════════════════╗
║                DROPNET SCANNER {VERSION}                 ║
║       HTTP • TLS • WEBSOCKET DIAGNOSTIC             ║
╚════════════════════════════════════════════════════╝
""" + X)
    print(Y + "Use somente redes e serviços sob sua administração.")
    print("CIDR limitado a IPv4 privado, loopback ou link-local.")
    print("A payload é apenas anotada; não é enviada.")
    print("HTTP e WebSocket são testes separados, cada um com sua resposta." + X)

    try:
        network = parse_network(ask("CIDR (ex.: 192.168.1.0/24)", required=True))
    except ValueError as exc:
        print(R + str(exc) + X)
        return

    host = normalize_host(ask("Host HTTP", required=True))
    if not valid_host(host):
        print(R + "Host inválido." + X)
        return
    sni = normalize_host(ask("SNI (Enter usa o Host)", default=host))
    if not valid_host(sni):
        print(R + "SNI inválido." + X)
        return

    http_path = ask("Caminho HTTP", default="/")
    ws_path = ask("Caminho WebSocket", default="/")
    for p in (http_path, ws_path):
        if not p.startswith("/") or any(ch in p for ch in "\r\n "):
            print(R + "Caminho inválido. Use / ou /health." + X)
            return

    payload_note = ask("Payload (referência opcional; não será transmitida)")
    targets = list(network.hosts())
    jobs_count = len(targets) * 2 * 2

    print("\n" + C + "──────── RESUMO ────────" + X)
    print(f"Rede: {network} ({len(targets)} hosts)")
    print(f"Host: {host} | SNI: {sni}")
    print("Portas: 80 e 443")
    print(f"HTTP path: {http_path} | WebSocket path: {ws_path}")
    print(f"Payload anotada: {'sim' if payload_note else 'não'}; transmissão: não")
    print(f"Testes previstos: {jobs_count}")
    if ask("Digite INICIAR para executar").upper() != "INICIAR":
        print("Cancelado.")
        return

    tasks = []
    results = []
    start = time.monotonic()
    print("\n" + C + "Executando HTTP e handshake WebSocket..." + X)

    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        for ip in targets:
            for port in (80, 443):
                tasks.append(pool.submit(http_check, ip, port, host, sni, http_path))
                tasks.append(pool.submit(websocket_check, ip, port, host, sni, ws_path))

        for index, future in enumerate(concurrent.futures.as_completed(tasks), 1):
            item = future.result()
            results.append(item)
            print(f"[{index}/{len(tasks)}] ", end="")
            display_result(item)

    results.sort(key=lambda r: (
        ipaddress.ip_address(r["ip"]), r["port"], r["type"]
    ))
    txt_name, json_name = save_report(
        results, network, host, sni, http_path, ws_path
    )

    http_200 = sum(r["type"] == "HTTP" and r["status"] == 200 for r in results)
    http_403 = sum(r["status"] == 403 for r in results)
    ws_101 = sum(
        r["type"] == "WEBSOCKET" and r["status"] == 101 and r["valid_upgrade"]
        for r in results
    )
    print("\n" + G + "VARREDURA CONCLUÍDA" + X)
    print(f"HTTP 200: {http_200}")
    print(f"HTTP 403: {http_403}")
    print(f"WebSocket 101 válido: {ws_101}")
    print(f"Tempo total: {time.monotonic() - start:.1f}s")
    print(f"Relatório TXT: {txt_name}")
    print(f"Relatório JSON: {json_name}")
    print(Y + "Nota: 101 e 200 são respostas de testes separados;")
    print("um 101 válido confirma o upgrade WebSocket, não um túnel SSH." + X)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrompido pelo operador.")
