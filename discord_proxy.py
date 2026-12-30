#!/usr/bin/env python3
"""
Discord Sorunsuz Giris - surucusuz DPI atlatma proxy'si
(sadece Python standart kutuphanesi).

Ne yapar:
  - 127.0.0.1:8881 uzerinde yerel bir proxy acar (HTTP CONNECT ve SOCKS5).
  - Alan adlarini sifreli DNS (DNS-over-HTTPS) ile cozer.
  - TLS baglantisinin ilk paketini (ClientHello) DPI'in site adini
    okuyamayacagi bicimde gonderir. Hangi bicimin ise yaradigini acilista
    kendisi dener ve secer.

Windows'ta pencere acmaz; sag alttaki bildirim alaninda (saatin yaninda)
bir simge olarak calisir. Simgeye tiklayinca cikis menusu acilir.

Ne yapmaz:
  - Cekirdek surucusu yuklemez, yonetici izni istemez.
  - Sadece bu proxy'yi kullanan programlarin trafigine dokunur.
"""
import asyncio
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.parse
import urllib.request

LISTEN_HOST = "127.0.0.1"
LISTEN_PORT = 8881
DOH_SERVERS = [
    "https://1.1.1.1/dns-query?name={}&type=A",
    "https://8.8.8.8/resolve?name={}&type=A",
    "https://1.0.0.1/dns-query?name={}&type=A",
]
DNS_CACHE_SECONDS = 300
LOG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "proxy.log")
# Ayni klasorde simge.ico varsa bildirim alaninda o gosterilir.
ICON_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "simge.ico")

# Ilk paketi gonderme yontemleri (denenme sirasiyla):
#   tcp      : site adinin ortasindan iki TCP paketine bol
#   multi    : site adinin cevresinde bircok kucuk TCP paketine bol
#   disorder : ilk parcayi TTL=1 ile gonder (yolda kaybolur, sonra yeniden
#              iletilir); DPI parcalari ters sirada gorur
#   oob      : parcalarin arasina "acil" (out-of-band) bir bayt koy; sunucu
#              bunu yok sayar, DPI akisa katar
#   record   : iki ayri TLS kaydina bol
#   none     : dokunmadan gonder
MODES = ("tcp", "multi", "disorder", "oob", "record", "none")
MODE = "tcp"

_dns_cache = {}
_ssl_ctx = ssl.create_default_context()


def log(*parts):
    line = time.strftime("%H:%M:%S") + " " + " ".join(str(p) for p in parts)
    if sys.stdout is not None:          # pythonw ile calisirken konsol yoktur
        try:
            print(line, flush=True)
        except OSError:
            pass
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError:
        pass


# ---------------------------------------------------------------- DNS

def _doh_lookup(host):
    """Engelleyici cagri: DoH ile A kaydi cozer. Bulamazsa None doner."""
    cached = _dns_cache.get(host)
    if cached and cached[0] > time.time():
        return cached[1]
    for server in DOH_SERVERS:
        try:
            req = urllib.request.Request(
                server.format(host), headers={"accept": "application/dns-json"}
            )
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                urllib.request.HTTPSHandler(context=_ssl_ctx),
            )
            with opener.open(req, timeout=3) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            ips = [a["data"] for a in data.get("Answer", []) if a.get("type") == 1]
            if ips:
                _dns_cache[host] = (time.time() + DNS_CACHE_SECONDS, ips)
                return ips
        except Exception as exc:
            log("DoH hatasi:", server.split("/")[2], type(exc).__name__, exc)
    return None


def _is_ip(host):
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
            return True
        except OSError:
            pass
    return False


def resolve_blocking(host):
    if _is_ip(host) or host == "localhost":
        return [host]
    ips = _doh_lookup(host)
    if not ips:
        log("DoH basarisiz, sistem DNS'i kullaniliyor:", host)
        ips = [socket.gethostbyname(host)]
    return ips


# ------------------------------------------------------- ClientHello

def find_sni(record):
    """
    TLS ClientHello kaydinda site adini (SNI) bulur.
    (kayit icindeki baslangic konumu, uzunluk, ad) dondurur; yoksa None.
    """
    try:
        if record[0] != 0x16 or record[5] != 0x01:
            return None
        p = 5 + 4 + 2 + 32                 # kayit basligi, el sikisma basligi, surum, rastgele
        p += 1 + record[p]                 # oturum kimligi
        p += 2 + int.from_bytes(record[p:p + 2], "big")   # sifre takimlari
        p += 1 + record[p]                 # sikistirma
        end = p + 2 + int.from_bytes(record[p:p + 2], "big")
        p += 2
        while p + 4 <= min(end, len(record)):
            ext_type = int.from_bytes(record[p:p + 2], "big")
            ext_len = int.from_bytes(record[p + 2:p + 4], "big")
            if ext_type == 0:
                name_len = int.from_bytes(record[p + 7:p + 9], "big")
                start = p + 9
                name = record[start:start + name_len].decode("ascii")
                return start, name_len, name
            p += 4 + ext_len
    except (IndexError, UnicodeDecodeError):
        pass
    return None


def send_first_record(sock, record, mode):
    """Ilk TLS kaydini secilen yontemle gonderir. Bolunduyse True doner."""
    sni = find_sni(record)
    if sni is None or mode == "none":
        sock.sendall(record)
        return False
    start, length, _ = sni
    mid = start + max(1, length // 2)

    if mode == "tcp":
        cuts = [mid]
    elif mode == "multi":
        cuts = sorted({1, start - 2, start + 1, mid, start + length - 1})
    else:
        cuts = [mid]
    pieces, prev = [], 0
    for c in cuts + [len(record)]:
        if prev < c <= len(record):
            pieces.append(record[prev:c])
            prev = c

    if mode == "record":
        body, cut = record[5:], mid - 5
        for chunk in (body[:cut], body[cut:]):
            sock.sendall(b"\x16" + record[1:3] + len(chunk).to_bytes(2, "big") + chunk)
            time.sleep(0.05)
    elif mode == "disorder":
        normal_ttl = sock.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        sock.sendall(pieces[0])
        time.sleep(0.05)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, normal_ttl)
        sock.sendall(pieces[1])
    elif mode == "oob":
        sock.sendall(pieces[0])
        sock.send(b"!", socket.MSG_OOB)
        time.sleep(0.05)
        sock.sendall(pieces[1])
    else:
        for piece in pieces:
            sock.sendall(piece)
            time.sleep(0.05)
    return True


def open_upstream(host, port, first, mode):
    """Engelleyici: sunucuya baglanir, ilk veriyi gonderir, soketi dondurur."""
    last_error = None
    for ip in resolve_blocking(host)[:4]:
        try:
            sock = socket.create_connection((ip, port), timeout=8)
        except OSError as exc:
            last_error = exc
            continue
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            split = send_first_record(sock, first, mode) if first else False
            sock.setblocking(False)
            return sock, ip, split
        except OSError:
            sock.close()
            raise
    raise last_error or OSError("baglanilamadi")


# -------------------------------------------------------------- proxy

async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def read_first_tls_record(reader):
    """Istemcinin ilk TLS kaydini tam okur; TLS degilse geleni dondurur."""
    head = await asyncio.wait_for(reader.read(5), timeout=10)
    while head and head[0] == 0x16 and len(head) < 5:
        more = await asyncio.wait_for(reader.read(5 - len(head)), timeout=10)
        if not more:
            break
        head += more
    if len(head) < 5 or head[0] != 0x16:
        return head
    length = int.from_bytes(head[3:5], "big")
    body = b""
    while len(body) < length:
        more = await asyncio.wait_for(reader.read(length - len(body)), timeout=10)
        if not more:
            break
        body += more
    return head + body


async def read_socks_request(client_r):
    """SOCKS5 baglanti istegini okur (ilk 0x05 bayti okunmus halde)."""
    cmd, _, atyp = await client_r.readexactly(3)
    if atyp == 1:
        host = socket.inet_ntoa(await client_r.readexactly(4))
    elif atyp == 3:
        size = (await client_r.readexactly(1))[0]
        host = (await client_r.readexactly(size)).decode("ascii")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await client_r.readexactly(16))
    else:
        raise ValueError("bilinmeyen SOCKS adres turu")
    port = int.from_bytes(await client_r.readexactly(2), "big")
    if cmd != 1:
        raise ValueError("desteklenmeyen SOCKS komutu")
    return host, port


async def handle(client_r, client_w):
    upstream_w = None
    host = "?"
    try:
        loop = asyncio.get_running_loop()
        kind = "HTTP"
        first_byte = await asyncio.wait_for(client_r.readexactly(1), timeout=15)
        request_line = None
        if first_byte == b"\x05":
            count = (await client_r.readexactly(1))[0]
            await client_r.readexactly(count)
            client_w.write(b"\x05\x00")
            await client_w.drain()
            nxt = await asyncio.wait_for(client_r.readexactly(1), timeout=15)
            if nxt == b"\x05":
                kind = "SOCKS5"
                host, port = await read_socks_request(client_r)
                client_w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
                await client_w.drain()
            else:
                request_line = nxt + await asyncio.wait_for(client_r.readline(), timeout=15)
        else:
            request_line = first_byte + await asyncio.wait_for(client_r.readline(), timeout=15)

        plain_http = None
        if request_line is not None:
            headers = []
            while True:
                line = await asyncio.wait_for(client_r.readline(), timeout=15)
                if line in (b"\r\n", b"\n", b""):
                    break
                headers.append(line)
            parts = request_line.decode("latin-1").split()
            if len(parts) < 3:
                return
            if parts[0].upper() == "CONNECT":
                host, _, port = parts[1].rpartition(":")
                host, port = host.strip("[]"), int(port)
                client_w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
                await client_w.drain()
            else:
                url = urllib.parse.urlsplit(parts[1])
                if url.scheme != "http" or not url.hostname:
                    client_w.write(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                    await client_w.drain()
                    return
                host, port = url.hostname, url.port or 80
                path = (url.path or "/") + ("?" + url.query if url.query else "")
                kept = [h for h in headers if not h.lower().startswith(b"proxy-")]
                plain_http = (
                    f"{parts[0]} {path} {parts[2]}\r\n".encode("latin-1")
                    + b"".join(kept) + b"\r\n"
                )

        if plain_http is not None:
            first, mode = plain_http, "none"
        else:
            first, mode = await read_first_tls_record(client_r), MODE
            sni = find_sni(first) if first else None
            if sni and _is_ip(host):
                host = sni[2]          # istemci adi kendi cozmus; gercek adi kullan

        sock, ip, split = await loop.run_in_executor(
            None, open_upstream, host, port, first, mode
        )
        log(f"{kind} {host}:{port} -> {ip}",
            f"ilk paket {len(first)} bayt,", f"bolundu ({mode})" if split else "bolunmedi")
        upstream_r, upstream_w = await asyncio.open_connection(sock=sock)
        await asyncio.gather(pipe(client_r, upstream_w), pipe(upstream_r, client_w))
    except Exception as exc:
        log("hata:", host, type(exc).__name__, exc)
    finally:
        for w in (client_w, upstream_w):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


# ------------------------------------------------- acilis denemeleri

def _probe(host, mode):
    """Proxy'siz, dogrudan: verilen yontemle TLS el sikismasi tamamlaniyor mu?"""
    sock = None
    try:
        ip = resolve_blocking(host)[0]
        sock = socket.create_connection((ip, 443), timeout=6)
        sock.settimeout(7)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        tls = _ssl_ctx.wrap_bio(incoming, outgoing, server_hostname=host)
        first = True
        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                data = outgoing.read()
                if data and first:
                    first = False
                    send_first_record(sock, data, mode)
                elif data:
                    sock.sendall(data)
                chunk = sock.recv(16384)
                if not chunk:
                    return False, "sunucu baglantiyi kapatti"
                incoming.write(chunk)
        issuer = dict(x[0] for x in tls.getpeercert().get("issuer", ()))
        return True, f"{tls.version()}, sertifika: {issuer.get('organizationName', '?')}"
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"
    finally:
        if sock is not None:
            sock.close()


async def choose_mode():
    """Her yontemi dener, Discord icin calisan ilkini secer."""
    global MODE
    loop = asyncio.get_running_loop()
    hosts = ("example.com", "discord.com", "updates.discord.com")
    jobs = [(h, m) for h in hosts for m in MODES]
    results = await asyncio.gather(
        *[loop.run_in_executor(None, _probe, h, m) for h, m in jobs]
    )
    ok = {}
    for (h, m), (success, detail) in zip(jobs, results):
        ok[(h, m)] = success
        log("DENEME", h, m, "->", "BASARILI" if success else "BASARISIZ", detail)
    for m in MODES:
        if ok[("discord.com", m)] and ok[("updates.discord.com", m)]:
            MODE = m
            log("SECILEN YONTEM:", m)
            return
    log("SONUC: hicbir yontem Discord'a ulasamadi.")


async def main(port):
    server = await asyncio.start_server(handle, LISTEN_HOST, port)
    log(f"Proxy calisiyor: {LISTEN_HOST}:{port}")
    log("Python", sys.version.split()[0], sys.platform)
    async with server:
        asyncio.ensure_future(choose_mode())
        await server.serve_forever()


# ------------------------------------------- bildirim alani simgesi

APP_NAME = "Discord Sorunsuz Giris"
_tray_refs = []          # geri cagirma islevleri cop toplayiciya gitmesin


def run_tray():
    """
    Windows bildirim alaninda (sag alt) bir simge gosterir ve menu olaylarini
    isler. "Cikis" secilene kadar donmez. Yalnizca ana is parcaciginda cagrilir.
    """
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    LRESULT = ctypes.c_ssize_t
    WNDPROC = ctypes.WINFUNCTYPE(
        LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
    )

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HANDLE),
            ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HANDLE),
            ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT), ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HANDLE),
            ("szTip", wintypes.WCHAR * 128), ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD), ("szInfo", wintypes.WCHAR * 256),
            ("uVersion", wintypes.UINT), ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD), ("guidItem", ctypes.c_byte * 16),
            ("hBalloonIcon", wintypes.HANDLE),
        ]

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.RegisterClassW.restype = wintypes.ATOM
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, wintypes.HANDLE, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
    user32.LoadIconW.restype = wintypes.HANDLE
    user32.LoadImageW.argtypes = [
        wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT,
        ctypes.c_int, ctypes.c_int, wintypes.UINT,
    ]
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int
    user32.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = ctypes.c_int
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = LRESULT
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.CreatePopupMenu.restype = wintypes.HANDLE
    user32.AppendMenuW.argtypes = [wintypes.HANDLE, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.DestroyMenu.argtypes = [wintypes.HANDLE]
    user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.TrackPopupMenu.argtypes = [
        wintypes.HANDLE, wintypes.UINT, ctypes.c_int, ctypes.c_int,
        ctypes.c_int, wintypes.HWND, ctypes.c_void_p,
    ]
    user32.TrackPopupMenu.restype = ctypes.c_int
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE

    WM_DESTROY, WM_NULL = 0x0002, 0x0000
    WM_LBUTTONUP, WM_RBUTTONUP = 0x0202, 0x0205
    WM_TRAY = 0x8000 + 1
    NIM_ADD, NIM_DELETE = 0, 2
    NIF_MESSAGE, NIF_ICON, NIF_TIP = 1, 2, 4
    MF_STRING, MF_GRAYED, MF_SEPARATOR = 0x0, 0x1, 0x800
    TPM_RIGHTBUTTON, TPM_NONOTIFY, TPM_RETURNCMD = 0x2, 0x80, 0x100
    IDI_APPLICATION, IDI_SHIELD = 32512, 32518
    IMAGE_ICON, LR_LOADFROMFILE = 1, 0x10
    SM_CXSMICON, SM_CYSMICON = 49, 50
    CMD_LOG, CMD_QUIT = 1, 2

    nid = NOTIFYICONDATAW()

    def show_menu(hwnd):
        menu = user32.CreatePopupMenu()
        user32.AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, f"{APP_NAME} (yontem: {MODE})")
        user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(menu, MF_STRING, CMD_LOG, "Kayit dosyasini ac")
        user32.AppendMenuW(menu, MF_STRING, CMD_QUIT, "Cikis")
        point = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(point))
        user32.SetForegroundWindow(hwnd)
        choice = user32.TrackPopupMenu(
            menu, TPM_RIGHTBUTTON | TPM_NONOTIFY | TPM_RETURNCMD,
            point.x, point.y, 0, hwnd, None,
        )
        user32.PostMessageW(hwnd, WM_NULL, 0, 0)
        user32.DestroyMenu(menu)
        if choice == CMD_LOG:
            try:
                os.startfile(LOG_FILE)
            except OSError as exc:
                log("kayit dosyasi acilamadi:", exc)
        elif choice == CMD_QUIT:
            shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
            user32.PostQuitMessage(0)

    def wndproc(hwnd, msg, wparam, lparam):
        if msg == WM_TRAY and (lparam & 0xFFFF) in (WM_LBUTTONUP, WM_RBUTTONUP):
            show_menu(hwnd)
            return 0
        if msg == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    callback = WNDPROC(wndproc)
    _tray_refs.append(callback)
    instance = kernel32.GetModuleHandleW(None)
    window_class = WNDCLASSW()
    window_class.lpfnWndProc = callback
    window_class.hInstance = instance
    window_class.lpszClassName = "DiscordSorunsuzGirisTray"
    if not user32.RegisterClassW(ctypes.byref(window_class)):
        raise ctypes.WinError(ctypes.get_last_error())
    hwnd = user32.CreateWindowExW(
        0, window_class.lpszClassName, APP_NAME, 0, 0, 0, 0, 0, None, None, instance, None
    )
    if not hwnd:
        raise ctypes.WinError(ctypes.get_last_error())

    nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
    nid.hWnd = hwnd
    nid.uID = 1
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
    nid.uCallbackMessage = WM_TRAY
    icon = None
    if os.path.exists(ICON_FILE):
        icon = user32.LoadImageW(
            None, ICON_FILE, IMAGE_ICON,
            user32.GetSystemMetrics(SM_CXSMICON), user32.GetSystemMetrics(SM_CYSMICON),
            LR_LOADFROMFILE,
        )
        if not icon:
            log("simge.ico yuklenemedi, varsayilan simge kullaniliyor.")
    nid.hIcon = (
        icon
        or user32.LoadIconW(None, IDI_SHIELD)
        or user32.LoadIconW(None, IDI_APPLICATION)
    )
    nid.szTip = APP_NAME
    if not shell32.Shell_NotifyIconW(NIM_ADD, ctypes.byref(nid)):
        raise OSError("bildirim alani simgesi eklenemedi")
    log("Bildirim alani simgesi eklendi.")

    msg = wintypes.MSG()
    while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
        user32.TranslateMessage(ctypes.byref(msg))
        user32.DispatchMessageW(ctypes.byref(msg))


def start():
    numbers = [a for a in sys.argv[1:] if a.isdigit()]
    port = int(numbers[0]) if numbers else LISTEN_PORT
    use_tray = sys.platform == "win32" and "--konsol" not in sys.argv
    if not use_tray:
        asyncio.run(main(port))
        return

    def serve():
        try:
            asyncio.run(main(port))
        except Exception as exc:
            log("proxy durdu:", type(exc).__name__, exc)
            os._exit(1)

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    try:
        run_tray()
    except Exception as exc:
        # Simge gosterilemese de proxy calismaya devam etsin.
        log("simge gosterilemedi, simgesiz devam ediliyor:", type(exc).__name__, exc)
        worker.join()
    log("Cikis.")
    os._exit(0)


if __name__ == "__main__":
    try:
        start()
    except KeyboardInterrupt:
        pass
