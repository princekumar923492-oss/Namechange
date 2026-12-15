from flask import Flask, request, jsonify
import requests
import time
import base64
import json
import re
import urllib3
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import data_pb2
    import my_pb2
    import output_pb2
except ImportError:
    import sys
    sys.exit(1)

app = Flask(__name__)
app.json.sort_keys = False

SECRET_KEY = b"Yg&tc%DEuh6%Zc^8"
SECRET_IV = b"6oyZDr22E3ychjM%"

MAJOR_LOGIN_HOSTS = [
    "https://loginbp.ppmainecoonghj.com/MajorLogin",
    "https://loginbp.ggblueshark.com/MajorLogin",
]
NICKNAME_HOSTS = [
    "https://loginbp.ppmainecoonghj.com/MajorModifyNickname",
    "https://loginbp.ggblueshark.com/MajorModifyNickname",
]

GAME_VERSION = "OB55"
CLIENT_VERSION = "1.134.21"
UNITY_VERSION = "2018.4.12f1"
USER_AGENT = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
DEVELOPERS = "@SNxRAJPUTxOP"
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"


def generate_error_payload(reason, http_status, extra_data=None):
    payload = {
        "metadata": {
            "author": DEVELOPERS,
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        },
        "response_status": "ERROR",
        "error_message": reason,
    }
    if extra_data is not None:
        payload["diagnostic_details"] = extra_data
    return jsonify(payload), http_status


def encrypt_message(plaintext: bytes) -> bytes:
    cipher = AES.new(SECRET_KEY, AES.MODE_CBC, SECRET_IV)
    return cipher.encrypt(pad(plaintext, AES.block_size))


def encode_varint(value: int) -> bytes:
    out = bytearray()
    while True:
        bits = value & 0x7F
        value >>= 7
        out.append(bits | (0x80 if value else 0))
        if not value:
            break
    return bytes(out)


def pb_string(field_num: int, value: str) -> bytes:
    data = value.encode("utf-8")
    return encode_varint((field_num << 3) | 2) + encode_varint(len(data)) + data


def build_minimal_login_proto(open_id: str, access_token: str, platform: str = "4") -> bytes:
    return (
        pb_string(22, open_id)
        + pb_string(23, platform)
        + pb_string(29, access_token)
        + pb_string(99, platform)
    )


def decode_ff_name(b64_str):
    try:
        key = b"1e5898ccb8dfdd921f9bdea848768b64a201"
        b64_str = b64_str.strip()
        b64_str += "=" * ((4 - len(b64_str) % 4) % 4)
        encrypted_bytes = base64.b64decode(b64_str)
        decrypted_bytes = bytearray()
        for i, byte in enumerate(encrypted_bytes):
            decrypted_bytes.append(byte ^ key[i % len(key)])
        return decrypted_bytes.decode("utf-8", errors="ignore")
    except Exception as e:
        return f"Error decoding: {str(e)}"


def extract_jwt_info(jwt_token):
    try:
        payload_b64 = jwt_token.split(".")[1]
        payload_b64 += "=" * ((4 - len(payload_b64) % 4) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
        account_id = decoded.get("account_id")
        enc_nickname = decoded.get("nickname")
        old_name = decode_ff_name(enc_nickname) if enc_nickname else "Unknown"
        region = decoded.get("lock_region", "Unknown")
        release_version = decoded.get("release_version", "Unknown")
        return account_id, old_name, region, release_version
    except Exception:
        return None, "Unknown", "Unknown", "Unknown"


def extract_jwt_from_bytes(data: bytes):
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        text = ""
    m = re.search(
        r"eyJ[A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-+=/]*", text
    )
    if m:
        return m.group(0)
    idx = data.find(b"eyJ")
    if idx != -1:
        try:
            s = data[idx : idx + 3000].decode("utf-8", errors="ignore")
            m2 = re.search(
                r"eyJ[A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-]+=*\.[A-Za-z0-9_\-+=/]*", s
            )
            if m2:
                return m2.group(0)
        except Exception:
            pass
    return None


def major_login_headers(content_type: str) -> dict:
    return {
        "User-Agent": USER_AGENT,
        "Connection": "Keep-Alive",
        "Accept": "*/*",
        "Accept-Encoding": "gzip",
        "Content-Type": content_type,
        "X-Unity-Version": UNITY_VERSION,
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": GAME_VERSION,
        "Authorization": "Bearer",
    }


def try_parse_login_response(content: bytes):
    if not content:
        return None
    for offset in (0, 64, 8, 16, 32):
        if offset >= len(content):
            continue
        try:
            msg = output_pb2.Garena_420()
            msg.ParseFromString(content[offset:])
            token = getattr(msg, "token", None)
            if token and str(token).startswith("eyJ"):
                return str(token)
        except Exception:
            continue
    return extract_jwt_from_bytes(content)


def perform_majorlogin(access_token: str, open_id: str):
    payloads = []
    for platform in ("4", "1", "2"):
        payloads.append(
            encrypt_message(build_minimal_login_proto(open_id, access_token, platform))
        )

    for platform_type in (4, 8, 3, 6):
        game_data = my_pb2.GameData()
        game_data.timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        game_data.game_name = "free fire"
        game_data.game_version = 1
        game_data.version_code = CLIENT_VERSION
        game_data.os_info = "Android OS 10 / API-29 (QP1A.190711.020)"
        game_data.device_type = "Handheld"
        game_data.network_provider = "Verizon Wireless"
        game_data.connection_type = "WIFI"
        game_data.screen_width = 1280
        game_data.screen_height = 960
        game_data.dpi = "240"
        game_data.cpu_info = "ARMv7 VFPv3 NEON VMH | 2400 | 4"
        game_data.total_ram = 5951
        game_data.gpu_name = "Adreno (TM) 640"
        game_data.gpu_version = "OpenGL ES 3.0"
        game_data.user_id = "Google|74b585a9-0268-4ad3-8f36-ef41d2e53610"
        game_data.ip_address = "172.190.111.97"
        game_data.language = "en"
        game_data.open_id = open_id
        game_data.access_token = access_token
        game_data.platform_type = platform_type
        game_data.field_99 = str(platform_type)
        game_data.field_100 = str(platform_type)
        payloads.append(encrypt_message(game_data.SerializeToString()))

    for login_url in MAJOR_LOGIN_HOSTS:
        for encrypted in payloads:
            for ctype in ("application/octet-stream", "application/x-www-form-urlencoded"):
                try:
                    resp = requests.post(
                        login_url,
                        data=encrypted,
                        headers=major_login_headers(ctype),
                        verify=False,
                        timeout=12,
                    )
                    if resp.status_code != 200:
                        continue
                    token = try_parse_login_response(resp.content)
                    if token:
                        return token
                except requests.RequestException:
                    continue
    return None


def _normalize_oauth_json(data: dict) -> dict:
    """v2 returns {code, data:{access_token, open_id}}; old returns flat."""
    if not isinstance(data, dict):
        return {}
    if data.get("access_token") and data.get("open_id"):
        return data
    inner = data.get("data")
    if isinstance(inner, dict) and inner.get("access_token") and inner.get("open_id"):
        return inner
    return data if isinstance(data, dict) else {}


def get_guest_oauth(uid, password):
    # 1) v2 JSON (nested data)
    try:
        res = requests.post(
            "https://100067.connect.garena.com/api/v2/oauth/guest/token:grant",
            json={
                "client_id": 100067,
                "client_secret": CLIENT_SECRET,
                "client_type": 2,
                "uid": int(uid) if str(uid).isdigit() else uid,
                "password": password,
                "response_type": "token",
                "device_id": "02-ef6825aa-bcf0-458f-b9e5-53a4c4712907",
            },
            headers={
                "User-Agent": "GarenaMSDK/4.0.44(M2007J22C ;Android 10;en;US;app 2.133.1 2019118527;)",
                "Accept": "application/json",
                "Content-Type": "application/json; charset=utf-8",
                "Connection": "Keep-Alive",
                "Accept-Encoding": "gzip",
            },
            timeout=15,
            verify=False,
        )
        data = _normalize_oauth_json(res.json())
        if data.get("access_token") and data.get("open_id"):
            return data
    except Exception:
        pass

    # 2) form grant fallbacks
    form_payload = {
        "uid": uid,
        "password": password,
        "response_type": "token",
        "client_type": "2",
        "client_secret": CLIENT_SECRET,
        "client_id": "100067",
    }
    form_headers = {
        "User-Agent": "GarenaMSDK/4.0.44(SM-M526B ;Android 13;en;US;)",
        "Content-Type": "application/x-www-form-urlencoded",
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
    }
    for url in (
        "https://100067.connect.garena.com/oauth/guest/token/grant",
        "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant",
    ):
        try:
            res = requests.post(
                url, data=form_payload, headers=form_headers, timeout=15, verify=False
            )
            data = _normalize_oauth_json(res.json())
            if data.get("access_token") and data.get("open_id"):
                return data
        except Exception:
            continue
    return {}


def fetch_open_id_from_access_token(access_token: str):
    """
    Best-effort open_id recovery from access_token alone.
    Guest tokens often cannot be reversed; reward/inspect may fail if expired.
    """
    ua = "GarenaMSDK/4.0.44(M2007J22C ;Android 10;en;US;app 2.133.1 2019118527;)"

    # A) get_mobile_info
    try:
        r = requests.get(
            "https://100067.connect.garena.com/game/get_mobile_info",
            params={"access_token": access_token, "app_id": 100067},
            headers={"User-Agent": ua, "Accept": "application/json"},
            timeout=10,
            verify=False,
        )
        j = r.json()
        for key in ("open_id", "openid", "openId"):
            if j.get(key):
                return str(j[key])
        if isinstance(j.get("data"), dict):
            for key in ("open_id", "openid", "openId"):
                if j["data"].get(key):
                    return str(j["data"][key])
    except Exception:
        pass

    # B) reward inspect -> uid -> topup open_id
    try:
        uid_res = requests.get(
            "https://prod-api.reward.ff.garena.com/redemption/api/auth/inspect_token/",
            headers={
                "accept": "application/json, text/plain, */*",
                "access-token": access_token,
                "origin": "https://reward.ff.garena.com",
                "referer": "https://reward.ff.garena.com/",
                "user-agent": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 Chrome/124.0.0.0 Safari/537.36",
            },
            verify=False,
            timeout=10,
        )
        uid = uid_res.json().get("uid")
        if uid:
            openid_res = requests.post(
                "https://topup.pk/api/auth/player_id_login",
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                    "Origin": "https://topup.pk",
                    "Referer": "https://topup.pk/",
                    "User-Agent": "Mozilla/5.0 (Linux; Android 15; RMX5070) AppleWebKit/537.36 Chrome/138.0.0.0 Mobile Safari/537.36",
                },
                json={"app_id": 100067, "login_id": str(uid)},
                verify=False,
                timeout=10,
            )
            oid = openid_res.json().get("open_id")
            if oid:
                return str(oid)
    except Exception:
        pass

    # C) token info style endpoints
    for url in (
        f"https://100067.connect.garena.com/oauth/token/info?access_token={access_token}",
        f"https://ffmconnect.live.gop.garenanow.com/oauth/token/info?access_token={access_token}",
    ):
        try:
            r = requests.get(
                url,
                headers={"User-Agent": ua, "Accept": "application/json"},
                timeout=8,
                verify=False,
            )
            j = r.json() if r.content else {}
            for key in ("open_id", "openid", "openId"):
                if j.get(key):
                    return str(j[key])
            if isinstance(j.get("data"), dict):
                for key in ("open_id", "openid", "openId"):
                    if j["data"].get(key):
                        return str(j["data"][key])
        except Exception:
            continue

    return None


def map_server_error(plaintext: str) -> str:
    p = (plaintext or "").upper()
    if "DUPLICATE_NICKNAME" in p:
        return "Nickname already taken (BR_ACCOUNT_DUPLICATE_NICKNAME). Choose another name."
    if "INVALID_NAME" in p or "NICKNAME_INVALID" in p:
        return "Invalid nickname format."
    if "TOKEN" in p and ("EXPIRE" in p or "INVALID" in p):
        return "JWT expired or invalid. Login again."
    if "BAN" in p:
        return "Account restricted."
    return plaintext or "Unknown server response"


def execute_nickname_change(jwt_token, target_name, auth_type, token_status):
    account_id, old_name, region, release_version = extract_jwt_info(jwt_token)

    msg = data_pb2.Message()
    msg.data = target_name.encode("utf-8")
    msg.timestamp = int(time.time() * 1000)
    encrypted_data = encrypt_message(msg.SerializeToString())

    request_headers = {
        "Authorization": f"Bearer {jwt_token}",
        "X-Unity-Version": UNITY_VERSION,
        "X-GA": "v1 1",
        "X-GA-SV": str(int(time.time())),
        "ReleaseVersion": GAME_VERSION,
        "Content-Type": "application/octet-stream",
        "User-Agent": USER_AGENT,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Accept": "*/*",
    }

    last_status = 0
    last_headers = {}
    last_content = b""
    plaintext = ""

    try:
        for url in NICKNAME_HOSTS:
            remote_response = requests.post(
                url,
                data=encrypted_data,
                headers=request_headers,
                verify=False,
                timeout=15,
            )
            last_status = remote_response.status_code
            last_headers = dict(remote_response.headers)
            last_content = remote_response.content
            try:
                raw_text = remote_response.content.decode("utf-8", errors="ignore")
                plaintext = "".join(ch for ch in raw_text if ord(ch) >= 32)
            except Exception:
                plaintext = remote_response.text

            if remote_response.status_code == 200:
                break
            if "DUPLICATE_NICKNAME" in (plaintext or "").upper():
                break

        success_flag = last_status == 200
        friendly = (
            "Nickname successfully changed!"
            if success_flag
            else map_server_error(plaintext)
        )

        return jsonify(
            {
                "metadata": {
                    "author": DEVELOPERS,
                    "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                },
                "response_status": "SUCCESS" if success_flag else "FAILED",
                "operation_message": friendly,
                "http_status_code": last_status,
                "account_details": {
                    "authentication_method": auth_type,
                    "account_id": account_id,
                    "old_name": old_name,
                    "new_name": target_name,
                    "region": region,
                    "release_version": release_version,
                    "token_lifecycle_state": token_status,
                },
                "server_feedback": {
                    "headers": last_headers,
                    "raw_hexadecimal": last_content.hex(),
                    "plaintext_response": plaintext,
                },
            }
        ), (last_status if last_status else 500)

    except Exception as network_error:
        return generate_error_payload(
            "Internal Server Error while communicating with game servers.",
            500,
            str(network_error),
        )


@app.route("/", methods=["GET"])
def api_documentation():
    return jsonify(
        {
            "system_information": {
                "application": "Free Fire Nickname Modifier API",
                "developer": DEVELOPERS,
                "game_version_target": GAME_VERSION,
                "client_version": CLIENT_VERSION,
            },
            "usage_guide": {
                "guest": "/guest?uid={uid}&password={password}&name={new_name}",
                "jwt": "/token?jwt={jwt}&name={new_name}",
                "access_token": "/token?access_token={access_token}&name={new_name}",
            },
        }
    )


@app.route("/guest", methods=["GET"])
def process_guest_login():
    game_uid = request.args.get("uid")
    game_pwd = request.args.get("password")
    desired_name = request.args.get("name")

    if not all([game_uid, game_pwd, desired_name]):
        return generate_error_payload(
            "Missing required parameters: uid, password, name", 400
        )

    try:
        auth_data = get_guest_oauth(game_uid, game_pwd)
        access_token = auth_data.get("access_token")
        open_id = auth_data.get("open_id")

        if not access_token or not open_id:
            return generate_error_payload(
                "Authentication failed. Invalid Guest credentials or OAuth blocked.",
                401,
                auth_data,
            )

        jwt_token = perform_majorlogin(access_token, open_id)
        if not jwt_token:
            return generate_error_payload(
                "Failed to generate JWT. MajorLogin rejected payload or parse failed.",
                401,
                {
                    "oauth": "ok",
                    "open_id": open_id,
                    "access_token_prefix": str(access_token)[:16],
                },
            )

        return execute_nickname_change(
            jwt_token=jwt_token,
            target_name=desired_name,
            auth_type="UID_PASSWORD_GUEST",
            token_status="success",
        )
    except Exception as api_error:
        return generate_error_payload(
            "External API Error during Auth generation.",
            500,
            str(api_error),
        )


@app.route("/token", methods=["GET"])
def process_token_login():
    direct_jwt = request.args.get("jwt")
    access_token = request.args.get("access_token")
    open_id_param = request.args.get("open_id")
    desired_name = request.args.get("name")

    if not desired_name or not (direct_jwt or access_token):
        return generate_error_payload(
            "Missing required parameters: name AND (jwt OR access_token)",
            400,
        )

    active_jwt = direct_jwt
    current_status = "direct_jwt_input"

    if access_token and not direct_jwt:
        open_id = open_id_param
        if not open_id:
            open_id = fetch_open_id_from_access_token(access_token)

        if not open_id:
            return generate_error_payload(
                "Could not resolve open_id from access_token alone "
                "(token may be expired, or Garena does not expose open_id for this token type). "
                "Use /guest?uid=&password=&name= (recommended) or /token?jwt=&name=.",
                401,
                {
                    "access_token_prefix": str(access_token)[:16],
                    "tried": [
                        "get_mobile_info",
                        "reward inspect_token",
                        "oauth/token/info",
                    ],
                },
            )

        active_jwt = perform_majorlogin(access_token, open_id)
        if not active_jwt:
            return generate_error_payload(
                "Failed to convert Access Token to JWT via MajorLogin.",
                401,
                {"open_id": open_id},
            )
        current_status = "converted_from_access"

    return execute_nickname_change(
        jwt_token=active_jwt,
        target_name=desired_name,
        auth_type="TOKEN_BASED_AUTH",
        token_status=current_status,
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
