#!/var/ossec/framework/python/bin/python3
import requests, json, os
from datetime import datetime, timedelta

# ===== CONFIGURACIÓN ENTRA ID =====
TENANT_ID = "0d6ef96d-9f04-44d2-8af2-f372b6805d1e"
CLIENT_ID = "69212ead-5b6e-4cfa-afed-33b009708e80"
CLIENT_SECRET = "xDd8Q~VbRFrNtD7zzoEwsLKyHthXAMveBBSSodqL"
# ==================================

LOG_DIR = "/var/log/azure-ad"
SIGNIN_LOG = os.path.join(LOG_DIR, "signin.log")
AUDIT_LOG  = os.path.join(LOG_DIR, "audit.log")

LOOKBACK_MINUTES = 180

TOKEN_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
SIGNINS_URL = "https://graph.microsoft.com/v1.0/auditLogs/signIns"
AUDITS_URL  = "https://graph.microsoft.com/v1.0/auditLogs/directoryAudits"

TIMEOUT = 30
PAGE_LIMIT = 2000


def now_str():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def ensure_log_dir():
    os.makedirs(LOG_DIR, exist_ok=True)
    open(SIGNIN_LOG, "a", encoding="utf-8").close()
    open(AUDIT_LOG, "a", encoding="utf-8").close()


def utc_iso_z(dt):
    """
    Devuelve ISO 8601 UTC sin microsegundos y con Z
    """
    dt = dt.replace(microsecond=0)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def get_access_token():
    url = TOKEN_URL.format(tenant=TENANT_ID)
    data = {
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "scope": "https://graph.microsoft.com/.default",
    }
    try:
        r = requests.post(url, data=data, timeout=TIMEOUT)
        if r.status_code != 200:
            print(f"[{now_str()}] Token HTTP {r.status_code}")
            print(f"[{now_str()}] Body={r.text}")
            return None
        return r.json().get("access_token")
    except Exception as e:
        print(f"[{now_str()}] ERROR token: {e}")
        return None


def graph_get_all(token, url, params=None):
    headers = {"Authorization": f"Bearer {token}"}
    items = []
    next_url = url
    next_params = dict(params or {})

    try:
        while next_url and len(items) < PAGE_LIMIT:
            r = requests.get(next_url, headers=headers, params=next_params, timeout=TIMEOUT)
            next_params = None

            if r.status_code != 200:
                print(f"[{now_str()}] Graph HTTP {r.status_code} url={next_url}")
                body = r.text if r.text else ""
                print(f"[{now_str()}] Body={body[:1200]}")
                return items

            payload = r.json()
            items.extend(payload.get("value", []))
            next_url = payload.get("@odata.nextLink")

        return items

    except Exception as e:
        print(f"[{now_str()}] ERROR graph_get_all {url}: {e}")
        return items


def format_signin(entry):
    status = entry.get("status") or {}
    location = entry.get("location") or {}
    device = entry.get("deviceDetail") or {}
    policies = entry.get("appliedConditionalAccessPolicies") or []

    return {
        "createdDateTime": entry.get("createdDateTime"),
        "userPrincipalName": entry.get("userPrincipalName"),
        "userDisplayName": entry.get("userDisplayName"),
        "appDisplayName": entry.get("appDisplayName"),
        "ipAddress": entry.get("ipAddress"),
        "clientAppUsed": entry.get("clientAppUsed"),
        "conditionalAccessStatus": entry.get("conditionalAccessStatus"),
        "isInteractive": entry.get("isInteractive"),
        "riskState": entry.get("riskState"),
        "status": {
            "errorCode": status.get("errorCode", 0),
            "failureReason": status.get("failureReason"),
        },
        "location": {
            "city": location.get("city"),
            "state": location.get("state"),
            "countryOrRegion": location.get("countryOrRegion"),
        },
        "deviceDetail": {
            "operatingSystem": device.get("operatingSystem"),
            "browser": device.get("browser"),
            "isCompliant": device.get("isCompliant"),
            "isManaged": device.get("isManaged"),
        },
        "conditionalAccessPolicies": [
            {"displayName": p.get("displayName"), "result": p.get("result")}
            for p in policies
        ],
    }


def format_audit(entry):
    initiated_by = entry.get("initiatedBy") or {}
    user_obj = initiated_by.get("user") or {}
    app_obj  = initiated_by.get("app") or {}

    upn = user_obj.get("userPrincipalName") or user_obj.get("displayName")
    if not upn:
        upn = (
            app_obj.get("servicePrincipalName")
            or app_obj.get("displayName")
            or app_obj.get("servicePrincipalId")
        )

    targets = []
    for t in (entry.get("targetResources") or []):
        targets.append({
            "type": t.get("type"),
            "displayName": t.get("displayName"),
            "id": t.get("id"),
            "userPrincipalName": t.get("userPrincipalName"),
        })

    return {
        "activityDateTime": entry.get("activityDateTime"),
        "activityDisplayName": entry.get("activityDisplayName"),
        "operationType": entry.get("operationType"),
        "result": entry.get("result"),
        "user": upn,
        "targets": targets,
    }


def write_lines(path, tag, items):
    ts = datetime.utcnow().strftime("%b %d %H:%M:%S")
    with open(path, "a", encoding="utf-8") as f:
        for item in items:
            f.write(f"{ts} {tag}: {json.dumps(item, ensure_ascii=False)}\n")


def main():
    ensure_log_dir()

    print(f"[{now_str()}] Starting Entra ID log collection (Graph API)")
    print(f"[{now_str()}] LOOKBACK_MINUTES={LOOKBACK_MINUTES}")
    print(f"[{now_str()}] Writing to: {SIGNIN_LOG} and {AUDIT_LOG}")

    token = get_access_token()
    if not token:
        print(f"[{now_str()}] ERROR: No pude obtener token.")
        raise SystemExit(1)

    since_dt = datetime.utcnow() - timedelta(minutes=LOOKBACK_MINUTES)
    since = utc_iso_z(since_dt)

    # IMPORTANTE: DateTimeOffset SIN comillas
    signin_params = {
        "$filter": f"createdDateTime ge {since}",
        "$orderby": "createdDateTime desc",
        "$top": 100
    }

    audit_params = {
        "$filter": f"activityDateTime ge {since}",
        "$orderby": "activityDateTime desc",
        "$top": 100
    }

    signins_raw = graph_get_all(token, SIGNINS_URL, signin_params)
    audits_raw  = graph_get_all(token, AUDITS_URL, audit_params)

    signins = [format_signin(x) for x in signins_raw]
    audits  = [format_audit(x) for x in audits_raw]

    print(f"[{now_str()}] Found {len(signins)} sign-in events")
    print(f"[{now_str()}] Found {len(audits)} audit events")

    if signins:
        write_lines(SIGNIN_LOG, "entra-id-signin", signins)
    if audits:
        write_lines(AUDIT_LOG, "entra-id-audit", audits)

    print(f"[{now_str()}] Done.")


if __name__ == "__main__":
    main()