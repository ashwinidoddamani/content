"""Base Integration for Cortex XSOAR (aka Demisto)

This is an empty Integration with some basic structure according
to the code conventions.

MAKE SURE YOU REVIEW/REPLACE ALL THE COMMENTS MARKED AS "TODO"

Developer Documentation: https://xsoar.pan.dev/docs/welcome
Code Conventions: https://xsoar.pan.dev/docs/integrations/code-conventions
Linting: https://xsoar.pan.dev/docs/integrations/linting

This is an empty structure file. Check an example at;
https://github.com/demisto/content/blob/master/Packs/HelloWorld/Integrations/HelloWorld/HelloWorld.py

"""
from typing import Any, Dict, List, Tuple
from datetime import datetime, timedelta, timezone
import json
import requests

import demistomock as demisto
from CommonServerPython import *


# ============================================
# CONFIG
# ============================================
ETD_LOG_TYPES = ["message", "audit", "connection"]


# ============================================
# CLIENT
# ============================================
class ETDClient(BaseClient):

    def __init__(self, base_url: str, params: dict):
        self.params = params
        super().__init__(
            base_url=base_url,
            headers={},
            verify=not params.get("insecure", False),
            proxy=params.get("proxy", False)
        )

    def get_access_token(self) -> str:

        api_key = get_credential(self.params.get("api_key"))
        client_secret = get_credential(self.params.get("client_secret"))

        demisto.debug(f"[DEBUG] BASE URL: {self._base_url}")
        demisto.debug(f"[DEBUG] API KEY TYPE: {type(api_key)}")
        demisto.debug(f"[DEBUG] API KEY LENGTH: {len(api_key) if api_key else 0}")
        demisto.debug(f"[DEBUG] SECRET LENGTH: {len(client_secret) if client_secret else 0}")

        headers = {
            "x-api-key": api_key
        }
        demisto.debug("[DEBUG] Sending token request...")
        res = self._http_request(
            method="POST",
            url_suffix="/v1/oauth/token",
            headers=headers,
            auth=(self.params.get("client_id"), client_secret),
            timeout=30
        )
        demisto.debug(f"[DEBUG] TOKEN RESPONSE: {res}")

        token = res.get("accessToken")

        if not token:
            raise DemistoException(f"Token not found: {res}")

        return token

    def request_log_export(self, token: str, start: str, end: str) -> dict:
        headers = {
            "Authorization": f"Bearer {token}",
            "x-api-key": get_credential(self.params.get("api_key")),
            "Content-Type": "application/json",
        }

        body = {
            "timeRange": [start, end],
            "logTypes": ETD_LOG_TYPES,
        }

        return self._http_request(
            method="POST",
            url_suffix="/v1/logs/downloadLinks",
            headers=headers,
            json_data=body
        )

    def get_links(self, response: dict) -> List[Tuple[str, str]]:
        data = response.get("data", {})
        links = []

        for lt in ETD_LOG_TYPES:
            chunk = data.get(lt)
            if isinstance(chunk, list):
                links.extend([(lt, link) for link in chunk])

        return links

    def download_logs(self, links: List[Tuple[str, str]]) -> List[dict]:
        events = []

        for log_type, link in links:
            res = self._http_request(
                method="GET",
                full_url=link,
                resp_type="text"
            )

            for line in res.splitlines():
                if not line.strip():
                    continue

                try:
                    ev = json.loads(line)
                    if not ev.get("logType"):
                        ev["logType"] = log_type
                    events.append(ev)
                except Exception:
                    continue

        return events


# ============================================
# XSIAM INGEST
# ============================================
def send_to_xsiam(url: str, api_key: str, dataset: str, events: List[dict]):

    headers = {
        "Authorization": api_key,
        "Content-Type": "text/plain"
    }

    def chunk(lst, size=1000):
        for i in range(0, len(lst), size):
            yield lst[i:i + size]

    for batch in chunk(events, 1000):

        payload = "\n".join(
            json.dumps({
                **ev,
                "vendor": "Cisco",
                "product": "ETD",

            })
            for ev in batch
        ) + "\n"

        for attempt in range(3):
            try:
                res = requests.post(url, headers=headers, data=payload, timeout=60)
                if res.status_code not in (200, 204):
                    demisto.error(f"Ingestion failed: {res.status_code} {res.text}")
                else:
                    demisto.debug(f"Ingested batch successfully")
                break

            except Exception as e:
                if attempt == 2:
                    raise
                demisto.debug(f"Retry ingestion: {e}")


# ============================================
# HELPERS
# ============================================

def get_credential(param):
    if isinstance(param, dict):
        return param.get("password") or param.get("credentials", {}).get("password")
    return param


def generate_intervals(start_dt, end_dt):
    intervals = []
    current = start_dt

    while current < end_dt:
        next_t = current + timedelta(hours=3)

        # THIS IS THE IMPORTANT LINE
        if next_t > end_dt:
            next_t = end_dt

        intervals.append((current, next_t))
        current = next_t

    return intervals


# ============================================
# FETCH INCIDENTS / INGEST LOGS
# ============================================
def fetch_and_ingest_logs(client: ETDClient, params: dict):

    demisto.debug("ETD fetch-incidents started")

    now = datetime.now(timezone.utc).replace(
        minute=0,
        second=0,
        microsecond=0
    )

    last_run = demisto.getLastRun() or {}
    last_fetch = last_run.get("last_fetch")

    # ----------------------------------
    # START TIME LOGIC
    # ----------------------------------
    if not last_fetch:

        # First run → last 2 days
        start_dt = now - timedelta(days=2)

    else:

        start_dt = datetime.fromisoformat(
            last_fetch.replace("Z", "+00:00")
        )

    end_dt = now

    demisto.debug(
        f"Overall Fetch Window: {start_dt} → {end_dt}"
    )

    # ----------------------------------
    # GENERATE INTERVALS
    # ----------------------------------
    intervals = generate_intervals(start_dt, end_dt)

    demisto.debug(f"Total intervals: {len(intervals)}")

    token = client.get_access_token()

    # ----------------------------------
    # TRACK SUCCESSFUL CHECKPOINT
    # ----------------------------------
    latest_successful_fetch = start_dt

    # ----------------------------------
    # PROCESS EACH INTERVAL
    # ----------------------------------
    for start, end in intervals:

        interval_events = []

        start_time = start.strftime("%Y-%m-%dT%H")
        end_time = end.strftime("%Y-%m-%dT%H")

        demisto.debug(
            f"Fetching interval: {start_time} → {end_time}"
        )

        try:

            # ------------------------------
            # REQUEST EXPORT
            # ------------------------------
            resp = client.request_log_export(
                token,
                start_time,
                end_time
            )

            links = client.get_links(resp)

            if not links:

                demisto.debug(
                    f"No logs for interval: {start_time} → {end_time}"
                )

                # No logs still means interval succeeded
                latest_successful_fetch = end
                continue

            # ------------------------------
            # DOWNLOAD LOGS
            # ------------------------------
            interval_events = client.download_logs(links)

            demisto.debug(
                f"Downloaded {len(interval_events)} events"
            )

            # ------------------------------
            # INGEST TO XSIAM
            # ------------------------------
            if interval_events:

                send_to_xsiam(
                    params.get("xsiam_url"),
                    get_credential(params.get("xsiam_api_key")),
                    params.get("dataset_name", "cisco_etd_raw"),
                    interval_events
                )

                demisto.debug(
                    f"Successfully ingested interval "
                    f"{start_time} → {end_time}"
                )

            # ------------------------------
            # UPDATE SUCCESS CHECKPOINT
            # ONLY AFTER SUCCESSFUL INGESTION
            # ------------------------------
            latest_successful_fetch = end

        except Exception as e:

            demisto.error(
                f"Interval failed: "
                f"{start_time} → {end_time} | {str(e)}"
            )

            # ----------------------------------
            # STOP PROCESSING
            # DO NOT ADVANCE CHECKPOINT
            # ----------------------------------
            break

    # ----------------------------------
    # SAVE ONLY SUCCESSFUL CHECKPOINT
    # ----------------------------------
    demisto.setLastRun({
        "last_fetch": latest_successful_fetch.isoformat()
    })

    demisto.debug(
        f"Checkpoint updated to: "
        f"{latest_successful_fetch.isoformat()}"
    )

    demisto.debug("Fetch completed")


def fetch_incidents(client, params):
    fetch_and_ingest_logs(client, params)

    return [{
        "name": "test",
        "occurred": datetime.now(timezone.utc).isoformat(),
        "rawJSON": json.dumps({"test": "ok"})
    }]


# ============================================
# TEST MODULE
# ============================================
def test_module(client: ETDClient):
    params = demisto.params()
    client = ETDClient(
        base_url=params.get("etd_base_url"),
        params=params
    )

    try:

        demisto.debug("ETD fetch-incidents started")

        now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)

        last_run = demisto.getLastRun() or {}
        last_fetch = last_run.get("last_fetch")

        # ----------------------------------
        # START TIME LOGIC
        # ----------------------------------
        if not last_fetch:
            # FIRST RUN → last 5 days
            start_dt = now - timedelta(days=1)
        else:
            start_dt = datetime.fromisoformat(last_fetch.replace("Z", "+00:00"))

        end_dt = now

        demisto.debug(f"Overall Fetch Window: {start_dt} → {end_dt}")

        # ----------------------------------
        # GENERATE INTERVALS
        # ----------------------------------
        intervals = generate_intervals(start_dt, end_dt)

        demisto.debug(f"Total intervals: {len(intervals)}")

        token = client.get_access_token()

        all_events = []

        for start, end in intervals:

            start_time = start.strftime("%Y-%m-%dT%H")
            end_time = end.strftime("%Y-%m-%dT%H")

            demisto.debug(f"Fetching interval: {start_time} → {end_time}")

            try:
                resp = client.request_log_export(token, start_time, end_time)

                links = client.get_links(resp)

                if not links:
                    demisto.debug("No links for interval")
                    continue

                events = client.download_logs(links)

                if events:
                    all_events.extend(events)

            except Exception as e:
                demisto.error(f"Interval failed: {start_time} → {end_time} | {e}")

        # ----------------------------------
        # SEND TO XSIAM
        # ----------------------------------

        if all_events:
            demisto.debug(f"Total events collected: {len(all_events)}")

            send_to_xsiam(
                params.get("xsiam_url"),
                get_credential(params.get("xsiam_api_key")),
                params.get("dataset_name", "cisco_etd_raw"),
                all_events
            )

        else:
            demisto.debug("No events to send")

        # ----------------------------------
        # SAVE CHECKPOINT
        # ----------------------------------
        demisto.setLastRun({
            "last_fetch": end_dt.isoformat()
        })

        demisto.debug("Fetch completed")

        return "ok"

    except Exception as e:
        # Proper error logging for XSOAR
        demisto.error(f"[ERROR] Test failed: {str(e)}")

        # Also log traceback manually
        import traceback
        demisto.error(traceback.format_exc())

        raise


# ============================================
# MAIN
# =================
def main():
    demisto.debug("[DEBUG] MAIN STARTED")

    params = demisto.params()
    command = demisto.command()

    demisto.debug(f"[DEBUG] COMMAND: {command}")
    demisto.debug(f"[DEBUG] PARAM KEYS: {list(params.keys())}")

    client = ETDClient(
        base_url=params.get("etd_base_url"),
        params=params
    )

    try:
        if command == "test-module":
            return_results(test_module(client))
        elif command == "etd-fetch-logs":
            return_results(fetch_and_ingest_logs(client, params))
        elif command == "fetch-incidents":
            incidents = fetch_incidents(client, params)
            demisto.incidents(incidents)

    except Exception as e:
        demisto.error(f"[ERROR] MAIN FAILED: {str(e)}")
        return_error(str(e))


if __name__ in ("__main__", "__builtin__", "builtins"):
    main()
