"""Splunk REST connector with automatic CSV snapshot fallback for reproducible hunts."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pandas as pd
import splunklib.client as splunk_client
import splunklib.results as splunk_results

from src.config import DATA_DIR, SPLUNK_CONFIG

logger = logging.getLogger(__name__)


class SplunkConnector:
    """Connects to Splunk Enterprise REST (:8089) or falls back to local CSV snapshots."""

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        data_dir: Path | str | None = None,
    ) -> None:
        self.config = dict(config or SPLUNK_CONFIG)
        self.data_dir = Path(data_dir or DATA_DIR)
        self._service: splunk_client.Service | None = None
        self.last_source: str = "uninitialized"

    def connect(self) -> splunk_client.Service:
        """Establish a Splunk SDK session if credentials are configured."""
        if self._service is not None:
            return self._service
        password = str(self.config.get("password") or "")
        if not password:
            raise ValueError("SPLUNK_PASS is not configured; using CSV fallback.")
        self._service = splunk_client.connect(
            host=str(self.config.get("host", "192.168.56.102")),
            port=int(self.config.get("port", 8089)),
            username=str(self.config.get("username", "admin")),
            password=password,
            scheme=str(self.config.get("scheme", "https")),
            autologin=True,
        )
        return self._service

    def run_oneshot(
        self,
        spl_query: str,
        earliest_time: str = "-7d",
        latest_time: str = "now",
        count: int = 0,
    ) -> pd.DataFrame:
        """Execute a Splunk oneshot search and return a pandas DataFrame."""
        service = self.connect()
        stream = service.jobs.oneshot(
            spl_query,
            earliest_time=earliest_time,
            latest_time=latest_time,
            count=count,
            output_mode="json",
        )
        reader = splunk_results.JSONResultsReader(stream)
        rows = [item for item in reader if isinstance(item, dict)]
        df = pd.DataFrame(rows)
        self.last_source = "splunk_live"
        df.attrs["source"] = "splunk_live"
        return df

    def load_csv_fallback(self, filename: str) -> pd.DataFrame:
        """Load a pre-exported telemetry CSV snapshot from the data/ directory."""
        csv_path = self.data_dir / filename
        if not csv_path.exists():
            raise FileNotFoundError(f"Fallback telemetry file not found: {csv_path}")
        df = pd.read_csv(csv_path, dtype=str).fillna("")
        self.last_source = f"csv_snapshot:{filename}"
        df.attrs["source"] = self.last_source
        return df

    def query_or_fallback(
        self,
        spl_query: str,
        fallback_csv: str,
        earliest_time: str = "-7d",
        expected_columns: list[str] | None = None,
    ) -> pd.DataFrame:
        """Query live Splunk first; fall back to CSV snapshot if Splunk is unreachable."""
        try:
            df = self.run_oneshot(spl_query, earliest_time=earliest_time)
            if df.empty:
                logger.warning("Live Splunk query returned 0 rows; loading %s.", fallback_csv)
                df = self.load_csv_fallback(fallback_csv)
        except Exception as exc:
            logger.info("Splunk live query unavailable (%s); using %s.", exc, fallback_csv)
            df = self.load_csv_fallback(fallback_csv)

        if expected_columns:
            for col in expected_columns:
                if col not in df.columns:
                    df[col] = ""
            df = df[expected_columns]
        return df

    def load_hunt01_data(self, prefer_live: bool = True) -> pd.DataFrame:
        """Load Windows authentication + LSASS EventCode 10 telemetry for Hunt #1."""
        cols = [
            "_time",
            "event_source",
            "EventCode",
            "Computer",
            "user",
            "src_ip",
            "LogonType",
            "SourceImage",
            "TargetImage",
            "GrantedAccess",
        ]
        if not prefer_live:
            return self.load_csv_fallback("hunt01_credential_abuse.csv")
        spl = (
            'search (index=wineventlog (EventCode=4624 OR EventCode=4625 OR EventCode=4672 OR EventCode=4648)) '
            'OR (index=sysmon EventCode=10 TargetImage="*lsass.exe") '
            '| eval event_source=if(index=="sysmon","sysmon_lsass","wineventlog_auth"), '
            'user=coalesce(SourceUser, TargetUserName, SubjectUserName, User, ""), '
            'src_ip=coalesce(IpAddress, SourceNetworkAddress, ""), '
            'Computer=coalesce(Computer, ComputerName, host, "") '
            '| table _time, event_source, EventCode, Computer, user, src_ip, LogonType, SourceImage, TargetImage, GrantedAccess'
        )
        return self.query_or_fallback(spl, "hunt01_credential_abuse.csv", expected_columns=cols)

    def load_hunt02_data(self, prefer_live: bool = True) -> pd.DataFrame:
        """Load Sysmon network connection and DNS telemetry for Hunt #2."""
        cols = [
            "_time",
            "EventCode",
            "Computer",
            "User",
            "Image",
            "SourceIp",
            "DestinationIp",
            "DestinationPort",
            "DestinationHostname",
            "Protocol",
            "QueryName",
        ]
        if not prefer_live:
            return self.load_csv_fallback("hunt02_network_beaconing.csv")
        spl = (
            "search index=sysmon (EventCode=3 OR EventCode=22) "
            "| table _time, EventCode, Computer, User, Image, SourceIp, DestinationIp, "
            "DestinationPort, DestinationHostname, Protocol, QueryName"
        )
        return self.query_or_fallback(spl, "hunt02_network_beaconing.csv", expected_columns=cols)

    def load_hunt03_data(self, prefer_live: bool = True) -> pd.DataFrame:
        """Load Sysmon process, remote thread, and registry persistence telemetry for Hunt #3."""
        cols = [
            "_time",
            "EventCode",
            "Computer",
            "User",
            "Image",
            "ParentImage",
            "CommandLine",
            "TargetImage",
            "TargetObject",
            "Details",
            "Hashes",
        ]
        if not prefer_live:
            return self.load_csv_fallback("hunt03_lolbin_processes.csv")
        spl = (
            "search index=sysmon (EventCode=1 OR EventCode=8 OR EventCode=13) "
            "| eval User=coalesce(User, SourceUser, \"\") "
            "| table _time, EventCode, Computer, User, Image, ParentImage, CommandLine, "
            "TargetImage, TargetObject, Details, Hashes"
        )
        return self.query_or_fallback(spl, "hunt03_lolbin_processes.csv", expected_columns=cols)
