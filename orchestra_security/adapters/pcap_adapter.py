# -*- coding: utf-8 -*-
"""
orchestra_security/adapters/pcap_adapter.py — evidence-import wrapper
around pcap_analysis.py's classic-pcap parsing + deterministic
plaintext-protocol/credential analysis (v22). Import-only
(category="evidence_import"), same posture as every other importer in
this package: no network access, offline over a .pcap file a reviewer
captured with a separate authorized tool (tcpdump/Wireshark on
in-scope infrastructure) and uploads here.
"""

import time

from .base import AdapterResult, BaseAdapter
from .. import pcap_analysis


class PcapAdapter(BaseAdapter):
    name = "pcap_import"
    version = "1.0"
    category = "evidence_import"

    @classmethod
    def is_available(cls):
        return True

    def run(self, *, target, params, scope_snapshot, timeout_s):
        started = time.time()
        raw_bytes = params.get("raw_bytes", b"")
        fmt = params.get("format", "pcap")
        if fmt != "pcap":
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes,
                error_message=f"unsupported format: {fmt!r} (only 'pcap' is supported -- see "
                              f"pcap_analysis.py's module docstring for why pcapng is rejected)",
                started_at=started, finished_at=time.time(),
            )
        try:
            packets = pcap_analysis.parse_pcap(raw_bytes)
        except pcap_analysis.PcapParseError as e:
            return AdapterResult(
                exit_status="error", tool_name=self.name, tool_version=self.version,
                raw_stdout=raw_bytes, error_message=str(e),
                started_at=started, finished_at=time.time(),
            )

        findings = pcap_analysis.analyze_packets(packets)
        return AdapterResult(
            exit_status="ok", tool_name=self.name, tool_version=self.version,
            raw_stdout=raw_bytes, normalized_findings=findings,
            started_at=started, finished_at=time.time(),
        )
