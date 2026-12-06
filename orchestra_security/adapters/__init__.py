# -*- coding: utf-8 -*-
from .http_inspector import HttpInspectorAdapter
from .tls_inspector import TlsInspectorAdapter
from .port_scanner import PortScannerAdapter
from .nmap_scanner import NmapScannerAdapter
from .zap_importer import ZapImporterAdapter
from .zap_scanner import ZapScannerAdapter
from .burp_importer import BurpImporterAdapter
from .nuclei_importer import NucleiImporterAdapter
from .nuclei_scanner import NucleiScannerAdapter
from .nessus_importer import NessusImporterAdapter
from .qualys_importer import QualysImporterAdapter
from .sbom_importer import SbomImporterAdapter
from .secrets_scan_adapter import SecretsScanAdapter
from .k8s_importer import K8sImporterAdapter
from .ct_recon import CtReconAdapter
from .dns_security_check import DnsSecurityCheckAdapter
from .license_scan_adapter import LicenseScanAdapter
from .iac_scan_adapter import IacScanAdapter
from .container_scan_adapter import ContainerScanAdapter
from .mobile_scan_adapter import MobileScanAdapter
from .mobile_secrets_adapter import MobileSecretsAdapter
from .pcap_adapter import PcapAdapter
from .subdomain_takeover import SubdomainTakeoverAdapter
from .domain_expiry_check import DomainExpiryCheckAdapter
from .email_security_scan import EmailSecurityScanAdapter
from .db_exposure_probe import DbExposureProbeAdapter

ADAPTERS = {
    "http_inspector": HttpInspectorAdapter,
    "tls_inspector": TlsInspectorAdapter,
    "port_scanner": PortScannerAdapter,
    "nmap_scanner": NmapScannerAdapter,
    "zap_importer": ZapImporterAdapter,
    "zap_scanner": ZapScannerAdapter,
    "burp_importer": BurpImporterAdapter,
    "nuclei_importer": NucleiImporterAdapter,
    "nuclei_scanner": NucleiScannerAdapter,
    "nessus_importer": NessusImporterAdapter,
    "qualys_importer": QualysImporterAdapter,
    "sbom_importer": SbomImporterAdapter,
    "secrets_scan": SecretsScanAdapter,
    "k8s_importer": K8sImporterAdapter,
    "ct_recon": CtReconAdapter,
    "dns_security_check": DnsSecurityCheckAdapter,
    "license_scan": LicenseScanAdapter,
    "iac_scan": IacScanAdapter,
    "container_scan": ContainerScanAdapter,
    "mobile_scan": MobileScanAdapter,
    "mobile_secrets": MobileSecretsAdapter,
    "pcap_import": PcapAdapter,
    "subdomain_takeover_scan": SubdomainTakeoverAdapter,
    "domain_expiry_check": DomainExpiryCheckAdapter,
    "email_security_scan": EmailSecurityScanAdapter,
    "db_exposure_probe": DbExposureProbeAdapter,
}
