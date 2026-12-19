from app.services.detection.risk_rules.base import RiskRule
from app.services.detection.risk_rules.registry import RiskRuleRegistry
from app.services.detection.risk_rules.cpu_spike_rule import CpuSpikeRule
from app.services.detection.risk_rules.suspicious_process_rule import SuspiciousProcessRule
from app.services.detection.risk_rules.network_connection_rule import NetworkConnectionRule
from app.services.detection.risk_rules.file_changes_rule import FileChangesRule
from app.services.detection.risk_rules.process_chain_rule import ProcessChainRule
from app.services.detection.risk_rules.injection_rule import InjectionRule
from app.services.detection.risk_rules.living_off_land_rule import LivingOffLandRule
from app.services.detection.risk_rules.registry_rule import RegistryRule
from app.services.detection.risk_rules.credential_dumping_rule import CredentialDumpingRule
from app.services.detection.risk_rules.shadow_copy_rule import ShadowCopyRule
from app.services.detection.risk_rules.c2_communication_rule import C2CommunicationRule
from app.services.detection.risk_rules.lateral_movement_rule import LateralMovementRule
from app.services.detection.risk_rules.mass_file_modification_rule import MassFileModificationRule
from app.services.detection.risk_rules.brute_force_rule import BruteForceRule
from app.services.detection.risk_rules.dns_tunneling_rule import DnsTunnelingRule
from app.services.detection.risk_rules.http_beaconing_rule import HttpBeaconingRule
from app.services.detection.risk_rules.yara_match_rule import YaraMatchRule
from app.services.detection.risk_rules.ml_anomaly_rule import MLAnomalyRule
from app.services.detection.risk_rules.web_attack_rule import WebAttackRule
from app.services.detection.risk_rules.network_scan_rule import NetworkScanRule
from app.services.detection.risk_rules.ddos_syn_flood_ml_rule import DdosSynFloodMlRule


def create_default_registry() -> RiskRuleRegistry:
    """Instantiate the default registry for raw telemetry."""
    registry = RiskRuleRegistry()
    registry.register(CpuSpikeRule())
    registry.register(SuspiciousProcessRule())
    registry.register(NetworkConnectionRule())
    registry.register(FileChangesRule())
    registry.register(ProcessChainRule())
    registry.register(InjectionRule())
    registry.register(LivingOffLandRule())
    registry.register(RegistryRule())
    registry.register(CredentialDumpingRule())
    registry.register(ShadowCopyRule())
    registry.register(C2CommunicationRule())
    registry.register(LateralMovementRule())
    registry.register(MassFileModificationRule())
    registry.register(BruteForceRule())
    registry.register(DnsTunnelingRule())
    registry.register(HttpBeaconingRule())
    registry.register(YaraMatchRule())
    registry.register(MLAnomalyRule())
    registry.register(WebAttackRule())
    registry.register(NetworkScanRule())
    registry.register(DdosSynFloodMlRule())
    return registry


__all__ = [
    "RiskRule",
    "RiskRuleRegistry",
    "create_default_registry",
    "CpuSpikeRule",
    "SuspiciousProcessRule",
    "NetworkConnectionRule",
    "FileChangesRule",
    "ProcessChainRule",
    "InjectionRule",
    "LivingOffLandRule",
    "RegistryRule",
    "CredentialDumpingRule",
    "ShadowCopyRule",
    "C2CommunicationRule",
    "LateralMovementRule",
    "MassFileModificationRule",
    "BruteForceRule",
    "DnsTunnelingRule",
    "HttpBeaconingRule",
    "YaraMatchRule",
    "MLAnomalyRule",
    "WebAttackRule",
    "NetworkScanRule",
    "DdosSynFloodMlRule",
]
